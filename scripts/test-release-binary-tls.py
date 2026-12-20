#!/usr/bin/env python3
"""Exercise a real psonoci executable against an isolated local HTTPS API.

Uses only disposable certificates and dummy credentials. No target files change.
The OpenSSL command is the test certificate generator, not the client's library.
"""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Optional

API_KEY_ID = '00000000-0000-4000-8000-000000000001'
RESPONSE = {'allow_insecure_access': False, 'restrict_to_secrets': True,
            'read': True, 'write': False, 'api_key_secrets': []}


@dataclass(frozen=True)
class TlsCase:
    name: str
    native: bool = False
    protocol: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3
    trusted: bool = True
    hostname: str = 'localhost'
    disable_verification: bool = False
    cipher: Optional[str] = None
    expected_error: Optional[str] = None
    root_store: Optional[str] = None
    cert_file: Optional[Path] = None
    cert_dir: Optional[str] = None


@contextmanager
def https_server(certificate, key, protocol, cipher):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            requests.append({'path': self.path, 'body': body, 'tls': self.connection.version()})
            payload = json.dumps(RESPONSE).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = protocol
    if cipher:
        context.set_ciphers(cipher)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    original_hash = hashlib.sha512(binary.read_bytes()).hexdigest()
    environment = {key: value for key, value in os.environ.items() if not key.startswith('PSONO_CI_')}
    environment.pop('SSL_CERT_FILE', None)
    environment.pop('SSL_CERT_DIR', None)
    environment.update(NO_PROXY='localhost,127.0.0.1', no_proxy='localhost,127.0.0.1')
    results = []
    with tempfile.TemporaryDirectory(prefix='psonoci-binary-tls-') as directory:
        root = Path(directory)
        certificate, key = root / 'localhost.pem', root / 'localhost.key'
        authority, authority_key = root / 'ca.pem', root / 'ca.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=Disposable psonoci TLS test CA',
                        '-addext', 'basicConstraints=critical,CA:TRUE',
                        '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                        '-keyout', str(authority_key), '-out', str(authority)], check=True, capture_output=True)
        request = root / 'localhost.csr'
        extensions = root / 'extensions.cnf'
        extensions.write_text('subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n'
                              'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
        subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                        '-subj', '/CN=localhost', '-keyout', str(key), '-out', str(request)],
                       check=True, capture_output=True)
        subprocess.run(['openssl', 'x509', '-req', '-in', str(request), '-CA', str(authority),
                        '-CAkey', str(authority_key), '-CAcreateserial', '-days', '1',
                        '-extfile', str(extensions), '-out', str(certificate)], check=True, capture_output=True)
        cases = [
            TlsCase('native TLS 1.2', native=True, protocol=ssl.TLSVersion.TLSv1_2),
            TlsCase('native TLS 1.3', native=True),
            TlsCase('Rustls TLS 1.2', protocol=ssl.TLSVersion.TLSv1_2),
            TlsCase('Rustls TLS 1.3'),
        ]
        for backend, native in [('Rustls', False), ('native TLS', True)]:
            cases.extend([
                TlsCase(f'{backend} rejects untrusted certificate', native=native,
                        trusted=False, expected_error='certificate'),
                TlsCase(f'{backend} rejects wrong hostname', native=native,
                        hostname='127.0.0.1', expected_error='certificate'),
                TlsCase(f'{backend} accepts untrusted certificate and wrong hostname with verification disabled',
                        native=native, trusted=False, hostname='127.0.0.1', disable_verification=True),
            ])
            # Exercise the new CLI selector separately from the legacy flag.
            for store in ('bundled', 'custom-only'):
                cases.append(TlsCase(f'{backend} {store} accepts supplied CA', native=native, root_store=store))
            cases.append(TlsCase(f'{backend} rejects custom-only with verification disabled',
                                 native=native, root_store='custom-only', disable_verification=True,
                                 expected_error='cannot be combined'))
        if sys.platform == 'linux':
            ca_dir = root / 'certs'
            ca_dir.mkdir()
            (ca_dir / 'ca.pem').write_bytes(authority.read_bytes())
            subprocess.run(['openssl', 'rehash', str(ca_dir)], check=True, capture_output=True)
            invalid = root / 'invalid.pem'
            invalid.write_text('invalid certificate')
            missing = root / 'missing'
            for backend, native in [('Rustls', False), ('native TLS', True)]:
                for store in ('auto', 'system'):
                    label = f'{backend} {store}'
                    cases.extend([
                        TlsCase(f'{label} trusts SSL_CERT_FILE', native=native, root_store=store,
                                trusted=False, cert_file=authority),
                        TlsCase(f'{label} trusts SSL_CERT_DIR', native=native, root_store=store,
                                trusted=False, cert_dir=str(ca_dir)),
                        TlsCase(f'{label} rejects missing file', native=native, root_store=store,
                                cert_file=missing, expected_error='failed to load ssl_cert_file'),
                        TlsCase(f'{label} rejects missing file despite valid directory', native=native,
                                root_store=store, cert_file=missing, cert_dir=str(ca_dir),
                                expected_error='failed to load ssl_cert_file'),
                        TlsCase(f'{label} rejects invalid file despite valid directory', native=native,
                                root_store=store, cert_file=invalid, cert_dir=str(ca_dir),
                                expected_error='failed to load ssl_cert_file'),
                        TlsCase(f'{label} rejects missing directory despite valid file', native=native,
                                root_store=store, cert_file=authority, cert_dir=str(missing),
                                expected_error='failed to load ssl_cert_dir'),
                        TlsCase(f'{label} checks every directory', native=native, root_store=store,
                                cert_dir=os.pathsep.join(map(str, (ca_dir, missing))),
                                expected_error='failed to load ssl_cert_dir'),
                    ])
                for store in ('bundled', 'custom-only'):
                    cases.append(TlsCase(f'{backend} {store} ignores system paths', native=native,
                                         root_store=store, cert_file=missing, cert_dir=str(missing)))

            # Linux native TLS supports static RSA key exchange, which rustls does not offer.
            cases.extend([
                TlsCase('danger flag alone keeps Rustls', protocol=ssl.TLSVersion.TLSv1_2,
                        trusted=False, disable_verification=True, cipher='AES128-GCM-SHA256',
                        expected_error='handshake'),
                TlsCase('both flags select native TLS', native=True, protocol=ssl.TLSVersion.TLSv1_2,
                        trusted=False, disable_verification=True, cipher='AES128-GCM-SHA256'),
            ])
        for case in cases:
            with https_server(certificate, key, case.protocol, case.cipher) as (port, requests):
                command = [str(binary), '--api-key-id', API_KEY_ID,
                           '--api-secret-key-hex', '00' * 32,
                           '--server-url', f'https://{case.hostname}:{port}', '--timeout', '5']
                case_env = environment.copy()
                if case.cert_file is not None:
                    case_env['SSL_CERT_FILE'] = str(case.cert_file)
                if case.cert_dir is not None:
                    case_env['SSL_CERT_DIR'] = case.cert_dir
                if case.root_store:
                    command += ['--tls-backend', 'native' if case.native else 'rustls',
                                '--tls-root-store', case.root_store]
                elif case.native:
                    command.append('--use-native-tls')
                if case.disable_verification:
                    command.append('--danger-disable-tls-verification')
                if case.trusted:
                    command += ['--pem-root-certificate-path', str(authority)]
                start = time.perf_counter()
                result = subprocess.run([*command, 'api-key', 'info'], env=case_env,
                                        capture_output=True, text=True, timeout=15)
                if case.expected_error is None:
                    if result.returncode != 0:
                        raise RuntimeError(f'{case.name}: {result.stderr}')
                    response = json.loads(result.stdout)
                    expected_protocol = 'TLSv1.2' if case.protocol == ssl.TLSVersion.TLSv1_2 else 'TLSv1.3'
                    expected_request = {'path': '/api-key-access/inspect/',
                                        'body': {'api_key_id': API_KEY_ID}, 'tls': expected_protocol}
                    if (requests != [expected_request] or response.get('read') is not True
                            or response.get('write') is not False or response.get('num_api_key_secrets') != 0):
                        raise RuntimeError(f'{case.name}: API response/request validation failed')
                elif result.returncode == 0 or requests or case.expected_error not in result.stderr.lower():
                    raise RuntimeError(f'{case.name}: expected {case.expected_error} error, '
                                       f'got exit code {result.returncode} and stderr {result.stderr!r}')
                results.append({'test': case.name, 'status': 'passed',
                                'seconds': round(time.perf_counter() - start, 3)})
    if hashlib.sha512(binary.read_bytes()).hexdigest() != original_hash:
        raise RuntimeError('Binary changed during the test')
    report = {'binary': str(binary), 'sha512': original_hash, 'tests': results}
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
