#!/usr/bin/env python3
"""Compile and run the locked AWS-LC GCC 95189 regression test in a Cross image."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tomllib
import urllib.request
from pathlib import Path

from runtime_evidence import RUST_RUNTIME_TARGETS

ROOT = Path(__file__).resolve().parents[1]
LINUX_TARGETS = sorted(t for t in RUST_RUNTIME_TARGETS if '-linux-' in t)
PLATFORM = 'linux/amd64'


def probe_source() -> bytes:
    # Read the original C file, including Amazon's copyright and SPDX notice.
    # aws-lc-sys skips this executable check when HOST != TARGET. Test the
    # ARMv7 toolchains too, even though their TLS provider is ring.
    packages = tomllib.loads((ROOT / 'Cargo.lock').read_text())['package']
    package, = (p for p in packages if p['name'] == 'aws-lc-sys')
    crate = f"aws-lc-sys-{package['version']}"
    home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
    cached = next((home / 'registry/cache').glob(f'index.crates.io-*/{crate}.crate'), None)
    if cached:
        data = cached.read_bytes()
    else:
        url = f'https://static.crates.io/crates/aws-lc-sys/{crate}.crate'
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != package['checksum']:
        raise RuntimeError(f'{crate} archive differs from Cargo.lock')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        name = f'{crate}/aws-lc/tests/compiler_features_tests/memcmp_invalid_stripped_check.c'
        with archive.extractfile(name) as source:
            return source.read()


def inspect_image(image: str) -> dict:
    result = subprocess.run(['docker', 'image', 'inspect', image], check=False, capture_output=True)
    if result.returncode:
        subprocess.run(['docker', 'pull', '--platform', PLATFORM, image], check=True)
        result = subprocess.run(['docker', 'image', 'inspect', image], check=True, capture_output=True)
    info, = json.loads(result.stdout)
    if (info['Os'], info['Architecture']) != ('linux', 'amd64'):
        raise RuntimeError(f'{image} requires a {PLATFORM} builder')
    if '@' in image and image not in info['RepoDigests']:
        raise RuntimeError(f'Docker did not resolve the requested digest {image}')
    return info


def check_toolchain(target: str, image: str) -> str:
    """Return the verified target linker for the final-link recorder."""
    info = inspect_image(image)
    env = dict(item.split('=', 1) for item in info['Config']['Env'])
    key = target.replace('-', '_')
    cc = env[f'CC_{key}']
    linker = env[f'CARGO_TARGET_{key.upper()}_LINKER']
    print(f"Checking {target} in {image} ({info['Id']})", flush=True)
    if '@' not in image:
        for digest in info['RepoDigests']:
            print(f'Registry digest {digest}', flush=True)
    script = (ROOT / 'scripts/probe-cross-toolchain.sh').read_text()
    # Run by content ID even if the diagnostic was invoked with a mutable tag.
    subprocess.run(['docker', 'run', '--rm', '--platform', PLATFORM, '--network', 'none',
                    '-i', '--entrypoint', '/bin/bash', info['Id'], '-c', script,
                    'probe-cross-toolchain', target, cc, linker],
                   input=probe_source(), check=True)
    return linker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True, choices=LINUX_TARGETS)
    parser.add_argument('--image', required=True, help='Candidate image tag or digest')
    args = parser.parse_args()
    try:
        check_toolchain(args.target, args.image)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f'{args.target}: toolchain check failed (exit {error.returncode})\n')
    except (OSError, ValueError, RuntimeError, KeyError, tarfile.TarError) as error:
        parser.exit(1, f'{args.target}: {error}\n')


if __name__ == '__main__':
    main()
