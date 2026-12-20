#![cfg(target_os = "linux")]

use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder};
use psonoci::api::make_request;
use psonoci::config::{HttpOptions, TlsBackend, TlsRootStore};
use reqwest::Method;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use url::Url;

fn generate_self_signed_localhost_cert() -> (PKey<Private>, X509) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&certificate.x509v3_context(None, None))
        .unwrap();
    certificate.append_extension(san).unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    (key, certificate.build())
}

struct LocalHttpsServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for LocalHttpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_https_server(key: PKey<Private>, certificate: X509) -> LocalHttpsServer {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&certificate).unwrap();
    acceptor.check_private_key().unwrap();
    let acceptor = acceptor.build();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    let Ok(mut stream) = acceptor.accept(socket) else {
                        continue;
                    };
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while !request.ends_with(b"\r\n\r\n") {
                        if stream.read_exact(&mut byte).is_err() {
                            break;
                        }
                        request.push(byte[0]);
                        assert!(request.len() < 16384);
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    LocalHttpsServer {
        port,
        stop,
        handle: Some(handle),
    }
}

#[test]
fn native_tls_accepts_openssl_begin_trusted_certificate_store_in_auto_and_system() {
    let dir = tempfile::tempdir().unwrap();
    let (key, cert) = generate_self_signed_localhost_cert();

    // Format as OpenSSL's `BEGIN TRUSTED CERTIFICATE` PEM, which rustls-native-certs ignores.
    let pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
    let trusted_pem = pem
        .replace(
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN TRUSTED CERTIFICATE-----",
        )
        .replace(
            "-----END CERTIFICATE-----",
            "-----END TRUSTED CERTIFICATE-----",
        );
    let trusted_ca_path = dir.path().join("trusted-ca.pem");
    std::fs::write(&trusted_ca_path, trusted_pem).unwrap();

    // Isolated integration test binary: SSL_CERT_FILE only affects this test.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", &trusted_ca_path);
        std::env::remove_var("SSL_CERT_DIR");
    }

    let server = spawn_https_server(key, cert);
    let url = Url::parse(&format!("https://localhost:{}/", server.port)).unwrap();

    let native_auto = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        tls_root_store: Some(TlsRootStore::Auto),
        timeout: 10,
        ..HttpOptions::default()
    };
    assert_eq!(
        make_request(&native_auto, url.clone(), Method::GET, None).unwrap(),
        b"ok"
    );

    let native_system = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        tls_root_store: Some(TlsRootStore::System),
        timeout: 10,
        ..HttpOptions::default()
    };
    assert_eq!(
        make_request(&native_system, url, Method::GET, None).unwrap(),
        b"ok"
    );
}
