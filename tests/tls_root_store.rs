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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    failed_handshakes: Arc<AtomicUsize>,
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
    let failed_handshakes = Arc::new(AtomicUsize::new(0));

    let stop_flag = Arc::clone(&stop);
    let failed_counter = Arc::clone(&failed_handshakes);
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
                        failed_counter.fetch_add(1, Ordering::Relaxed);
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
        failed_handshakes,
        handle: Some(handle),
    }
}

fn assert_cert_verification_error(err: &anyhow::Error, label: &str) {
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("certificate")
            || msg.contains("unknownissuer")
            || msg.contains("unknown issuer")
            || msg.contains("self-signed")
            || msg.contains("self signed")
            || msg.contains("verify failed"),
        "{label}: expected certificate verification error, got: {err:#}"
    );
}

#[test]
fn custom_only_rejects_system_trusted_ca_for_rustls_and_native() {
    let dir = tempfile::tempdir().unwrap();

    // Generate a CA trusted via SSL_CERT_FILE (the system store) and a different custom CA.
    let (system_key, system_cert) = generate_self_signed_localhost_cert();
    let (_other_key, other_cert) = generate_self_signed_localhost_cert();

    let system_ca_path = dir.path().join("system-ca.pem");
    let other_pem_path = dir.path().join("other-ca.pem");
    let other_der_path = dir.path().join("other-ca.der");
    std::fs::write(&system_ca_path, system_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&other_pem_path, other_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&other_der_path, other_cert.to_der().unwrap()).unwrap();

    // This integration test binary runs only this test, so setting SSL_CERT_FILE is isolated.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", &system_ca_path);
        std::env::remove_var("SSL_CERT_DIR");
    }

    let server = spawn_https_server(system_key, system_cert);
    let url = Url::parse(&format!("https://localhost:{}/", server.port)).unwrap();

    // 1. Confirm the system store trusts `system_cert` on both rustls and native.
    let rustls_system = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        tls_root_store: Some(TlsRootStore::System),
        timeout: 10,
        ..HttpOptions::default()
    };
    assert_eq!(
        make_request(&rustls_system, url.clone(), Method::GET, None).unwrap(),
        b"ok"
    );

    let native_system = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        tls_root_store: Some(TlsRootStore::System),
        timeout: 10,
        ..HttpOptions::default()
    };
    assert_eq!(
        make_request(&native_system, url.clone(), Method::GET, None).unwrap(),
        b"ok"
    );

    // 2. Confirm `custom-only` rejects `system_cert` during TLS verification when only `other_cert` is supplied.
    let rustls_custom_only = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        tls_root_store: Some(TlsRootStore::CustomOnly),
        pem_root_certificate_path: Some(other_pem_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let rustls_err = make_request(&rustls_custom_only, url.clone(), Method::GET, None)
        .expect_err("rustls custom-only should reject system-trusted CA outside supplied roots");
    assert_cert_verification_error(&rustls_err, "rustls custom-only");

    let native_custom_only = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        tls_root_store: Some(TlsRootStore::CustomOnly),
        der_root_certificate_path: Some(other_der_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let native_err = make_request(&native_custom_only, url, Method::GET, None)
        .expect_err("native custom-only should reject system-trusted CA outside supplied roots");
    assert_cert_verification_error(&native_err, "native custom-only");

    // The client can return before the server records the final TLS rejection.
    let failed_handshakes = Arc::clone(&server.failed_handshakes);
    drop(server); // Joins the server thread.
    assert_eq!(failed_handshakes.load(Ordering::Relaxed), 2);
}
