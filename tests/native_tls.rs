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
use rustls::CertificateError;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::time::Duration;
use url::Url;

#[test]
fn native_tls_uses_the_patched_lts_library() {
    assert_eq!(openssl::version::version(), "OpenSSL 3.5.9 29 Sep 2026");
}

#[test]
fn native_tls_completes_a_verified_https_request() {
    let (certificate, port, server) = spawn_local_https_server();
    let root = reqwest::Certificate::from_der(&certificate.to_der().unwrap()).unwrap();
    let client = reqwest::blocking::Client::builder()
        .tls_backend_native()
        .tls_certs_merge([root])
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let response = client
        .get(format!("https://localhost:{port}"))
        .send()
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().unwrap(), "ok");
    server.join().unwrap();
}

fn localhost_certificate(not_before: Asn1Time, not_after: Asn1Time) -> (PKey<Private>, X509) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate.set_not_before(&not_before).unwrap();
    certificate.set_not_after(&not_after).unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&certificate.x509v3_context(None, None))
        .unwrap();
    certificate.append_extension(san).unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    (key, certificate.build())
}

fn valid_localhost_certificate() -> (PKey<Private>, X509) {
    localhost_certificate(
        Asn1Time::days_from_now(0).unwrap(),
        Asn1Time::days_from_now(1).unwrap(),
    )
}

fn spawn_local_https_server() -> (X509, u16, std::thread::JoinHandle<()>) {
    let (key, certificate) = valid_localhost_certificate();
    let (port, server) = spawn_https_server(&key, &certificate, 0);
    (certificate, port, server)
}

fn spawn_https_server(
    key: &PKey<Private>,
    certificate: &X509,
    expected_rejections: usize,
) -> (u16, std::thread::JoinHandle<()>) {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(key).unwrap();
    acceptor.set_certificate(certificate).unwrap();
    acceptor.check_private_key().unwrap();
    let acceptor = acceptor.build();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let accept = || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            acceptor.accept(socket)
        };
        for _ in 0..expected_rejections {
            accept().expect_err("client unexpectedly accepted the certificate");
        }
        let mut stream = accept().unwrap();
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
            assert!(request.len() < 16384);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });

    (port, server)
}

fn is_expired_certificate(err: &anyhow::Error) -> bool {
    err.chain().any(|mut cause| {
        // The HTTPS connector wraps the TLS error in nested I/O errors.
        while let Some(inner) = cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
        {
            cause = inner;
        }
        matches!(
            cause.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. }
            ))
        )
    })
}

#[test]
fn make_request_rejects_expired_certificate_unless_verification_is_disabled() {
    let (key, cert) = localhost_certificate(
        Asn1Time::from_unix(0).unwrap(),
        Asn1Time::from_unix(86_400).unwrap(),
    );
    // Trust this localhost certificate so expiry is the only verification failure.
    let dir = tempfile::tempdir().unwrap();
    let pem_path = dir.path().join("root.pem");
    std::fs::write(&pem_path, cert.to_pem().unwrap()).unwrap();
    let mut options = HttpOptions {
        pem_root_certificate_path: Some(pem_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let (port, server) = spawn_https_server(&key, &cert, 1);
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let err = make_request(&options, url.clone(), Method::GET, None).unwrap_err();
    assert!(
        is_expired_certificate(&err),
        "expected an expired certificate, got {err:#}"
    );

    options.danger_disable_tls_verification = true;
    assert_eq!(
        make_request(&options, url, Method::GET, None).unwrap(),
        b"ok"
    );
    server.join().unwrap();
}

#[test]
fn make_request_rustls_accepts_invalid_certs_when_verification_disabled() {
    let (_cert, port, server) = spawn_local_https_server();
    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        danger_disable_tls_verification: true,
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();
}

#[test]
fn make_request_rustls_verifies_with_custom_pem_root() {
    let (cert, port, server) = spawn_local_https_server();
    let dir = tempfile::tempdir().unwrap();
    let pem_path = dir.path().join("root.pem");
    std::fs::write(&pem_path, cert.to_pem().unwrap()).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        pem_root_certificate_path: Some(pem_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();
}

#[test]
fn make_request_native_tls_verifies_with_custom_der_root() {
    let (cert, port, server) = spawn_local_https_server();
    let dir = tempfile::tempdir().unwrap();
    let der_path = dir.path().join("root.der");
    std::fs::write(&der_path, cert.to_der().unwrap()).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        der_root_certificate_path: Some(der_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();
}

#[test]
fn make_request_custom_only_root_store_works_for_rustls_and_native() {
    let (cert, port, server) = spawn_local_https_server();
    let dir = tempfile::tempdir().unwrap();
    let pem_path = dir.path().join("root.pem");
    std::fs::write(&pem_path, cert.to_pem().unwrap()).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        tls_root_store: Some(TlsRootStore::CustomOnly),
        pem_root_certificate_path: Some(pem_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();

    let (cert, port, server) = spawn_local_https_server();
    let der_path = dir.path().join("root.der");
    std::fs::write(&der_path, cert.to_der().unwrap()).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        tls_root_store: Some(TlsRootStore::CustomOnly),
        der_root_certificate_path: Some(der_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();
}

#[test]
fn make_request_bundled_root_store_merges_custom_roots_for_rustls_and_native() {
    let (cert, port, server) = spawn_local_https_server();
    let dir = tempfile::tempdir().unwrap();
    let pem_path = dir.path().join("root.pem");
    std::fs::write(&pem_path, cert.to_pem().unwrap()).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        tls_root_store: Some(TlsRootStore::Bundled),
        pem_root_certificate_path: Some(pem_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();

    let (cert, port, server) = spawn_local_https_server();
    let der_path = dir.path().join("root.der");
    std::fs::write(&der_path, cert.to_der().unwrap()).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Native),
        tls_root_store: Some(TlsRootStore::Bundled),
        der_root_certificate_path: Some(der_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();
}

#[test]
fn make_request_bundled_root_store_loads_all_certs_from_pem_bundle() {
    let (_, unused_cert) = valid_localhost_certificate();
    let (server_cert, port, server) = spawn_local_https_server();

    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("bundle.pem");
    let mut bundle = unused_cert.to_pem().unwrap();
    bundle.extend_from_slice(&server_cert.to_pem().unwrap());
    std::fs::write(&bundle_path, bundle).unwrap();

    let options = HttpOptions {
        tls_backend: Some(TlsBackend::Rustls),
        tls_root_store: Some(TlsRootStore::Bundled),
        pem_root_certificate_path: Some(bundle_path),
        timeout: 10,
        ..HttpOptions::default()
    };
    let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();

    let body = make_request(&options, url, Method::GET, None).unwrap();
    assert_eq!(body, b"ok");
    server.join().unwrap();
}
