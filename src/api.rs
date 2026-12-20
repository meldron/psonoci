use std::collections::HashMap;
use std::fmt::Debug;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use clap::ValueEnum;
use rayon::prelude::*;
use reqwest::Certificate;
use reqwest::Method;
use reqwest::blocking::{Client, ClientBuilder};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use reqwest::redirect::Policy;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{Config, HttpOptions, TlsBackend, TlsRootStore};
use crate::crypto::{create_nonce_hex, open_secret_box, seal_secret_box_hex};
use crate::sensitive::SensitiveString;
use crate::totp::{is_valid_totp_algorithm, is_valid_totp_digit};

pub const USER_AGENT_NAME: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"),);

static CERTIFICATE_ERROR_DECODE: &str = "could not decode certificate";
static CERTIFICATE_ERROR_OPEN: &str = "could not open certificate";
static CERTIFICATE_ERROR_READ: &str = "could not read certificate";

static SECRET_KEY_SET_WITH_JSON_NOT_YET_SUPPORTED: &str = "setting with JSON is not yet supported";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SecretType {
    Website,
    Application,
    Note,
    Identity,
    GPGKey,
    Bookmark,
    EnvVars,
    SSHKey,
    #[serde(rename = "TOTP")]
    Totp,
    CreditCard,
    ElsterCertificate,
    Unknown,
}

impl SecretType {
    pub fn as_str(&self) -> &str {
        match self {
            SecretType::Website => "website",
            SecretType::Application => "application",
            SecretType::Note => "note",
            SecretType::Identity => "identity",
            SecretType::GPGKey => "gpg_key",
            SecretType::Bookmark => "bookmark",
            SecretType::EnvVars => "env_vars",
            SecretType::SSHKey => "ssh_key",
            SecretType::Totp => "totp",
            SecretType::CreditCard => "credit_card",
            SecretType::ElsterCertificate => "elster_certificate",
            SecretType::Unknown => "unknown",
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Serialize)]
#[allow(non_camel_case_types)]
#[clap(rename_all = "kebab-case")]
pub enum SecretValueType {
    json,
    notes,
    password,
    title,
    url,
    #[clap(alias = "url_filter")]
    url_filter,
    username,
    #[clap(alias = "identity_title")]
    identity_title,
    #[clap(alias = "identity_first_name")]
    identity_first_name,
    #[clap(alias = "identity_last_name")]
    identity_last_name,
    #[clap(alias = "identity_company")]
    identity_company,
    #[clap(alias = "identity_address")]
    identity_address,
    #[clap(alias = "identity_city")]
    identity_city,
    #[clap(alias = "identity_postal_code")]
    identity_postal_code,
    #[clap(alias = "identity_state")]
    identity_state,
    #[clap(alias = "identity_country")]
    identity_country,
    #[clap(alias = "identity_phone_number")]
    identity_phone_number,
    #[clap(alias = "identity_email")]
    identity_email,
    #[clap(alias = "identity_notes")]
    identity_notes,
    #[clap(alias = "gpg_key_email")]
    gpg_key_email,
    #[clap(alias = "gpg_key_name")]
    gpg_key_name,
    #[clap(alias = "gpg_key_private")]
    gpg_key_private,
    #[clap(alias = "gpg_key_public")]
    gpg_key_public,
    #[clap(alias = "secret_type")]
    secret_type,
    #[clap(alias = "env_vars")]
    env_vars,
    // SSHKey
    #[clap(alias = "ssh_key_public")]
    ssh_key_public,
    #[clap(alias = "ssh_key_private")]
    ssh_key_private,

    // TOTP
    #[clap(alias = "totp_period")]
    totp_period,
    #[clap(alias = "totp_algorithm")]
    totp_algorithm,
    #[clap(alias = "totp_digits")]
    totp_digits,
    #[clap(alias = "totp_code")]
    totp_code,

    // CreditCard
    #[clap(alias = "credit_card_number")]
    credit_card_number,
    #[clap(alias = "credit_card_cvc")]
    credit_card_cvc,
    #[clap(alias = "credit_card_name")]
    credit_card_name,
    #[clap(alias = "credit_card_valid_through")]
    credit_card_valid_through,
    #[clap(alias = "credit_card_pin")]
    credit_card_pin,

    // ElsterCertificate
    #[clap(alias = "elster_certificate_file_content")]
    elster_certificate_file_content,
    #[clap(alias = "elster_certificate_password")]
    elster_certificate_password,
    #[clap(alias = "elster_certificate_retrieval_code")]
    elster_certificate_retrieval_code,
}

impl SecretValueType {
    pub fn as_str(&self) -> &str {
        match self {
            SecretValueType::json => "json",
            SecretValueType::notes => "notes",
            SecretValueType::password => "password",
            SecretValueType::title => "title",
            SecretValueType::url => "url",
            SecretValueType::url_filter => "url_filter",
            SecretValueType::username => "username",
            SecretValueType::identity_title => "identity_title",
            SecretValueType::identity_first_name => "identity_first_name",
            SecretValueType::identity_last_name => "identity_last_name",
            SecretValueType::identity_company => "identity_company",
            SecretValueType::identity_address => "identity_address",
            SecretValueType::identity_city => "identity_city",
            SecretValueType::identity_postal_code => "identity_postal_code",
            SecretValueType::identity_state => "identity_state",
            SecretValueType::identity_country => "identity_country",
            SecretValueType::identity_phone_number => "identity_phone_number",
            SecretValueType::identity_email => "identity_email",
            SecretValueType::identity_notes => "identity_notes",
            SecretValueType::gpg_key_email => "gpg_key_email",
            SecretValueType::gpg_key_name => "gpg_key_name",
            SecretValueType::gpg_key_private => "gpg_key_private",
            SecretValueType::gpg_key_public => "gpg_key_public",
            SecretValueType::secret_type => "type",
            SecretValueType::env_vars => "env_vars",
            SecretValueType::ssh_key_public => "ssh_key_public",
            SecretValueType::ssh_key_private => "ssh_key_private",
            SecretValueType::totp_period => "totp_period",
            SecretValueType::totp_algorithm => "totp_algorithm",
            SecretValueType::totp_digits => "totp_digits",
            SecretValueType::totp_code => "totp_code",
            SecretValueType::credit_card_number => "credit_card_number",
            SecretValueType::credit_card_cvc => "credit_card_cvc",
            SecretValueType::credit_card_name => "credit_card_name",
            SecretValueType::credit_card_valid_through => "credit_card_valid_through",
            SecretValueType::credit_card_pin => "credit_card_pin",
            SecretValueType::elster_certificate_file_content => "elster_certificate_file_content",
            SecretValueType::elster_certificate_password => "elster_certificate_password",
            SecretValueType::elster_certificate_retrieval_code => {
                "elster_certificate_retrieval_code"
            }
        }
    }
}

const PARSE_URL_ERROR_INVALID_SCHEME: &str =
    "Url has unsupported scheme (only http & https schemes are supported)";

pub fn parse_url(src: &str) -> Result<Url> {
    let url = Url::parse(src)?;

    // validate url
    match url.scheme() {
        "http" => {}
        "https" => {}
        _ => return Err(anyhow!(PARSE_URL_ERROR_INVALID_SCHEME)),
    };
    url.host().ok_or_else(|| anyhow!("Url has invalid host)"))?;
    url.port_or_known_default()
        .ok_or_else(|| anyhow!("Url is missing a port"))?;

    Ok(url)
}

enum CertificateEncoding {
    Der,
    Pem,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Endpoint {
    ApiKeyAccessSecret,
    ApiKeyInspect,
}

impl Endpoint {
    pub fn as_str(&self) -> &str {
        match self {
            Endpoint::ApiKeyAccessSecret => "api-key-access/secret/",
            Endpoint::ApiKeyInspect => "api-key-access/inspect/",
        }
    }
}

pub trait DataTransform<T, U>: Sized
where
    T: DeserializeOwned,
{
    fn transform(s: T) -> Result<U>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct Route<T> {
    pub method: Method,
    pub endpoint: Endpoint,
    pub body: T,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncryptedResponse {
    pub data: String,
    pub data_nonce: String,
    pub secret_key: String,
    pub secret_key_nonce: String,
    #[serde(default)]
    pub write_date: Option<DateTime<Utc>>,
}

impl EncryptedResponse {
    pub fn open<I, O>(
        &self,
        api_key_secret_key_hex: &SensitiveString,
    ) -> Result<(O, SensitiveString)>
    where
        I: DeserializeOwned + Debug,
        O: DataTransform<I, O> + Debug,
    {
        let encryption_key_raw = Zeroizing::new(
            open_secret_box(
                &self.secret_key,
                &self.secret_key_nonce,
                api_key_secret_key_hex.expose_secret(),
            )
            .context("decrypting secret key failed")?,
        );

        let encryption_key = std::str::from_utf8(&encryption_key_raw)
            .context("decrypted secret key is not valid utf-8")?;

        let encrypted_raw = Zeroizing::new(
            open_secret_box(&self.data, &self.data_nonce, encryption_key)
                .context("decrypting secret failed")?,
        );

        // let raw_string = String::from_utf8_lossy(&encrypted_raw);
        // println!("{}", raw_string);

        let input: I = serde_json::from_slice(&encrypted_raw)
            .context("parsing generic response from json failed")?;

        let output = O::transform(input).context("transforming input into output failed")?;

        Ok((output, SensitiveString::from(encryption_key)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedTlsBackend {
    Native,
    Rustls,
}

pub(crate) fn resolve_tls_backend(options: &HttpOptions) -> ResolvedTlsBackend {
    match options.tls_backend {
        Some(TlsBackend::Native) => ResolvedTlsBackend::Native,
        None if options.use_native_tls => ResolvedTlsBackend::Native,
        Some(TlsBackend::Auto | TlsBackend::Rustls) | None => ResolvedTlsBackend::Rustls,
    }
}

#[derive(Debug)]
struct LoadedCustomRoot {
    reqwest: Certificate,
    der: CertificateDer<'static>,
}

fn load_custom_root_certificate(
    encoding: CertificateEncoding,
    path: &PathBuf,
) -> Result<Vec<LoadedCustomRoot>> {
    let mut buf = Vec::new();
    File::open(path)
        .context(CERTIFICATE_ERROR_OPEN)?
        .read_to_end(&mut buf)
        .context(CERTIFICATE_ERROR_READ)?;

    match encoding {
        CertificateEncoding::Der => {
            let cert = Certificate::from_der(&buf).context(CERTIFICATE_ERROR_DECODE)?;
            Ok(vec![LoadedCustomRoot {
                reqwest: cert,
                der: CertificateDer::from(buf),
            }])
        }
        CertificateEncoding::Pem => {
            let mut roots = Vec::new();
            for item in CertificateDer::pem_slice_iter(&buf) {
                let der = item.context(CERTIFICATE_ERROR_DECODE)?;
                let cert = Certificate::from_der(der.as_ref()).context(CERTIFICATE_ERROR_DECODE)?;
                roots.push(LoadedCustomRoot { reqwest: cert, der });
            }
            if roots.is_empty() {
                return Err(anyhow!(CERTIFICATE_ERROR_DECODE));
            }
            Ok(roots)
        }
    }
}

fn load_custom_root_certificates(options: &HttpOptions) -> Result<Vec<LoadedCustomRoot>> {
    let mut custom_roots = Vec::new();

    if let Some(cert_der_path) = &options.der_root_certificate_path {
        let certs_der = load_custom_root_certificate(CertificateEncoding::Der, cert_der_path)
            .context("adding DER root certificate failed")?;
        custom_roots.extend(certs_der);
    }

    if let Some(cert_pem_path) = &options.pem_root_certificate_path {
        let certs_pem = load_custom_root_certificate(CertificateEncoding::Pem, cert_pem_path)
            .context("adding PEM root certificate failed")?;
        custom_roots.extend(certs_pem);
    }

    Ok(custom_roots)
}

fn build_rustls_bundled_root_store(
    custom_roots: &[LoadedCustomRoot],
) -> Result<rustls::RootCertStore> {
    let mut root_store = rustls::RootCertStore::empty();
    // Preserve Mozilla out-of-band name constraints (e.g. TUBITAK's `.tr` restriction).
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in custom_roots {
        root_store
            .add(root.der.clone())
            .context("adding custom root certificate to rustls store failed")?;
    }
    Ok(root_store)
}

fn default_rustls_crypto_provider() -> rustls::crypto::CryptoProvider {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        any(
            target_os = "linux",
            target_os = "macos",
            all(target_os = "windows", target_env = "msvc")
        )
    ))]
    {
        rustls::crypto::aws_lc_rs::default_provider()
    }

    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        any(
            target_os = "linux",
            target_os = "macos",
            all(target_os = "windows", target_env = "msvc")
        )
    )))]
    {
        rustls::crypto::ring::default_provider()
    }
}

fn build_rustls_bundled_config(custom_roots: &[LoadedCustomRoot]) -> Result<rustls::ClientConfig> {
    let root_store = build_rustls_bundled_root_store(custom_roots)?;
    let provider = std::sync::Arc::new(default_rustls_crypto_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configuring rustls protocol versions failed")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // Preserve HTTP/2 negotiation when using tls_backend_preconfigured().
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

fn load_unconstrained_bundled_mozilla_roots() -> Result<&'static [Certificate]> {
    static BUNDLED_ROOTS: std::sync::OnceLock<std::result::Result<Vec<Certificate>, String>> =
        std::sync::OnceLock::new();
    let roots = BUNDLED_ROOTS.get_or_init(|| {
        // native-tls cannot enforce out-of-band Mozilla name constraints, so omit
        // any bundled root that relies on them.
        let constrained_anchors: Vec<(&[u8], &[u8])> = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|anchor| anchor.name_constraints.is_some())
            .map(|anchor| {
                (
                    anchor.subject.as_ref(),
                    anchor.subject_public_key_info.as_ref(),
                )
            })
            .collect();

        let mut filtered = Vec::with_capacity(webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
        for cert_der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            let mut store = rustls::RootCertStore::empty();
            store
                .add(cert_der.clone())
                .map_err(|err| format!("parsing bundled Mozilla root certificate failed: {err}"))?;
            let is_constrained = store.roots.iter().any(|anchor| {
                constrained_anchors.contains(&(
                    anchor.subject.as_ref(),
                    anchor.subject_public_key_info.as_ref(),
                ))
            });
            if is_constrained {
                continue;
            }
            let cert = Certificate::from_der(cert_der.as_ref()).map_err(|err| {
                format!("loading bundled Mozilla root certificate failed: {err:#}")
            })?;
            filtered.push(cert);
        }

        Ok(filtered)
    });
    roots
        .as_ref()
        .map(Vec::as_slice)
        .map_err(|error| anyhow!("{error}"))
}

pub(crate) fn configure_tls(
    builder: ClientBuilder,
    options: &HttpOptions,
) -> Result<ClientBuilder> {
    options.validate()?;

    if options.tls_backend.is_none() && options.use_native_tls {
        static WARN_DEPRECATED_NATIVE_TLS: std::sync::Once = std::sync::Once::new();
        WARN_DEPRECATED_NATIVE_TLS.call_once(|| {
            eprintln!(
                "psonoci warning: --use-native-tls / use_native_tls is deprecated; use --tls-backend native (or tls_backend = \"native\") instead"
            );
        });
    }

    let custom_roots = load_custom_root_certificates(options)?;
    let root_store = options.tls_root_store.unwrap_or(TlsRootStore::Auto);
    let builder = builder
        .tls_danger_accept_invalid_certs(options.danger_disable_tls_verification)
        .tls_danger_accept_invalid_hostnames(options.danger_disable_tls_verification);

    let backend = resolve_tls_backend(options);
    let builder = match backend {
        ResolvedTlsBackend::Native => builder.tls_backend_native(),
        ResolvedTlsBackend::Rustls => {
            static INSTALL_PROVIDER: std::sync::Once = std::sync::Once::new();
            INSTALL_PROVIDER.call_once(|| {
                let _ = default_rustls_crypto_provider().install_default();
            });
            builder.tls_backend_rustls()
        }
    };

    #[cfg(target_os = "linux")]
    let root_store = match root_store {
        TlsRootStore::Auto | TlsRootStore::System => {
            let explicit = validate_linux_cert_env(backend)?;
            if explicit || options.danger_disable_tls_verification {
                TlsRootStore::System
            } else {
                linux_default_root_store(root_store, linux_has_system_roots(backend))?
            }
        }
        other => other,
    };

    // A preconfigured rustls client would replace reqwest's verification flags.
    if root_store == TlsRootStore::Bundled
        && backend == ResolvedTlsBackend::Rustls
        && !options.danger_disable_tls_verification
    {
        return Ok(builder.tls_backend_preconfigured(build_rustls_bundled_config(&custom_roots)?));
    }
    let roots = custom_roots.into_iter().map(|root| root.reqwest);
    if options.danger_disable_tls_verification {
        return Ok(builder.tls_certs_merge(roots));
    }
    match root_store {
        TlsRootStore::Auto | TlsRootStore::System => Ok(builder.tls_certs_merge(roots)),
        TlsRootStore::CustomOnly => Ok(builder.tls_certs_only(roots)),
        TlsRootStore::Bundled => {
            let bundled = load_unconstrained_bundled_mozilla_roots()?;
            Ok(builder.tls_certs_only(bundled.iter().cloned().chain(roots)))
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_linux_cert_env(backend: ResolvedTlsBackend) -> Result<bool> {
    // Check each explicit source before auto-discovery or a cached decision can
    // hide an error behind a second, working certificate source.
    let file = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from);
    let dirs = std::env::var_os("SSL_CERT_DIR");
    if let Some(path) = &file {
        validate_linux_cert_file(path, backend)
            .with_context(|| format!("failed to load SSL_CERT_FILE '{}'", path.display()))?;
    }
    if let Some(paths) = &dirs {
        for dir in std::env::split_paths(paths) {
            validate_linux_cert_dir(&dir, backend)
                .with_context(|| format!("failed to load SSL_CERT_DIR '{}'", dir.display()))?;
        }
    }
    Ok(file.is_some() || dirs.is_some())
}

#[cfg(target_os = "linux")]
fn validate_linux_cert_file(path: &std::path::Path, backend: ResolvedTlsBackend) -> Result<()> {
    if !path.metadata()?.is_file() {
        bail!("expected a regular certificate file");
    }
    match backend {
        ResolvedTlsBackend::Rustls => {
            let roots = rustls_native_certs::load_certs_from_paths(Some(path), None);
            validate_rustls_roots(roots)
        }
        ResolvedTlsBackend::Native => {
            // Use the same parser as native TLS, including OpenSSL trust attributes
            // in BEGIN TRUSTED CERTIFICATE blocks.
            use openssl::x509::store::{X509Lookup, X509StoreBuilder};
            let mut store = X509StoreBuilder::new()?;
            let file = path
                .to_str()
                .context("certificate path must be UTF-8 for OpenSSL")?;
            store
                .add_lookup(X509Lookup::file())?
                .load_cert_file(file, openssl::ssl::SslFiletype::PEM)?;
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_rustls_roots(roots: rustls_native_certs::CertificateResult) -> Result<()> {
    if let Some(error) = roots.errors.into_iter().next() {
        return Err(error.into());
    }
    let mut store = rustls::RootCertStore::empty();
    for cert in roots.certs {
        store.add(cert)?;
    }
    if store.is_empty() {
        bail!("no usable CA certificates found");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_linux_cert_dir(path: &std::path::Path, backend: ResolvedTlsBackend) -> Result<()> {
    if backend == ResolvedTlsBackend::Rustls {
        return validate_rustls_roots(rustls_native_certs::load_certs_from_paths(None, Some(path)));
    }
    // OpenSSL looks up CAs by subject hash (e.g. 0123abcd.0).
    let mut found = false;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some((hash, index)) = name.to_str().and_then(|s| s.split_once('.')) else {
            continue;
        };
        if hash.len() == 8
            && hash.bytes().all(|c| c.is_ascii_hexdigit())
            && index.parse::<u32>().is_ok()
        {
            validate_linux_cert_file(&entry.path(), backend)
                .with_context(|| format!("failed to load '{}'", entry.path().display()))?;
            found = true;
        }
    }
    if !found {
        bail!("no hashed CA certificates found (run openssl rehash)");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_has_system_roots(backend: ResolvedTlsBackend) -> bool {
    static RUSTLS_ROOTS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static NATIVE_ROOTS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    match backend {
        ResolvedTlsBackend::Rustls => {
            *RUSTLS_ROOTS.get_or_init(|| !rustls_native_certs::load_native_certs().certs.is_empty())
        }
        ResolvedTlsBackend::Native => *NATIVE_ROOTS.get_or_init(|| {
            let probe = openssl_probe::probe();
            probe
                .cert_file
                .is_some_and(|path| validate_linux_cert_file(&path, backend).is_ok())
                || probe
                    .cert_dir
                    .iter()
                    .any(|dir| validate_linux_cert_dir(dir, backend).is_ok())
        }),
    }
}

#[cfg(target_os = "linux")]
fn linux_default_root_store(requested: TlsRootStore, has_roots: bool) -> Result<TlsRootStore> {
    if has_roots {
        return Ok(TlsRootStore::System);
    }
    if requested == TlsRootStore::System {
        bail!(
            "no system root certificates found and bundled root certificate fallback is disabled (tls_root_store = \"system\")"
        );
    }
    Ok(TlsRootStore::Bundled)
}

pub fn make_request(
    http_options: &HttpOptions,
    url: Url,
    method: Method,
    json_body: Option<String>,
) -> Result<Vec<u8>> {
    let redirect_policy: Policy = match http_options.max_redirects {
        0 => Policy::none(),
        _ => Policy::limited(http_options.max_redirects),
    };

    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_NAME));

    let client_builder: ClientBuilder = Client::builder()
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(http_options.timeout as u64));

    let client = configure_tls(client_builder, http_options)?
        .build()
        .context("building reqwest client failed")?;

    let mut request_builder = client.request(method, url);

    if let Some(body) = json_body {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        request_builder = request_builder.body(body);
    }

    let response = request_builder
        .headers(headers)
        .send()
        .context("request failed")?;

    let status = response.status();

    if !status.is_success() {
        if status == reqwest::StatusCode::BAD_REQUEST
            && response.json::<Value>().ok().is_some_and(|body| {
                body.get("non_field_errors")
                    .and_then(Value::as_array)
                    .is_some_and(|errors| {
                        errors
                            .iter()
                            .any(|error| error.as_str() == Some("WRITE_DATE_MISMATCH"))
                    })
            })
        {
            bail!(
                "secret changed since it was read; reload it and reapply your change (WRITE_DATE_MISMATCH)"
            );
        }
        let reason = status.canonical_reason().unwrap_or("unknown").to_owned();
        return Err(anyhow!("{}: {}", status, reason));
    }

    let body_raw = response.bytes().context("read response body failed")?;

    let vec = body_raw.to_vec();

    Ok(vec)
}

fn build_endpoint_url(server_url: &Url, endpoint: &Endpoint) -> Result<Url> {
    let mut endpoint_url = server_url.clone();

    endpoint_url.set_path(server_url.path().trim_end_matches('/'));

    for segment in endpoint.as_str().split("/") {
        endpoint_url
            .path_segments_mut()
            .map_err(|_| anyhow!("cannot create endpoint url from server_url and endpoint path"))?
            .pop_if_empty()
            .push(segment.trim_start_matches("/"));
    }

    Ok(endpoint_url)
}

fn call_route<T>(server_url: &Url, http_options: &HttpOptions, route: Route<T>) -> Result<Vec<u8>>
where
    T: Serialize,
{
    let endpoint_url =
        build_endpoint_url(server_url, &route.endpoint).context("building endpoint url failed")?;

    let body = serde_json::to_string(&route.body)?;

    let response_raw: Vec<u8> = make_request(http_options, endpoint_url, route.method, Some(body))
        .context("make request failed")?;

    Ok(response_raw)
}

fn call_route_deserialize_response<T, U>(
    server_url: &Url,
    http_options: &HttpOptions,
    route: Route<T>,
) -> Result<U>
where
    T: Serialize,
    U: DeserializeOwned,
{
    let response_raw: Vec<u8> = call_route(server_url, http_options, route)?;

    // let response_string: String = String::from_utf8(response_raw.clone())?;

    // println!("{}", response_string);

    let body: U = serde_json::from_slice(response_raw.as_ref())
        .context("response body json deserialization failed")?;

    Ok(body)
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetSecretRequestBody {
    pub api_key_id: String,
    pub secret_id: String,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetSecretRequestBody {
    pub api_key_id: String,
    pub secret_id: String,
    pub data: String,
    pub data_nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_write_date: Option<DateTime<Utc>>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentVariable {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenericSecret {
    // website password
    pub website_password_url_filter: Option<String>,
    pub website_password_notes: Option<String>,
    pub website_password_password: Option<String>,
    pub website_password_username: Option<String>,
    pub website_password_url: Option<String>,
    pub website_password_title: Option<String>,
    pub website_password_totp_code: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u32_or_string")]
    pub website_password_totp_period: Option<u32>,
    pub website_password_totp_algorithm: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u32_or_string")]
    pub website_password_totp_digits: Option<u32>,

    // application password
    pub application_password_notes: Option<String>,
    pub application_password_password: Option<String>,
    pub application_password_username: Option<String>,
    pub application_password_title: Option<String>,

    // bookmark
    pub bookmark_url_filter: Option<String>,
    pub bookmark_notes: Option<String>,
    pub bookmark_url: Option<String>,
    pub bookmark_title: Option<String>,

    // mail gpg key
    pub mail_gpg_own_key_private: Option<String>,
    pub mail_gpg_own_key_public: Option<String>,
    pub mail_gpg_own_key_name: Option<String>,
    pub mail_gpg_own_key_email: Option<String>,
    pub mail_gpg_own_key_title: Option<String>,

    // notes
    pub note_notes: Option<String>,
    pub note_title: Option<String>,

    // identity
    pub identity_title: Option<String>,
    pub identity_first_name: Option<String>,
    pub identity_last_name: Option<String>,
    pub identity_company: Option<String>,
    pub identity_address: Option<String>,
    pub identity_city: Option<String>,
    pub identity_postal_code: Option<String>,
    pub identity_state: Option<String>,
    pub identity_country: Option<String>,
    pub identity_phone_number: Option<String>,
    pub identity_email: Option<String>,
    pub identity_notes: Option<String>,

    // environment variables
    pub environment_variables_title: Option<String>,
    pub environment_variables_notes: Option<String>,
    pub environment_variables_variables: Option<Vec<EnvironmentVariable>>,

    // ssh
    pub ssh_own_key_title: Option<String>,
    pub ssh_own_key_public: Option<String>,
    pub ssh_own_key_notes: Option<String>,
    pub ssh_own_key_private: Option<String>,

    // totp
    pub totp_title: Option<String>,
    pub totp_period: Option<u32>,
    pub totp_algorithm: Option<String>,
    pub totp_digits: Option<u32>,
    pub totp_code: Option<String>,
    pub totp_notes: Option<String>,

    // credit card
    pub credit_card_title: Option<String>,
    pub credit_card_number: Option<String>,
    pub credit_card_cvc: Option<String>,
    pub credit_card_name: Option<String>,
    pub credit_card_valid_through: Option<String>,
    pub credit_card_pin: Option<String>,
    pub credit_card_notes: Option<String>,

    // elster certificate
    pub elster_certificate_title: Option<String>,
    pub elster_certificate_file_content: Option<String>,
    pub elster_certificate_password: Option<String>,
    pub elster_certificate_retrieval_code: Option<String>,
    pub elster_certificate_notes: Option<String>,
}

// Older Psono native exports can store website TOTP settings as decimal strings.
// Keep the typed representation numeric; raw payload merging preserves the
// original spelling until a setting's value actually changes.
fn deserialize_optional_u32_or_string<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumberOrString {
        Number(u32),
        String(String),
    }
    match Option::<NumberOrString>::deserialize(deserializer)? {
        None => Ok(None),
        Some(NumberOrString::Number(value)) => Ok(Some(value)),
        Some(NumberOrString::String(value)) if value.is_empty() => Ok(None),
        Some(NumberOrString::String(value)) if value.bytes().all(|byte| byte.is_ascii_digit()) => {
            value.parse().map(Some).map_err(serde::de::Error::custom)
        }
        _ => Err(serde::de::Error::custom(
            "TOTP setting must be an unsigned 32-bit integer or decimal string",
        )),
    }
}

impl GenericSecret {
    pub fn new() -> Self {
        GenericSecret {
            application_password_notes: None,
            application_password_password: None,
            application_password_title: None,
            application_password_username: None,
            bookmark_notes: None,
            bookmark_title: None,
            bookmark_url: None,
            bookmark_url_filter: None,
            mail_gpg_own_key_email: None,
            mail_gpg_own_key_name: None,
            mail_gpg_own_key_private: None,
            mail_gpg_own_key_public: None,
            mail_gpg_own_key_title: None,
            note_notes: None,
            note_title: None,
            identity_title: None,
            identity_first_name: None,
            identity_last_name: None,
            identity_company: None,
            identity_address: None,
            identity_city: None,
            identity_postal_code: None,
            identity_state: None,
            identity_country: None,
            identity_phone_number: None,
            identity_email: None,
            identity_notes: None,
            website_password_notes: None,
            website_password_password: None,
            website_password_title: None,
            website_password_url: None,
            website_password_url_filter: None,
            website_password_username: None,
            website_password_totp_code: None,
            website_password_totp_period: None,
            website_password_totp_algorithm: None,
            website_password_totp_digits: None,
            environment_variables_notes: None,
            environment_variables_title: None,
            environment_variables_variables: None,
            ssh_own_key_title: None,
            ssh_own_key_public: None,
            ssh_own_key_notes: None,
            ssh_own_key_private: None,
            totp_title: None,
            totp_period: None,
            totp_algorithm: None,
            totp_digits: None,
            totp_code: None,
            totp_notes: None,
            credit_card_title: None,
            credit_card_number: None,
            credit_card_cvc: None,
            credit_card_name: None,
            credit_card_valid_through: None,
            credit_card_pin: None,
            credit_card_notes: None,
            elster_certificate_title: None,
            elster_certificate_file_content: None,
            elster_certificate_password: None,
            elster_certificate_retrieval_code: None,
            elster_certificate_notes: None,
        }
    }
}

impl Default for GenericSecret {
    fn default() -> Self {
        Self::new()
    }
}

// pub trait PsonoSecret: Sized {
//     fn from_generic_secret(s: &GenericSecret) -> Result<Self>;

//     fn as_json_string(&self) -> Result<String>;

//     fn get_secret_value(&self, value: SecretValueType) -> Result<String>;
// }

// #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// pub struct WebsiteSecret {
//     pub url_filter: String,
//     pub notes: String,
//     pub password: String,
//     pub username: String,
//     pub url: String,
//     pub title: String,
// }

// impl PsonoSecret for WebsiteSecret {
//     fn from_generic_secret(s: &GenericSecret) -> Result<Self> {
//         if s.website_password_notes.is_some()
//             || s.website_password_password.is_some()
//             || s.website_password_title.is_some()
//             || s.website_password_url.is_some()
//             || s.website_password_url_filter.is_some()
//             || s.website_password_username.is_some()
//         {
//             return Ok(WebsiteSecret {
//                 notes: s.website_password_notes.clone().unwrap(),
//                 password: s.website_password_password.clone().unwrap(),
//                 title: s.website_password_title.clone().unwrap(),
//                 url: s.website_password_url.clone().unwrap(),
//                 url_filter: s.website_password_url_filter.clone().unwrap(),
//                 username: s.website_password_username.clone().unwrap(),
//             });
//         } else {
//             return Err(anyhow!("not a website secret"));
//         }
//     }

//     fn as_json_string(&self) -> Result<String> {
//         serde_json::to_string(&self).map_err(|e| anyhow!(e))
//     }

//     fn get_secret_value(&self, value: SecretValueType) -> Result<String> {
//         // match value {
//         //     SecretValueType::json => Ok(self.as_json_string()?),
//         //     SecretValueType::notes => Ok(self.notes.clone()),
//         //     SecretValueType::password => {}
//         //     SecretValueType::title => {}
//         //     SecretValueType::url => {}
//         //     SecretValueType::url_filter => {}
//         //     SecretValueType::username => {}
//         //     SecretValueType::secret_type => {}
//         //     _ => Err(anyhow!(
//         //         "{} is not available in a {:?} secret",
//         //         value,
//         //         SecretValueTypeType::Website
//         //     )),
//         // }
//         todo!()
//     }
// }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SSHKey {
    pub key_private: Option<String>,
    pub key_public: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub company: Option<String>,
    pub address: Option<String>,
    pub city: Option<String>,
    pub postal_code: Option<String>,
    pub state: Option<String>,
    pub country: Option<String>,
    pub phone_number: Option<String>,
    pub email: Option<String>,
    pub notes: Option<String>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Totp {
    pub period: Option<u32>,
    pub algorithm: Option<String>,
    pub digits: Option<u32>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreditCard {
    pub number: Option<String>,
    pub cvc: Option<String>,
    pub name: Option<String>,
    pub valid_through: Option<String>,
    pub pin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElsterCertificate {
    pub file_content: Option<String>,
    pub password: Option<String>,
    pub retrieval_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct SecretPayload {
    json: SensitiveString,
    opaque: bool,
}

impl SecretPayload {
    fn is_hidden(payload: &Option<Self>) -> bool {
        payload.as_ref().is_none_or(|payload| !payload.opaque)
    }
}

impl Serialize for SecretPayload {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let value: Value =
            serde_json::from_str(self.json.expose_secret()).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SecretPayload {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        if !value.is_object() {
            return Err(serde::de::Error::custom(
                "raw secret payload must be an object",
            ));
        }
        Ok(Self {
            json: SensitiveString::from(
                serde_json::to_string(&value).map_err(serde::de::Error::custom)?,
            ),
            opaque: true,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Secret {
    pub url_filter: Option<String>,
    pub notes: Option<String>,
    pub password: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub title: Option<String>,
    pub secret_type: SecretType,

    pub gpg_key_private: Option<String>,
    pub gpg_key_public: Option<String>,
    pub gpg_key_name: Option<String>,
    pub gpg_key_email: Option<String>,

    pub identity: Option<Identity>,
    pub env_vars: Option<Vec<EnvironmentVariable>>,
    pub ssh_key: Option<SSHKey>,
    pub totp: Option<Totp>,
    pub credit_card: Option<CreditCard>,
    pub elster_certificate: Option<ElsterCertificate>,

    // Keep the original JSON so writes can preserve fields this client does not know.
    #[serde(
        rename = "raw",
        default,
        skip_serializing_if = "SecretPayload::is_hidden"
    )]
    raw_payload: Option<SecretPayload>,
    #[serde(skip)]
    write_date: Option<DateTime<Utc>>,
}

// Deserialize the public JSON format after discarding `raw` on supported types.
// The remote derive keeps the field conversions identical to Secret's fields.
#[derive(Deserialize)]
#[serde(remote = "Secret")]
struct SecretJson {
    url_filter: Option<String>,
    notes: Option<String>,
    password: Option<String>,
    username: Option<String>,
    url: Option<String>,
    title: Option<String>,
    secret_type: SecretType,
    gpg_key_private: Option<String>,
    gpg_key_public: Option<String>,
    gpg_key_name: Option<String>,
    gpg_key_email: Option<String>,
    identity: Option<Identity>,
    env_vars: Option<Vec<EnvironmentVariable>>,
    ssh_key: Option<SSHKey>,
    totp: Option<Totp>,
    credit_card: Option<CreditCard>,
    elster_certificate: Option<ElsterCertificate>,
    #[serde(rename = "raw", default)]
    raw_payload: Option<SecretPayload>,
    #[serde(skip)]
    write_date: Option<DateTime<Utc>>,
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let mut value = Value::deserialize(deserializer)?;
        if value.get("secret_type").and_then(Value::as_str) != Some("Unknown")
            && let Some(object) = value.as_object_mut()
        {
            object.remove("raw");
        }
        SecretJson::deserialize(value).map_err(serde::de::Error::custom)
    }
}

impl Secret {
    pub fn new(secret_type: SecretType) -> Secret {
        Secret {
            secret_type,
            gpg_key_email: None,
            gpg_key_name: None,
            gpg_key_private: None,
            gpg_key_public: None,
            identity: None,
            notes: None,
            password: None,
            title: None,
            url: None,
            url_filter: None,
            username: None,
            env_vars: None,
            ssh_key: None,
            totp: None,
            credit_card: None,
            elster_certificate: None,
            raw_payload: None,
            write_date: None,
        }
    }

    pub(crate) fn serialize_payload(&self) -> Result<String> {
        if self.secret_type == SecretType::Unknown {
            return self
                .raw_payload
                .as_ref()
                .map(|payload| payload.json.expose_secret().to_owned())
                .context("unsupported secret has no raw payload");
        }
        let mut current = serde_json::to_value(self.as_generic_secret())?;
        let Some(raw) = &self.raw_payload else {
            self.update_password_timestamp(current.as_object_mut().unwrap(), None);
            return Ok(serde_json::to_string(&current)?);
        };
        let mut original: Value = serde_json::from_str(raw.json.expose_secret())?;
        let previous = original.clone();
        let generic: GenericSecret = serde_json::from_value(original.clone())?;
        let baseline = <Self as DataTransform<GenericSecret, Self>>::transform(generic)?;
        let baseline = serde_json::to_value(baseline.as_generic_secret())?;
        let object = original
            .as_object_mut()
            .context("decrypted secret payload is not a JSON object")?;
        for (key, value) in current
            .as_object()
            .context("invalid typed secret payload")?
        {
            if baseline.get(key) != Some(value) {
                let value = if key == "environment_variables_variables" {
                    preserve_env_var_fields(object.get(key).unwrap_or(&Value::Null), value)
                } else {
                    value.clone()
                };
                object.insert(key.clone(), value);
            }
        }
        self.update_password_timestamp(object, previous.as_object());
        Ok(serde_json::to_string(&original)?)
    }

    fn update_password_timestamp(
        &self,
        content: &mut serde_json::Map<String, Value>,
        previous: Option<&serde_json::Map<String, Value>>,
    ) {
        let field = match self.secret_type {
            SecretType::Website => "website_password_password",
            SecretType::Application => "application_password_password",
            SecretType::ElsterCertificate => "elster_certificate_password",
            _ => return,
        };
        let password = |object: &serde_json::Map<String, Value>| {
            object
                .get(field)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        if content.get(field).is_none_or(Value::is_null)
            && !previous.is_some_and(|object| object.contains_key(field))
        {
            return;
        }
        let timestamp = if previous.is_none_or(|object| password(content) != password(object)) {
            Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        } else {
            previous
                .and_then(|object| object.get("password_modification_datetime"))
                .and_then(Value::as_str)
                .filter(|value| DateTime::parse_from_rfc3339(value).is_ok())
                .map(str::to_owned)
                .or_else(|| {
                    self.write_date
                        .map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
                })
        };
        if let Some(timestamp) = timestamp {
            content.insert(
                "password_modification_datetime".into(),
                Value::String(timestamp),
            );
        } else {
            content.remove("password_modification_datetime");
        }
    }

    pub fn as_generic_secret(&self) -> GenericSecret {
        let mut gs = GenericSecret::new();

        match self.secret_type {
            SecretType::Website => {
                gs.website_password_notes = self.notes.clone();
                gs.website_password_password = self.password.clone();
                gs.website_password_title = self.title.clone();
                gs.website_password_url = self.url.clone();
                gs.website_password_url_filter = self.url_filter.clone();
                gs.website_password_username = self.username.clone();
                if let Some(totp) = &self.totp {
                    gs.website_password_totp_code = totp.code.clone();
                    gs.website_password_totp_period = totp.period;
                    gs.website_password_totp_algorithm = totp.algorithm.clone();
                    gs.website_password_totp_digits = totp.digits;
                }
            }
            SecretType::Application => {
                gs.application_password_notes = self.notes.clone();
                gs.application_password_password = self.password.clone();
                gs.application_password_title = self.title.clone();
                gs.application_password_username = self.username.clone();
            }
            SecretType::Note => {
                gs.note_notes = self.notes.clone();
                gs.note_title = self.title.clone();
            }
            SecretType::Identity => {
                let identity = self.identity.as_ref().expect("identity must be set");

                gs.identity_title = self.title.clone().or_else(|| identity.title.clone());
                gs.identity_first_name = identity.first_name.clone();
                gs.identity_last_name = identity.last_name.clone();
                gs.identity_company = identity.company.clone();
                gs.identity_address = identity.address.clone();
                gs.identity_city = identity.city.clone();
                gs.identity_postal_code = identity.postal_code.clone();
                gs.identity_state = identity.state.clone();
                gs.identity_country = identity.country.clone();
                gs.identity_phone_number = identity.phone_number.clone();
                gs.identity_email = identity.email.clone();
                gs.identity_notes = self.notes.clone().or_else(|| identity.notes.clone());
            }
            SecretType::GPGKey => {
                gs.mail_gpg_own_key_email = self.gpg_key_email.clone();
                gs.mail_gpg_own_key_name = self.gpg_key_name.clone();
                gs.mail_gpg_own_key_private = self.gpg_key_private.clone();
                gs.mail_gpg_own_key_public = self.gpg_key_public.clone();
                gs.mail_gpg_own_key_title = self.title.clone();
            }
            SecretType::Bookmark => {
                gs.bookmark_notes = self.notes.clone();
                gs.bookmark_title = self.title.clone();
                gs.bookmark_url = self.url.clone();
                gs.bookmark_url_filter = self.url_filter.clone();
            }
            SecretType::EnvVars => {
                gs.environment_variables_notes = self.notes.clone();
                gs.environment_variables_title = self.title.clone();
                gs.environment_variables_variables = self.env_vars.clone();
            }
            SecretType::SSHKey => {
                let ssh_key = self.ssh_key.as_ref().expect("ssh_key must be set");

                gs.ssh_own_key_notes = self.notes.clone();
                gs.ssh_own_key_title = self.title.clone();
                gs.ssh_own_key_private = ssh_key.key_private.clone();
                gs.ssh_own_key_public = ssh_key.key_public.clone();
            }
            SecretType::Totp => {
                let totp = self.totp.as_ref().expect("totp must be set");

                gs.totp_notes = self.notes.clone();
                gs.totp_title = self.title.clone();
                gs.totp_period = totp.period;
                gs.totp_algorithm = totp.algorithm.clone();
                gs.totp_digits = totp.digits;
                gs.totp_code = totp.code.clone();
            }
            SecretType::CreditCard => {
                let cc = self.credit_card.as_ref().expect("credit_card must be set");

                gs.credit_card_notes = self.notes.clone();
                gs.credit_card_title = self.title.clone();
                gs.credit_card_number = cc.number.clone();
                gs.credit_card_cvc = cc.cvc.clone();
                gs.credit_card_name = cc.name.clone();
                gs.credit_card_valid_through = cc.valid_through.clone();
                gs.credit_card_pin = cc.pin.clone();
            }
            SecretType::ElsterCertificate => {
                let elster_certificate = self
                    .elster_certificate
                    .as_ref()
                    .expect("elster_certificate must be set");

                gs.elster_certificate_title = self.title.clone();
                gs.elster_certificate_file_content = elster_certificate.file_content.clone();
                gs.elster_certificate_password = elster_certificate.password.clone();
                gs.elster_certificate_retrieval_code = elster_certificate.retrieval_code.clone();
                gs.elster_certificate_notes = self.notes.clone();
            }
            SecretType::Unknown => {}
        }

        gs
    }

    pub fn as_json(&self) -> Option<String> {
        if self.secret_type == SecretType::Unknown {
            return self
                .raw_payload
                .as_ref()
                .map(|payload| payload.json.expose_secret().to_owned());
        }
        let value_raw = json!({
            "title": &self.title,
            "username": &self.username,
            "password": &self.password,
            "notes": &self.notes,
            "url": &self.url,
            "url_filter": &self.url_filter,
            "identity": &self.identity,
            "gpg_key_email": &self.gpg_key_email,
            "gpg_key_name": &self.gpg_key_name,
            "gpg_key_private": &self.gpg_key_private,
            "gpg_key_public": &self.gpg_key_public,
            "env_vars": &self.env_vars,
            "ssh_key": &self.ssh_key,
            "totp": &self.totp,
            "credit_card": &self.credit_card,
            "elster_certificate": &self.elster_certificate,
            "type": &self.secret_type.as_str(),
        });

        serde_json::to_string(&value_raw).ok()
    }

    pub fn get_value(self, value: &SecretValueType) -> Option<String> {
        match value {
            SecretValueType::json => self.as_json(),
            SecretValueType::notes => self.notes,
            SecretValueType::password => self.password,
            SecretValueType::title => self.title,
            SecretValueType::url => self.url,
            SecretValueType::url_filter => self.url_filter,
            SecretValueType::username => self.username,
            SecretValueType::identity_title => self.identity.and_then(|i| i.title),
            SecretValueType::identity_first_name => self.identity.and_then(|i| i.first_name),
            SecretValueType::identity_last_name => self.identity.and_then(|i| i.last_name),
            SecretValueType::identity_company => self.identity.and_then(|i| i.company),
            SecretValueType::identity_address => self.identity.and_then(|i| i.address),
            SecretValueType::identity_city => self.identity.and_then(|i| i.city),
            SecretValueType::identity_postal_code => self.identity.and_then(|i| i.postal_code),
            SecretValueType::identity_state => self.identity.and_then(|i| i.state),
            SecretValueType::identity_country => self.identity.and_then(|i| i.country),
            SecretValueType::identity_phone_number => self.identity.and_then(|i| i.phone_number),
            SecretValueType::identity_email => self.identity.and_then(|i| i.email),
            SecretValueType::identity_notes => self.identity.and_then(|i| i.notes),
            SecretValueType::gpg_key_email => self.gpg_key_email,
            SecretValueType::gpg_key_name => self.gpg_key_name,
            SecretValueType::gpg_key_private => self.gpg_key_private,
            SecretValueType::gpg_key_public => self.gpg_key_public,
            SecretValueType::secret_type => Some(self.secret_type.as_str().to_owned()),
            SecretValueType::env_vars => self.env_vars.and_then(|v| serde_json::to_string(&v).ok()),
            SecretValueType::ssh_key_public => self.ssh_key.and_then(|k| k.key_public),
            SecretValueType::ssh_key_private => self.ssh_key.and_then(|k| k.key_private),

            // TOTP
            SecretValueType::totp_period => self.totp.and_then(|t| t.period.map(|p| p.to_string())),
            SecretValueType::totp_algorithm => self.totp.and_then(|t| t.algorithm),
            SecretValueType::totp_digits => self.totp.and_then(|t| t.digits.map(|d| d.to_string())),
            SecretValueType::totp_code => self.totp.and_then(|t| t.code),

            // CreditCard
            SecretValueType::credit_card_number => self.credit_card.and_then(|c| c.number),
            SecretValueType::credit_card_cvc => self.credit_card.and_then(|c| c.cvc),
            SecretValueType::credit_card_name => self.credit_card.and_then(|c| c.name),
            SecretValueType::credit_card_valid_through => {
                self.credit_card.and_then(|c| c.valid_through)
            }
            SecretValueType::credit_card_pin => self.credit_card.and_then(|c| c.pin),

            // ElsterCertificate
            SecretValueType::elster_certificate_file_content => {
                self.elster_certificate.and_then(|e| e.file_content)
            }
            SecretValueType::elster_certificate_password => {
                self.elster_certificate.and_then(|e| e.password)
            }
            SecretValueType::elster_certificate_retrieval_code => {
                self.elster_certificate.and_then(|e| e.retrieval_code)
            }
        }
    }

    pub fn set_value(&mut self, secret_value_type: &SecretValueType, value: String) -> Result<()> {
        if self.secret_type == SecretType::Website
            && matches!(
                secret_value_type,
                SecretValueType::totp_code
                    | SecretValueType::totp_period
                    | SecretValueType::totp_algorithm
                    | SecretValueType::totp_digits
            )
        {
            self.totp.get_or_insert_with(Totp::default);
        }
        match (&self.secret_type, secret_value_type) {
            // WEBSITE
            (_, SecretValueType::json) => {
                return Err(anyhow!(SECRET_KEY_SET_WITH_JSON_NOT_YET_SUPPORTED));
            }
            (SecretType::Website, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::Website, SecretValueType::password) => self.password = Some(value),
            (SecretType::Website, SecretValueType::title) => self.title = Some(value),
            (SecretType::Website, SecretValueType::url) => self.url = Some(value),
            (SecretType::Website, SecretValueType::url_filter) => self.url_filter = Some(value),
            (SecretType::Website, SecretValueType::username) => self.username = Some(value),
            // APPLICATION
            (SecretType::Application, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::Application, SecretValueType::password) => self.password = Some(value),
            (SecretType::Application, SecretValueType::title) => self.title = Some(value),
            (SecretType::Application, SecretValueType::username) => self.username = Some(value),
            // NOTE
            (SecretType::Note, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::Note, SecretValueType::title) => self.title = Some(value),
            // IDENTITY
            (SecretType::Identity, SecretValueType::title) => {
                self.title = Some(value.clone());
                if let Some(identity) = &mut self.identity {
                    identity.title = Some(value);
                } else {
                    return Err(anyhow!("Identity is None when trying to set title"));
                }
            }
            (SecretType::Identity, SecretValueType::notes) => {
                self.notes = Some(value.clone());
                if let Some(identity) = &mut self.identity {
                    identity.notes = Some(value);
                } else {
                    return Err(anyhow!("Identity is None when trying to set notes"));
                }
            }
            (SecretType::Identity, SecretValueType::identity_title) => {
                self.title = Some(value.clone());
                if let Some(identity) = &mut self.identity {
                    identity.title = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_title"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_first_name) => {
                if let Some(identity) = &mut self.identity {
                    identity.first_name = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_first_name"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_last_name) => {
                if let Some(identity) = &mut self.identity {
                    identity.last_name = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_last_name"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_company) => {
                if let Some(identity) = &mut self.identity {
                    identity.company = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_company"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_address) => {
                if let Some(identity) = &mut self.identity {
                    identity.address = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_address"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_city) => {
                if let Some(identity) = &mut self.identity {
                    identity.city = Some(value);
                } else {
                    return Err(anyhow!("Identity is None when trying to set identity_city"));
                }
            }
            (SecretType::Identity, SecretValueType::identity_postal_code) => {
                if let Some(identity) = &mut self.identity {
                    identity.postal_code = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_postal_code"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_state) => {
                if let Some(identity) = &mut self.identity {
                    identity.state = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_state"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_country) => {
                if let Some(identity) = &mut self.identity {
                    identity.country = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_country"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_phone_number) => {
                if let Some(identity) = &mut self.identity {
                    identity.phone_number = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_phone_number"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_email) => {
                if let Some(identity) = &mut self.identity {
                    identity.email = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_email"
                    ));
                }
            }
            (SecretType::Identity, SecretValueType::identity_notes) => {
                self.notes = Some(value.clone());
                if let Some(identity) = &mut self.identity {
                    identity.notes = Some(value);
                } else {
                    return Err(anyhow!(
                        "Identity is None when trying to set identity_notes"
                    ));
                }
            }
            // GPGKey
            (SecretType::GPGKey, SecretValueType::title) => self.title = Some(value),
            (SecretType::GPGKey, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::GPGKey, SecretValueType::gpg_key_name) => self.gpg_key_name = Some(value),
            (SecretType::GPGKey, SecretValueType::gpg_key_private) => {
                self.gpg_key_private = Some(value)
            }
            (SecretType::GPGKey, SecretValueType::gpg_key_public) => {
                self.gpg_key_public = Some(value)
            }
            // Bookmark
            (SecretType::Bookmark, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::Bookmark, SecretValueType::title) => self.title = Some(value),
            (SecretType::Bookmark, SecretValueType::url) => self.url = Some(value),
            (SecretType::Bookmark, SecretValueType::url_filter) => self.url_filter = Some(value),
            // EnvVars
            (SecretType::EnvVars, SecretValueType::title) => self.title = Some(value),
            (SecretType::EnvVars, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::EnvVars, SecretValueType::env_vars) => {
                let env_vars: Vec<EnvironmentVariable> = serde_json::from_str(&value)
                    .context("env_vars could not be decoded from json")?;
                self.env_vars = Some(env_vars);
            }
            // SSHKey
            (SecretType::SSHKey, SecretValueType::title) => self.title = Some(value),
            (SecretType::SSHKey, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::SSHKey, SecretValueType::ssh_key_private) => {
                if let Some(ssh_key) = &mut self.ssh_key {
                    ssh_key.key_private = Some(value);
                } else {
                    return Err(anyhow!("SSHKey is None when trying to set ssh_key_private"));
                }
            }
            (SecretType::SSHKey, SecretValueType::ssh_key_public) => {
                if let Some(ssh_key) = &mut self.ssh_key {
                    ssh_key.key_public = Some(value);
                } else {
                    return Err(anyhow!("SSHKey is None when trying to set ssh_key_public"));
                }
            }
            // TOTP
            (SecretType::Totp, SecretValueType::title) => self.title = Some(value),
            (SecretType::Totp, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::Totp | SecretType::Website, SecretValueType::totp_period) => {
                if let Some(totp) = &mut self.totp {
                    match value.parse() {
                        Ok(0) => bail!("TOTP period must be greater than zero"),
                        Ok(parsed) => totp.period = Some(parsed),
                        Err(_) => {
                            return Err(anyhow!(
                                "Failed to parse totp period as a number from the provided value"
                            ));
                        }
                    }
                } else {
                    return Err(anyhow!("TOTP is None when trying to set totp_period"));
                }
            }
            (SecretType::Totp | SecretType::Website, SecretValueType::totp_algorithm) => {
                if let Some(totp) = &mut self.totp {
                    if !is_valid_totp_algorithm(&value) {
                        bail!("Invalid algorithm. Only SHA1, SHA256, or SHA512 are allowed");
                    }

                    totp.algorithm = Some(value);
                } else {
                    return Err(anyhow!("TOTP is None when trying to set totp_algorithm"));
                }
            }
            (SecretType::Totp | SecretType::Website, SecretValueType::totp_digits) => {
                if let Some(totp) = &mut self.totp {
                    match value.parse::<u32>() {
                        Ok(parsed) => {
                            if !is_valid_totp_digit(parsed) {
                                bail!(
                                    "Invalid number of digits. Only 6, 7, or 8 digits are allowed"
                                );
                            }

                            totp.digits = Some(parsed)
                        }
                        Err(_) => {
                            return Err(anyhow!(
                                "Failed to parse totp digits as a number from the provided value"
                            ));
                        }
                    }
                } else {
                    return Err(anyhow!("TOTP is None when trying to set totp_digits"));
                }
            }
            (SecretType::Totp | SecretType::Website, SecretValueType::totp_code) => {
                if let Some(totp) = &mut self.totp {
                    totp.code = Some(value);
                } else {
                    return Err(anyhow!("TOTP is None when trying to set totp_code"));
                }
            }
            // CreditCard
            (SecretType::CreditCard, SecretValueType::title) => self.title = Some(value),
            (SecretType::CreditCard, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::CreditCard, SecretValueType::credit_card_number) => {
                if let Some(credit_card) = &mut self.credit_card {
                    credit_card.number = Some(value);
                } else {
                    return Err(anyhow!(
                        "CreditCard is None when trying to set credit_card_number"
                    ));
                }
            }
            (SecretType::CreditCard, SecretValueType::credit_card_cvc) => {
                if let Some(credit_card) = &mut self.credit_card {
                    credit_card.cvc = Some(value);
                } else {
                    return Err(anyhow!(
                        "CreditCard is None when trying to set credit_card_cvc"
                    ));
                }
            }
            (SecretType::CreditCard, SecretValueType::credit_card_name) => {
                if let Some(credit_card) = &mut self.credit_card {
                    credit_card.name = Some(value);
                } else {
                    return Err(anyhow!(
                        "CreditCard is None when trying to set credit_card_name"
                    ));
                }
            }
            (SecretType::CreditCard, SecretValueType::credit_card_valid_through) => {
                if let Some(credit_card) = &mut self.credit_card {
                    credit_card.valid_through = Some(value);
                } else {
                    return Err(anyhow!(
                        "CreditCard is None when trying to set credit_card_valid_through"
                    ));
                }
            }
            (SecretType::CreditCard, SecretValueType::credit_card_pin) => {
                if let Some(credit_card) = &mut self.credit_card {
                    credit_card.pin = Some(value);
                } else {
                    return Err(anyhow!(
                        "CreditCard is None when trying to set credit_card_pin"
                    ));
                }
            }
            // ElsterCertificate
            (SecretType::ElsterCertificate, SecretValueType::title) => self.title = Some(value),
            (SecretType::ElsterCertificate, SecretValueType::notes) => self.notes = Some(value),
            (SecretType::ElsterCertificate, SecretValueType::elster_certificate_file_content) => {
                if let Some(elster_certificate) = &mut self.elster_certificate {
                    elster_certificate.file_content = Some(value);
                } else {
                    return Err(anyhow!(
                        "ElsterCertificate is None when trying to set elster_certificate_file_content"
                    ));
                }
            }
            (SecretType::ElsterCertificate, SecretValueType::elster_certificate_password) => {
                if let Some(elster_certificate) = &mut self.elster_certificate {
                    elster_certificate.password = Some(value);
                } else {
                    return Err(anyhow!(
                        "ElsterCertificate is None when trying to set elster_certificate_password"
                    ));
                }
            }
            (SecretType::ElsterCertificate, SecretValueType::elster_certificate_retrieval_code) => {
                if let Some(elster_certificate) = &mut self.elster_certificate {
                    elster_certificate.retrieval_code = Some(value);
                } else {
                    return Err(anyhow!(
                        "ElsterCertificate is None when trying to set elster_certificate_retrieval_code"
                    ));
                }
            }
            (_, _) => {
                return Err(anyhow!(
                    "cannot set {:?} for {:?}",
                    secret_value_type,
                    self.secret_type
                ));
            }
        }

        Ok(())
    }
}

fn preserve_env_var_fields(original: &Value, current: &Value) -> Value {
    let (Some(original), Some(current)) = (original.as_array(), current.as_array()) else {
        return current.clone();
    };
    let mut used = vec![false; original.len()];
    Value::Array(
        current
            .iter()
            .map(|entry| {
                let matched = original
                    .iter()
                    .enumerate()
                    .position(|(index, old)| !used[index] && old.get("key") == entry.get("key"));
                let Some(index) = matched else {
                    return entry.clone();
                };
                used[index] = true;
                let mut merged = original[index].clone();
                if let (Some(merged), Some(fields)) = (merged.as_object_mut(), entry.as_object()) {
                    merged.extend(
                        fields
                            .iter()
                            .map(|(key, value)| (key.clone(), value.clone())),
                    );
                }
                merged
            })
            .collect(),
    )
}

impl DataTransform<Value, Secret> for Secret {
    fn transform(value: Value) -> Result<Self> {
        if !value.is_object() {
            bail!("decrypted secret payload is not a JSON object");
        }
        let raw_payload = SensitiveString::from(serde_json::to_string(&value)?);
        let generic: GenericSecret = serde_json::from_value(value)
            .context("parsing decrypted secret payload fields failed")?;
        let mut secret = <Self as DataTransform<GenericSecret, Self>>::transform(generic)?;
        secret.raw_payload = Some(SecretPayload {
            json: raw_payload,
            opaque: secret.secret_type == SecretType::Unknown,
        });
        Ok(secret)
    }
}

impl DataTransform<GenericSecret, Secret> for Secret {
    fn transform(s: GenericSecret) -> Result<Self> {
        if s.application_password_notes.is_some()
            || s.application_password_password.is_some()
            || s.application_password_username.is_some()
            || s.application_password_title.is_some()
        {
            let mut secret = Secret::new(SecretType::Application);

            secret.notes = s.application_password_notes;
            secret.password = s.application_password_password;
            secret.title = s.application_password_title;
            secret.username = s.application_password_username;

            return Ok(secret);
        }

        if s.website_password_notes.is_some()
            || s.website_password_password.is_some()
            || s.website_password_title.is_some()
            || s.website_password_url.is_some()
            || s.website_password_url_filter.is_some()
            || s.website_password_username.is_some()
            || s.website_password_totp_code.is_some()
            || s.website_password_totp_period.is_some()
            || s.website_password_totp_algorithm.is_some()
            || s.website_password_totp_digits.is_some()
        {
            let mut secret = Secret::new(SecretType::Website);

            secret.notes = s.website_password_notes;
            secret.password = s.website_password_password;
            secret.title = s.website_password_title;
            secret.url = s.website_password_url;
            secret.url_filter = s.website_password_url_filter;
            secret.username = s.website_password_username;
            if s.website_password_totp_code.is_some()
                || s.website_password_totp_period.is_some()
                || s.website_password_totp_algorithm.is_some()
                || s.website_password_totp_digits.is_some()
            {
                secret.totp = Some(Totp {
                    code: s.website_password_totp_code,
                    period: s.website_password_totp_period,
                    algorithm: s.website_password_totp_algorithm,
                    digits: s.website_password_totp_digits,
                });
            }

            return Ok(secret);
        }

        if s.bookmark_url_filter.is_some()
            || s.bookmark_notes.is_some()
            || s.bookmark_url.is_some()
            || s.bookmark_title.is_some()
        {
            let mut secret = Secret::new(SecretType::Bookmark);
            secret.notes = s.bookmark_notes;
            secret.title = s.bookmark_title;
            secret.url = s.bookmark_url;
            secret.url_filter = s.bookmark_url_filter;

            return Ok(secret);
        }

        if s.note_notes.is_some() || s.note_title.is_some() {
            let mut secret = Secret::new(SecretType::Note);

            secret.notes = s.note_notes;
            secret.title = s.note_title;

            return Ok(secret);
        }

        if s.identity_title.is_some()
            || s.identity_first_name.is_some()
            || s.identity_last_name.is_some()
            || s.identity_company.is_some()
            || s.identity_address.is_some()
            || s.identity_city.is_some()
            || s.identity_postal_code.is_some()
            || s.identity_state.is_some()
            || s.identity_country.is_some()
            || s.identity_phone_number.is_some()
            || s.identity_email.is_some()
            || s.identity_notes.is_some()
        {
            let mut secret = Secret::new(SecretType::Identity);

            secret.title = s.identity_title.clone();
            secret.notes = s.identity_notes.clone();
            secret.identity = Some(Identity {
                title: s.identity_title,
                first_name: s.identity_first_name,
                last_name: s.identity_last_name,
                company: s.identity_company,
                address: s.identity_address,
                city: s.identity_city,
                postal_code: s.identity_postal_code,
                state: s.identity_state,
                country: s.identity_country,
                phone_number: s.identity_phone_number,
                email: s.identity_email,
                notes: s.identity_notes,
            });

            return Ok(secret);
        }

        if s.mail_gpg_own_key_private.is_some()
            || s.mail_gpg_own_key_public.is_some()
            || s.mail_gpg_own_key_name.is_some()
            || s.mail_gpg_own_key_email.is_some()
            || s.mail_gpg_own_key_title.is_some()
        {
            let mut secret = Secret::new(SecretType::GPGKey);

            secret.gpg_key_email = s.mail_gpg_own_key_email;
            secret.gpg_key_name = s.mail_gpg_own_key_name;
            secret.gpg_key_private = s.mail_gpg_own_key_private;
            secret.gpg_key_public = s.mail_gpg_own_key_public;
            secret.title = s.mail_gpg_own_key_title;

            return Ok(secret);
        }

        if s.environment_variables_notes.is_some()
            || s.environment_variables_title.is_some()
            || s.environment_variables_variables.is_some()
        {
            let mut secret = Secret::new(SecretType::EnvVars);

            secret.env_vars = s.environment_variables_variables;
            secret.notes = s.environment_variables_notes;
            secret.title = s.environment_variables_title;

            return Ok(secret);
        }

        if s.ssh_own_key_notes.is_some()
            || s.ssh_own_key_private.is_some()
            || s.ssh_own_key_public.is_some()
            || s.ssh_own_key_title.is_some()
        {
            let mut secret = Secret::new(SecretType::SSHKey);

            secret.title = s.ssh_own_key_title;
            secret.notes = s.ssh_own_key_notes;
            secret.ssh_key = Some(SSHKey {
                key_private: s.ssh_own_key_private,
                key_public: s.ssh_own_key_public,
            });

            return Ok(secret);
        }

        if s.totp_title.is_some()
            || s.totp_period.is_some()
            || s.totp_algorithm.is_some()
            || s.totp_digits.is_some()
            || s.totp_code.is_some()
            || s.totp_notes.is_some()
        {
            let mut secret = Secret::new(SecretType::Totp);
            secret.title = s.totp_title;
            secret.totp = Some(Totp {
                period: s.totp_period,
                algorithm: s.totp_algorithm,
                digits: s.totp_digits,
                code: s.totp_code,
            });
            secret.notes = s.totp_notes;

            return Ok(secret);
        }

        // Credit Card
        if s.credit_card_title.is_some()
            || s.credit_card_number.is_some()
            || s.credit_card_cvc.is_some()
            || s.credit_card_name.is_some()
            || s.credit_card_valid_through.is_some()
            || s.credit_card_pin.is_some()
            || s.credit_card_notes.is_some()
        {
            let mut secret = Secret::new(SecretType::CreditCard);
            secret.title = s.credit_card_title;
            secret.credit_card = Some(CreditCard {
                number: s.credit_card_number,
                cvc: s.credit_card_cvc,
                name: s.credit_card_name,
                valid_through: s.credit_card_valid_through,
                pin: s.credit_card_pin,
            });
            secret.notes = s.credit_card_notes;

            return Ok(secret);
        }

        if s.elster_certificate_file_content.is_some()
            || s.elster_certificate_notes.is_some()
            || s.elster_certificate_password.is_some()
            || s.elster_certificate_title.is_some()
            || s.elster_certificate_retrieval_code.is_some()
        {
            let mut secret = Secret::new(SecretType::ElsterCertificate);
            secret.title = s.elster_certificate_title;
            secret.elster_certificate = Some(ElsterCertificate {
                file_content: s.elster_certificate_file_content,
                retrieval_code: s.elster_certificate_retrieval_code,
                password: s.elster_certificate_password,
            });
            secret.notes = s.elster_certificate_notes;

            return Ok(secret);
        }

        Ok(Secret::new(SecretType::Unknown))
    }
}

pub fn get_secret(secret_id: &Uuid, config: &Config) -> Result<(Secret, SensitiveString)> {
    let body = GetSecretRequestBody {
        api_key_id: config
            .psono_settings
            .api_key_id
            .hyphenated()
            .to_string()
            .to_lowercase(),
        secret_id: secret_id.hyphenated().to_string().to_lowercase(),
    };

    let request = Route {
        method: Method::POST,
        endpoint: Endpoint::ApiKeyAccessSecret,
        body,
    };

    let psono_response: EncryptedResponse = call_route_deserialize_response(
        &config.psono_settings.server_url,
        &config.http_options,
        request,
    )
    .context("get secret api call failed")?;

    let (mut secret, secret_key_hex) = psono_response
        .open::<Value, Secret>(&config.psono_settings.api_secret_key_hex)
        .context("get secret decryption failed")?;
    secret.write_date = psono_response.write_date;

    Ok((secret, secret_key_hex))
}

pub fn set_secret(
    secret_id: &Uuid,
    config: &Config,
    secret: &Secret,
    secret_key_hex: &SensitiveString,
) -> Result<()> {
    if secret.secret_type == SecretType::Unknown {
        bail!("updating an unsupported secret type is not supported");
    }
    let nonce_hex = create_nonce_hex();
    let plaintext = Zeroizing::new(
        secret
            .serialize_payload()
            .context("serializing secret failed")?,
    );

    let secret_encrypted_hex = seal_secret_box_hex(
        plaintext.as_bytes(),
        &nonce_hex,
        secret_key_hex.expose_secret(),
    )
    .context("encrypting secret failed")?;

    let body = SetSecretRequestBody {
        api_key_id: config
            .psono_settings
            .api_key_id
            .hyphenated()
            .to_string()
            .to_lowercase(),
        secret_id: secret_id.hyphenated().to_string().to_lowercase(),
        data: secret_encrypted_hex,
        data_nonce: nonce_hex,
        old_write_date: secret.write_date,
    };

    let request = Route {
        method: Method::PUT,
        endpoint: Endpoint::ApiKeyAccessSecret,
        body,
    };

    call_route(
        &config.psono_settings.server_url,
        &config.http_options,
        request,
    )
    .context("set secret api call failed")?;

    Ok(())
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectApiKeyRequest {
    pub api_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeySecret {
    #[serde(rename = "secret_id")]
    pub secret_id: Uuid,
    #[serde(rename = "write_date")]
    pub write_date: DateTime<Utc>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiKeySecretMetaData {
    pub write_date: DateTime<Utc>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectApiKeyResponse {
    pub allow_insecure_access: bool,
    pub restrict_to_secrets: bool,
    pub read: bool,
    pub write: bool,
    pub api_key_secrets: Vec<ApiKeySecret>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiKeyInfo {
    pub allow_insecure_access: bool,
    pub restrict_to_secrets: bool,
    pub read: bool,
    pub write: bool,
    pub num_api_key_secrets: usize,
    pub api_key_secrets: Vec<Uuid>,
    pub api_key_secrets_meta_data: HashMap<Uuid, ApiKeySecretMetaData>,
}

impl ApiKeyInfo {
    pub fn from_inspect_api_key_response(r: InspectApiKeyResponse) -> Self {
        let api_key_secrets: Vec<Uuid> = r.api_key_secrets.iter().map(|s| s.secret_id).collect();

        let api_key_secrets_meta_data: HashMap<Uuid, ApiKeySecretMetaData> = r
            .api_key_secrets
            .into_iter()
            .map(|s| {
                let meta_data: ApiKeySecretMetaData = ApiKeySecretMetaData {
                    write_date: s.write_date,
                };

                (s.secret_id, meta_data)
            })
            .collect();

        let num_api_key_secrets = api_key_secrets.len();

        Self {
            allow_insecure_access: r.allow_insecure_access,
            api_key_secrets,
            api_key_secrets_meta_data,
            num_api_key_secrets,
            read: r.read,
            restrict_to_secrets: r.restrict_to_secrets,
            write: r.write,
        }
    }
}

pub fn api_key_info(config: &Config) -> Result<ApiKeyInfo> {
    let body = InspectApiKeyRequest {
        api_key_id: config
            .psono_settings
            .api_key_id
            .hyphenated()
            .to_string()
            .to_lowercase(),
    };

    let request = Route {
        method: Method::POST,
        endpoint: Endpoint::ApiKeyInspect,
        body,
    };

    let response: InspectApiKeyResponse = call_route_deserialize_response(
        &config.psono_settings.server_url,
        &config.http_options,
        request,
    )
    .context("inspect api call failed")?;

    let api_key_info = ApiKeyInfo::from_inspect_api_key_response(response);

    Ok(api_key_info)
}

pub fn api_key_get_secrets(config: &Config) -> Result<HashMap<Uuid, Secret>> {
    api_key_get_secrets_filtered(config, None)
}

pub fn api_key_get_secrets_filtered(
    config: &Config,
    filter: Option<&[Uuid]>,
) -> Result<HashMap<Uuid, Secret>> {
    let api_key_info = api_key_info(config).context("inspect api key call failed")?;

    api_key_info
        .api_key_secrets
        .into_par_iter()
        .filter(|id| filter.is_none_or(|ids| ids.contains(id)))
        .map(|id| {
            Ok((
                id,
                get_secret(&id, config)
                    .context(format!("get secret for {} failed", &id))?
                    .0,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use lazy_static::lazy_static;

    use super::*;
    use crate::config::PsonoSettings;

    static BAD_SSL_UNTRUSTED_ROOT_URL: &str = "https://untrusted-root.badssl.com/";
    static BAD_SSL_EXPIRED_URL: &str = "https://expired.badssl.com/";

    lazy_static! {
        static ref BAD_SSL_UNTRUSTED_CA_PEM_CERT_PATHS: Vec<&'static str> =
            vec!["test_files", "untrusted-root.badssl.com_ca.pem"];
    }

    pub fn debug_psono_settings() -> PsonoSettings {
        PsonoSettings {
            api_key_id: Uuid::parse_str("d65eda03-2362-498e-b9d6-8b34025572ab")
                .expect("debug uuid parsing failed"),
            api_secret_key_hex: SensitiveString::from(
                "dc6e4d49390041e6ac6e96493aac300fa7327f9d6d71b58cd161ea17da164fbf",
            ),
            server_url: Url::parse("https://psono.pw/server").expect("debug url parsing failed"),
        }
    }

    pub fn debug_http_options() -> HttpOptions {
        HttpOptions {
            danger_disable_tls_verification: false,
            der_root_certificate_path: None,
            max_redirects: 0,
            pem_root_certificate_path: None,
            timeout: 60,
            use_native_tls: false,
            tls_backend: None,
            tls_root_store: None,
        }
    }

    pub fn get_bad_ssl_cert_path() -> PathBuf {
        let mut cert_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

        BAD_SSL_UNTRUSTED_CA_PEM_CERT_PATHS
            .iter()
            .for_each(|p| cert_path.push(*p));

        cert_path
    }

    fn debug_identity_secret() -> Secret {
        let mut secret = Secret::new(SecretType::Identity);
        secret.title = Some("Jane Doe".to_string());
        secret.notes = Some("employee badge holder".to_string());
        secret.identity = Some(Identity {
            title: Some("Jane Doe".to_string()),
            first_name: Some("Jane".to_string()),
            last_name: Some("Doe".to_string()),
            company: Some("ACME".to_string()),
            address: Some("123 Main St".to_string()),
            city: Some("Berlin".to_string()),
            postal_code: Some("10115".to_string()),
            state: Some("Berlin".to_string()),
            country: Some("DE".to_string()),
            phone_number: Some("+49 30 123456".to_string()),
            email: Some("jane@example.com".to_string()),
            notes: Some("employee badge holder".to_string()),
        });
        secret
    }

    #[allow(dead_code)]
    pub fn debug_api_settings() -> Config {
        Config {
            psono_settings: debug_psono_settings(),
            http_options: debug_http_options(),
        }
    }

    #[test]
    #[allow(non_snake_case)]
    fn parse_url__valid__url() {
        let result = parse_url("https://psono.pw/server");

        assert!(result.is_ok());

        let url = result.unwrap();

        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("psono.pw"));
        assert_eq!(url.port(), None);
        assert_eq!(url.path(), "/server");
    }

    #[test]
    #[allow(non_snake_case)]
    fn parse_url__invalid_scheme() {
        let result = parse_url("ftp://psono.pw/server");

        assert!(result.is_err());

        assert_eq!(
            result.unwrap_err().to_string().as_str(),
            PARSE_URL_ERROR_INVALID_SCHEME
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn parse_url__invalid_port() {
        let result = parse_url("https://psono.pw:66000/server");

        assert!(result.is_err());

        assert_eq!(
            result.unwrap_err().to_string(),
            url::ParseError::InvalidPort.to_string()
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn build_url_simple_server_build_valid() {
        let expected = Url::from_str("https://psono.pw/api-key-access/secret/").unwrap();

        let server_url = Url::from_str("https://psono.pw").unwrap();

        let endpoint_url = build_endpoint_url(&server_url, &Endpoint::ApiKeyAccessSecret);

        assert!(endpoint_url.is_ok());

        assert_eq!(endpoint_url.unwrap(), expected);
    }

    #[test]
    #[allow(non_snake_case)]
    fn build_url_no_trailing_slash_build_valid() {
        let expected = Url::from_str("https://psono.pw/backend/api-key-access/secret/").unwrap();

        let server_url = Url::from_str("https://psono.pw/backend").unwrap();

        let endpoint_url = build_endpoint_url(&server_url, &Endpoint::ApiKeyAccessSecret);

        assert!(endpoint_url.is_ok());

        assert_eq!(endpoint_url.unwrap(), expected);
    }

    #[test]
    #[allow(non_snake_case)]
    fn build_url_one_trailing_slash_build_valid() {
        let expected = Url::from_str("https://psono.pw/backend/api-key-access/secret/").unwrap();

        let server_url = Url::from_str("https://psono.pw/backend/").unwrap();

        let endpoint_url = build_endpoint_url(&server_url, &Endpoint::ApiKeyAccessSecret);

        assert!(endpoint_url.is_ok());

        assert_eq!(endpoint_url.unwrap(), expected);
    }

    #[test]
    #[allow(non_snake_case)]
    fn build_url_many_trailing_slashes_build_valid() {
        let expected = Url::from_str("https://psono.pw/backend/api-key-access/secret/").unwrap();

        let server_url = Url::from_str("https://psono.pw/backend//").unwrap();

        let endpoint_url = build_endpoint_url(&server_url, &Endpoint::ApiKeyAccessSecret);

        assert!(endpoint_url.is_ok());

        assert_eq!(endpoint_url.unwrap(), expected);
    }

    #[test]
    #[allow(non_snake_case)]
    fn load_root_certificate__pem_success() {
        let cert_path = get_bad_ssl_cert_path();

        let result = load_custom_root_certificate(CertificateEncoding::Pem, &cert_path);

        assert!(result.is_ok())
    }

    #[test]
    #[allow(non_snake_case)]
    fn load_root_certificate__request_der_supply_pem() {
        let cert_path = get_bad_ssl_cert_path();

        let result = load_custom_root_certificate(CertificateEncoding::Der, &cert_path);

        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            CERTIFICATE_ERROR_DECODE.to_string()
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn badssl_make_request__untrusted_root_with_supplied_ca__success() {
        let cert_path = get_bad_ssl_cert_path();

        let url = Url::parse(BAD_SSL_UNTRUSTED_ROOT_URL).expect("parsing url failed");
        let mut options = debug_http_options();

        options.pem_root_certificate_path = Some(cert_path);

        let result = make_request(&options, url, Method::GET, None);

        assert!(result.is_ok())
    }

    #[test]
    #[allow(non_snake_case)]
    fn badssl_make_request__untrusted_root__failure() {
        let url = Url::parse(BAD_SSL_UNTRUSTED_ROOT_URL).expect("parsing url failed");
        let options = debug_http_options();

        let result = make_request(&options, url, Method::GET, None);

        assert!(result.is_err())
    }

    #[test]
    #[allow(non_snake_case)]
    fn badssl_make_request__expired__failure() {
        let url = Url::parse(BAD_SSL_EXPIRED_URL).expect("parsing url failed");
        let options = debug_http_options();

        let result = make_request(&options, url, Method::GET, None);

        assert!(result.is_err())
    }

    #[test]
    #[allow(non_snake_case)]
    fn badssl_make_request__expired_with_danger_accept_invalid_certs__success() {
        let url = Url::parse(BAD_SSL_EXPIRED_URL).expect("parsing url failed");
        let mut options = debug_http_options();

        options.danger_disable_tls_verification = true;

        let result = make_request(&options, url, Method::GET, None);

        assert!(result.is_ok())
    }

    #[test]
    #[allow(non_snake_case)]
    fn generic_secret_to_env_vars_secret() {
        let mut gs: GenericSecret = GenericSecret::new();
        gs.environment_variables_title = Some("PROD".to_string());
        gs.environment_variables_notes = Some("my first note".to_string());
        gs.environment_variables_variables = Some(vec![
            EnvironmentVariable {
                key: "USERNAME".to_string(),
                value: "tester".to_string(),
            },
            EnvironmentVariable {
                key: "Password".to_string(),
                value: "PASSWORD".to_string(),
            },
        ]);

        let result = Secret::transform(gs);
        assert!(result.is_ok());

        let s = result.unwrap();
        assert_eq!(s.title, Some("PROD".to_string()));
        assert_eq!(s.notes, Some("my first note".to_string()));
        assert_eq!(
            s.env_vars,
            Some(vec![
                EnvironmentVariable {
                    key: "USERNAME".to_string(),
                    value: "tester".to_string(),
                },
                EnvironmentVariable {
                    key: "Password".to_string(),
                    value: "PASSWORD".to_string(),
                },
            ])
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn generic_secret_to_identity_secret() {
        let mut gs = GenericSecret::new();
        gs.identity_title = Some("Jane Doe".to_string());
        gs.identity_first_name = Some("Jane".to_string());
        gs.identity_last_name = Some("Doe".to_string());
        gs.identity_company = Some("ACME".to_string());
        gs.identity_address = Some("123 Main St".to_string());
        gs.identity_city = Some("Berlin".to_string());
        gs.identity_postal_code = Some("10115".to_string());
        gs.identity_state = Some("Berlin".to_string());
        gs.identity_country = Some("DE".to_string());
        gs.identity_phone_number = Some("+49 30 123456".to_string());
        gs.identity_email = Some("jane@example.com".to_string());
        gs.identity_notes = Some("employee badge holder".to_string());

        let secret = Secret::transform(gs).expect("transform failed");

        assert_eq!(secret.secret_type, SecretType::Identity);
        assert_eq!(secret.title, Some("Jane Doe".to_string()));
        assert_eq!(secret.notes, Some("employee badge holder".to_string()));
        assert_eq!(
            secret.identity,
            Some(Identity {
                title: Some("Jane Doe".to_string()),
                first_name: Some("Jane".to_string()),
                last_name: Some("Doe".to_string()),
                company: Some("ACME".to_string()),
                address: Some("123 Main St".to_string()),
                city: Some("Berlin".to_string()),
                postal_code: Some("10115".to_string()),
                state: Some("Berlin".to_string()),
                country: Some("DE".to_string()),
                phone_number: Some("+49 30 123456".to_string()),
                email: Some("jane@example.com".to_string()),
                notes: Some("employee badge holder".to_string()),
            })
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn identity_secret_get_value_fields() {
        let secret = debug_identity_secret();

        assert_eq!(
            secret.clone().get_value(&SecretValueType::identity_email),
            Some("jane@example.com".to_string())
        );
        assert_eq!(
            secret
                .clone()
                .get_value(&SecretValueType::identity_phone_number),
            Some("+49 30 123456".to_string())
        );
        assert_eq!(
            secret.get_value(&SecretValueType::identity_notes),
            Some("employee badge holder".to_string())
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn identity_secret_as_json_contains_nested_identity() {
        let secret = debug_identity_secret();
        let value: serde_json::Value =
            serde_json::from_str(&secret.as_json().expect("json serialization failed"))
                .expect("json parse failed");

        assert_eq!(value["type"], "identity");
        assert_eq!(value["title"], "Jane Doe");
        assert_eq!(value["notes"], "employee badge holder");
        assert_eq!(value["identity"]["email"], "jane@example.com");
        assert_eq!(value["identity"]["first_name"], "Jane");
    }

    #[test]
    #[allow(non_snake_case)]
    fn identity_secret_round_trip_generic_secret() {
        let secret = debug_identity_secret();
        let generic_secret = secret.as_generic_secret();

        assert_eq!(generic_secret.identity_title, Some("Jane Doe".to_string()));
        assert_eq!(generic_secret.identity_first_name, Some("Jane".to_string()));
        assert_eq!(generic_secret.identity_last_name, Some("Doe".to_string()));
        assert_eq!(generic_secret.identity_company, Some("ACME".to_string()));
        assert_eq!(
            generic_secret.identity_address,
            Some("123 Main St".to_string())
        );
        assert_eq!(generic_secret.identity_city, Some("Berlin".to_string()));
        assert_eq!(
            generic_secret.identity_postal_code,
            Some("10115".to_string())
        );
        assert_eq!(generic_secret.identity_state, Some("Berlin".to_string()));
        assert_eq!(generic_secret.identity_country, Some("DE".to_string()));
        assert_eq!(
            generic_secret.identity_phone_number,
            Some("+49 30 123456".to_string())
        );
        assert_eq!(
            generic_secret.identity_email,
            Some("jane@example.com".to_string())
        );
        assert_eq!(
            generic_secret.identity_notes,
            Some("employee badge holder".to_string())
        );
    }
    #[test]
    fn password_update_preserves_payload_and_refreshes_password_timestamp() {
        let original = json!({
            "website_password_title": "Production",
            "website_password_password": "before",
            "website_password_totp_code": "TESTONLY",
            "password_modification_datetime": "2026-10-01T00:00:00Z",
            "custom_fields": [
                {"name": "account", "type": "text", "value": "billing"}
            ],
            "tags": ["production", "finance"],
            "attachments": [{
                "file_id": "edbf2d2b-48e7-42b2-ad09-f447af5e01a5",
                "file_chunks": [{"hash": "abc123", "position": 0}],
                "file_secret_key": "attachment-secret-key",
                "filename": "invoice.pdf"
            }],
            "future_feature": {
                "enabled": true,
                "nested": [1, {"still_here": null}]
            }
        });

        let mut secret = Secret::transform(original.clone()).expect("transform failed");
        secret
            .set_value(&SecretValueType::password, "after".to_owned())
            .expect("setting password failed");

        let mut expected = original;
        expected["website_password_password"] = json!("after");
        let updated: Value = serde_json::from_str(
            &secret
                .serialize_payload()
                .expect("payload serialization should succeed"),
        )
        .expect("serialized payload should be valid JSON");

        let timestamp = updated["password_modification_datetime"].as_str().unwrap();
        let date = DateTime::parse_from_rfc3339(timestamp).unwrap();
        assert!((Utc::now() - date.with_timezone(&Utc)).num_seconds().abs() < 5);
        expected["password_modification_datetime"] = json!(timestamp);
        assert_eq!(updated, expected);
    }

    #[test]
    fn password_timestamps_follow_psono_edit_semantics() {
        let old = "2025-01-01T09:00:00.123456Z";
        let write_date = "2026-10-12T00:00:00Z";
        for field in [
            "website_password_password",
            "application_password_password",
            "elster_certificate_password",
        ] {
            for (timestamp, revision, expected) in [
                (Some(json!(old)), Some(write_date), Some(old)),
                (None, Some(write_date), Some(write_date)),
                (Some(json!("invalid")), Some(write_date), Some(write_date)),
                (Some(json!(42)), Some(write_date), Some(write_date)),
                (None, None, None),
                (Some(json!("invalid")), None, None),
            ] {
                let mut original = json!({field: "before", "future": {"keep": true}});
                if let Some(timestamp) = timestamp {
                    original["password_modification_datetime"] = timestamp;
                }
                let mut secret = Secret::transform(original.clone()).unwrap();
                secret.write_date = revision.map(|date| date.parse().unwrap());
                secret
                    .set_value(&SecretValueType::notes, "new notes".into())
                    .unwrap();
                let unchanged: Value =
                    serde_json::from_str(&secret.serialize_payload().unwrap()).unwrap();
                let actual = unchanged
                    .get("password_modification_datetime")
                    .and_then(Value::as_str);
                assert_eq!(
                    actual.map(|date| DateTime::parse_from_rfc3339(date).unwrap()),
                    expected.map(|date| DateTime::parse_from_rfc3339(date).unwrap())
                );
                assert_eq!(unchanged[field], "before");
                assert_eq!(unchanged["future"], original["future"]);

                let value_type = if field == "elster_certificate_password" {
                    SecretValueType::elster_certificate_password
                } else {
                    SecretValueType::password
                };
                for password in ["after", ""] {
                    secret.set_value(&value_type, password.into()).unwrap();
                    let changed: Value =
                        serde_json::from_str(&secret.serialize_payload().unwrap()).unwrap();
                    let date = DateTime::parse_from_rfc3339(
                        changed["password_modification_datetime"].as_str().unwrap(),
                    )
                    .unwrap();
                    assert!((Utc::now() - date.with_timezone(&Utc)).num_seconds().abs() < 5);
                    assert_eq!(changed[field], password);
                }
            }
        }
    }

    #[test]
    fn fallback_password_timestamp_uses_utc_z_and_keeps_server_precision() {
        let mut secret = Secret::transform(json!({"website_password_password": "before"})).unwrap();
        secret.write_date = Some("2026-10-12T00:00:00.123456+00:00".parse().unwrap());
        secret
            .set_value(&SecretValueType::notes, "new notes".into())
            .unwrap();
        let payload: Value = serde_json::from_str(&secret.serialize_payload().unwrap()).unwrap();
        assert_eq!(
            payload["password_modification_datetime"],
            "2026-10-12T00:00:00.123456Z"
        );
    }

    #[test]
    fn password_timestamp_does_not_affect_unrelated_secrets_or_empty_passwords() {
        for original in [
            json!({"note_title": "Test"}),
            json!({"website_password_password": ""}),
            json!({"website_password_password": null, "website_password_title": "Test"}),
        ] {
            let secret = Secret::transform(original.clone()).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
                original
            );
        }
        let mut secret = Secret::transform(json!({"application_password_title": "Test"})).unwrap();
        secret.password = Some("new".into());
        let changed: Value = serde_json::from_str(&secret.serialize_payload().unwrap()).unwrap();
        assert!(
            DateTime::parse_from_rfc3339(
                changed["password_modification_datetime"].as_str().unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn website_totp_fields_round_trip_and_update_without_changing_password_age() {
        let original = json!({
            "website_password_title": "Test", "website_password_password": "password",
            "website_password_totp_code": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "website_password_totp_period": 60, "website_password_totp_algorithm": "SHA256",
            "website_password_totp_digits": 8, "password_modification_datetime": "2025-01-01T00:00:00Z",
            "future": {"keep": true}, "custom_fields": [{"name": "owner", "value": "fixture"}]
        });
        let mut secret = Secret::transform(original.clone()).unwrap();
        assert_eq!(secret.secret_type, SecretType::Website);
        assert_eq!(
            secret.clone().get_value(&SecretValueType::totp_period),
            Some("60".into())
        );
        assert_eq!(
            secret.as_generic_secret().website_password_totp_digits,
            Some(8)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
            original
        );
        let mut expected = original;
        for (field, value_type, value) in [
            (
                "website_password_totp_period",
                SecretValueType::totp_period,
                "45",
            ),
            (
                "website_password_totp_algorithm",
                SecretValueType::totp_algorithm,
                "SHA512",
            ),
            (
                "website_password_totp_digits",
                SecretValueType::totp_digits,
                "7",
            ),
            (
                "website_password_totp_code",
                SecretValueType::totp_code,
                "CHANGEDSEED",
            ),
        ] {
            secret.set_value(&value_type, value.into()).unwrap();
            expected[field] = if matches!(
                value_type,
                SecretValueType::totp_period | SecretValueType::totp_digits
            ) {
                json!(value.parse::<u32>().unwrap())
            } else {
                json!(value)
            };
            assert_eq!(
                serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn website_totp_numeric_strings_are_read_and_preserved_on_unrelated_edits() {
        for field in [
            "website_password_totp_period",
            "website_password_totp_digits",
        ] {
            for (value, expected) in [
                (json!(30), Some(30)),
                (json!("30"), Some(30)),
                (json!("0006"), Some(6)),
                (json!("0"), Some(0)),
                (json!("4294967295"), Some(u32::MAX)),
                (Value::Null, None),
                (json!(""), None),
            ] {
                let original =
                    json!({"website_password_title": "Test", field: value, "future": [true, null]});
                let mut secret = Secret::transform(original.clone()).unwrap();
                let actual = secret.totp.as_ref().and_then(|totp| {
                    if field.ends_with("period") {
                        totp.period
                    } else {
                        totp.digits
                    }
                });
                assert_eq!(actual, expected);
                secret
                    .set_value(&SecretValueType::notes, "updated notes".into())
                    .unwrap();
                let mut expected_payload = original;
                expected_payload["website_password_notes"] = json!("updated notes");
                assert_eq!(
                    serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
                    expected_payload
                );
            }
        }
    }

    #[test]
    fn malformed_website_totp_numbers_are_still_errors() {
        for field in [
            "website_password_totp_period",
            "website_password_totp_digits",
        ] {
            for value in [
                json!("bad"),
                json!("-1"),
                json!("+1"),
                json!(" 6 "),
                json!("6.0"),
                json!("4294967296"),
                json!(-1),
                json!(6.5),
                json!(4294967296_u64),
                json!(false),
                json!([]),
                json!({}),
            ] {
                assert!(
                    Secret::transform(json!({"website_password_title": "Test", field: value}))
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn website_totp_can_be_added_and_invalid_settings_cannot_be_saved() {
        let original = json!({"website_password_title": "Test", "future": [true, null]});
        let mut secret = Secret::transform(original.clone()).unwrap();
        assert!(secret.totp.is_none());
        secret
            .set_value(&SecretValueType::totp_code, "TESTSEED".into())
            .unwrap();
        let mut expected = original;
        expected["website_password_totp_code"] = json!("TESTSEED");
        assert_eq!(
            serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
            expected
        );
        for (field, value) in [
            (SecretValueType::totp_period, "0"),
            (SecretValueType::totp_period, "-1"),
            (SecretValueType::totp_algorithm, "MD5"),
            (SecretValueType::totp_digits, "5"),
        ] {
            assert!(secret.set_value(&field, value.into()).is_err());
            assert_eq!(
                serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
                expected
            );
        }
        assert!(Secret::transform(json!({"website_password_totp_period": "bad"})).is_err());
        assert_eq!(
            Secret::transform(json!({"website_password_totp_code": "TESTSEED"}))
                .unwrap()
                .secret_type,
            SecretType::Website
        );
    }

    #[test]
    fn env_var_update_preserves_complete_raw_payload_except_environment_variables() {
        let original = json!({
            "environment_variables_title": "Production",
            "environment_variables_variables": [
                {"key": "UNCHANGED", "value": "before"}
            ],
            "custom_fields": [{"name": "owner", "value": "platform"}],
            "tags": ["ci"],
            "attachments": [{"file_id": "507e9dbe-e125-409a-ac3f-ee94b77a3b2a"}],
            "future_feature": {"mode": "opaque"}
        });

        let mut secret = Secret::transform(original.clone()).expect("transform failed");
        secret.env_vars = Some(vec![
            EnvironmentVariable {
                key: "UNCHANGED".to_owned(),
                value: "before".to_owned(),
            },
            EnvironmentVariable {
                key: "ADDED".to_owned(),
                value: "after".to_owned(),
            },
        ]);

        let mut expected = original;
        expected["environment_variables_variables"] = json!([
            {"key": "UNCHANGED", "value": "before"},
            {"key": "ADDED", "value": "after"}
        ]);
        let updated: Value = serde_json::from_str(
            &secret
                .serialize_payload()
                .expect("payload serialization should succeed"),
        )
        .expect("serialized payload should be valid JSON");

        assert_eq!(updated, expected);
    }

    #[test]
    fn raw_payload_transform_rejects_non_object_json() {
        let result = Secret::transform(json!(["not", "an", "object"]));

        assert_eq!(
            result
                .expect_err("array payload should be rejected")
                .to_string(),
            "decrypted secret payload is not a JSON object"
        );
    }

    #[test]
    fn unchanged_payload_keeps_absent_and_null_fields() {
        let original = json!({
            "identity_title": "Test", "identity_email": null,
            "custom_fields": [], "future": {"value": null}
        });
        let mut secret = Secret::transform(original.clone()).unwrap();
        secret
            .set_value(&SecretValueType::title, "Test".into())
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
            original
        );
    }

    #[test]
    fn payload_serialization_preserves_direct_public_field_updates() {
        let original = json!({"note_title": "Before", "future": [true, 1, null]});
        let mut secret = Secret::transform(original.clone()).unwrap();
        secret.title = Some("After".into());
        let mut expected = original;
        expected["note_title"] = json!("After");
        assert_eq!(
            serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn env_var_metadata_follows_keys_and_duplicate_occurrences() {
        let original = json!({
            "environment_variables_title": "Test",
            "environment_variables_variables": [
                {"key": "A", "value": "first", "extra": {"id": 1}},
                {"key": "B", "value": "second", "extra": {"id": 2}},
                {"key": "A", "value": "third", "extra": {"id": 3}}
            ]
        });
        let mut secret = Secret::transform(original).unwrap();
        secret.env_vars = Some(vec![
            EnvironmentVariable {
                key: "B".into(),
                value: "updated".into(),
            },
            EnvironmentVariable {
                key: "A".into(),
                value: "first".into(),
            },
            EnvironmentVariable {
                key: "A".into(),
                value: "third".into(),
            },
        ]);
        let actual: Value = serde_json::from_str(&secret.serialize_payload().unwrap()).unwrap();
        assert_eq!(
            actual["environment_variables_variables"],
            json!([
                {"key": "B", "value": "updated", "extra": {"id": 2}},
                {"key": "A", "value": "first", "extra": {"id": 1}},
                {"key": "A", "value": "third", "extra": {"id": 3}}
            ])
        );
    }

    #[test]
    fn unsupported_secret_retains_structured_raw_json_and_refuses_typed_edits() {
        let original = json!({
            "passkey_title": "Test", "passkey_private_key": {"kty": "EC", "d": "PRIVATE-FIXTURE"},
            "future": {"enabled": true, "nested": [1, null]}
        });
        let mut secret = Secret::transform(original.clone()).unwrap();
        assert_eq!(secret.secret_type, SecretType::Unknown);
        assert_eq!(
            serde_json::from_str::<Value>(&secret.as_json().unwrap()).unwrap(),
            original
        );
        assert!(!format!("{secret:?}").contains("PRIVATE-FIXTURE"));
        let exported = serde_json::to_value(&secret).unwrap();
        assert_eq!(exported["secret_type"], "Unknown");
        assert_eq!(exported["raw"], original);
        let imported: Secret = serde_json::from_value(exported).unwrap();
        assert_eq!(imported.as_json(), secret.as_json());
        assert!(
            secret
                .set_value(&SecretValueType::title, "Changed".into())
                .is_err()
        );
        assert_eq!(
            serde_json::from_str::<Value>(&secret.serialize_payload().unwrap()).unwrap(),
            original
        );
    }

    #[test]
    fn supported_secret_exports_keep_raw_payload_hidden() {
        let secret =
            Secret::transform(json!({"note_title":"Test", "future":{"secret":"hidden"}})).unwrap();
        assert!(serde_json::to_value(&secret).unwrap().get("raw").is_none());
        assert!(!secret.as_json().unwrap().contains("future"));
    }

    #[test]
    fn supported_secret_deserialization_ignores_extra_raw_field() {
        for raw in [
            json!({"future":"value"}),
            json!([1, true]),
            json!("ignored"),
        ] {
            let secret: Secret = serde_json::from_value(json!({
                "secret_type":"Note", "title":"Test", "raw":raw
            }))
            .unwrap();
            assert!(serde_json::to_value(&secret).unwrap().get("raw").is_none());
            let payload: Value =
                serde_json::from_str(&secret.serialize_payload().unwrap()).unwrap();
            assert_eq!(payload["note_title"], "Test");
            assert!(payload.get("future").is_none());
        }
    }

    #[test]
    fn invalid_known_fields_do_not_become_opaque_secrets() {
        for payload in [
            json!({"website_password_password": 123}),
            json!({"totp_period":"bad"}),
            json!({"environment_variables_variables":[{"key":"X", "value":false}]}),
        ] {
            assert!(Secret::transform(payload).is_err());
        }
    }

    #[test]
    fn resolve_tls_backend_selection_matrix() {
        let mut options = debug_http_options();
        assert_eq!(resolve_tls_backend(&options), ResolvedTlsBackend::Rustls);

        options.use_native_tls = true;
        assert_eq!(resolve_tls_backend(&options), ResolvedTlsBackend::Native);

        options.danger_disable_tls_verification = true;
        assert_eq!(resolve_tls_backend(&options), ResolvedTlsBackend::Native);

        options.use_native_tls = false;
        for backend in [None, Some(TlsBackend::Auto), Some(TlsBackend::Rustls)] {
            options.tls_backend = backend;
            assert_eq!(resolve_tls_backend(&options), ResolvedTlsBackend::Rustls);
        }

        options.tls_backend = Some(TlsBackend::Auto);
        options.danger_disable_tls_verification = false;
        assert_eq!(resolve_tls_backend(&options), ResolvedTlsBackend::Rustls);

        options.tls_backend = Some(TlsBackend::Native);
        assert_eq!(resolve_tls_backend(&options), ResolvedTlsBackend::Native);
    }

    #[test]
    fn configure_tls_rejects_conflicting_native_flag_and_backend() {
        let mut options = debug_http_options();
        options.use_native_tls = true;
        options.tls_backend = Some(TlsBackend::Rustls);

        let err = configure_tls(Client::builder(), &options).unwrap_err();
        assert!(
            err.to_string()
                .contains("use_native_tls cannot be combined with tls_backend"),
            "unexpected error: {err:#}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_auto_only_falls_back_when_system_roots_are_absent() {
        assert_eq!(
            linux_default_root_store(TlsRootStore::Auto, true).unwrap(),
            TlsRootStore::System
        );
        assert_eq!(
            linux_default_root_store(TlsRootStore::Auto, false).unwrap(),
            TlsRootStore::Bundled
        );
        assert_eq!(
            linux_default_root_store(TlsRootStore::System, true).unwrap(),
            TlsRootStore::System
        );
    }

    #[test]
    fn bundled_rustls_config_advertises_h2_and_http11_alpn() {
        let config = build_rustls_bundled_config(&[]).unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn bundled_roots_preserve_name_constraints_for_rustls_and_omit_them_for_native() {
        let constrained_count = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|anchor| anchor.name_constraints.is_some())
            .count();
        assert!(
            constrained_count > 0,
            "expected webpki-roots to include at least one name-constrained trust anchor"
        );

        let rustls_store = build_rustls_bundled_root_store(&[]).unwrap();
        let rustls_constrained_count = rustls_store
            .roots
            .iter()
            .filter(|anchor| anchor.name_constraints.is_some())
            .count();
        assert_eq!(rustls_constrained_count, constrained_count);

        let native_roots = load_unconstrained_bundled_mozilla_roots().unwrap();
        assert_eq!(
            native_roots.len(),
            webpki_root_certs::TLS_SERVER_ROOT_CERTS.len() - constrained_count
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_system_root_store_rejects_bundled_fallback() {
        let err = linux_default_root_store(TlsRootStore::System, false).unwrap_err();
        assert!(
            err.to_string()
                .contains("bundled root certificate fallback is disabled")
        );
    }
}
