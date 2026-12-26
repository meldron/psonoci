use std::sync::{LazyLock, Mutex};

// Import library crate to access Opt and enums
use psonoci::config::{TlsBackend, TlsRootStore};
use psonoci::opt::Opt;

static ENV_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

// The saved Unix help includes SSH commands, which are absent on Windows.
#[cfg(unix)]
#[test]
fn cli_help_matches_saved_output() {
    use clap::Subcommand;
    use std::{collections::BTreeSet, fs, path::Path, process::Command};

    let root = psonoci::opt::Command::augment_subcommands(clap::Command::new("psonoci"));
    let dir = Path::new("tests/fixtures/help");
    let mut files: BTreeSet<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "txt"))
        .collect();
    let mut commands = vec![(&root, Vec::<&str>::new())];
    while let Some((command, args)) = commands.pop() {
        let name = if args.is_empty() {
            "main".to_owned()
        } else {
            args.join("_")
        };
        let path = dir.join(format!("{name}.txt"));
        assert!(
            files.remove(&path),
            "missing help for {name} in {}",
            dir.display()
        );

        // Clap includes values from the environment in the help text.
        let output = Command::new(env!("CARGO_BIN_EXE_psonoci"))
            .env_clear()
            .args(&args)
            .arg("--help")
            .output()
            .unwrap();
        assert!(output.status.success(), "failed to get help for {name}");
        let help = String::from_utf8(output.stdout).unwrap();
        let actual = help
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            actual,
            fs::read_to_string(path).unwrap().trim_end(),
            "refresh {name} with scripts/capture-help-output.sh"
        );

        for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            let mut child = args.clone();
            child.push(sub.get_name());
            commands.push((sub, child));
        }
    }
    assert!(files.is_empty(), "obsolete help files: {files:?}");
}

fn with_cleared_env<T>(f: impl FnOnce() -> T) -> T {
    let _guard = ENV_LOCK.lock().expect("env lock poisoned");

    for k in [
        "PSONO_CI_API_KEY_ID",
        "PSONO_CI_API_SECRET_KEY_HEX",
        "PSONO_CI_SERVER_URL",
        "PSONO_CI_CONFIG_PATH",
        "PSONO_CI_CONFIG_PACKED",
        "PSONO_CI_TIMEOUT",
        "PSONO_CI_MAX_REDIRECTS",
        "PSONO_CI_ADD_DER_ROOT_CERTIFICATE_PATH",
        "PSONO_CI_ADD_PEM_ROOT_CERTIFICATE_PATH",
        "PSONO_CI_TLS_BACKEND",
        "PSONO_CI_TLS_ROOT_STORE",
    ] {
        unsafe { std::env::remove_var(k) };
    }

    f()
}

fn parse_opt(args: impl IntoIterator<Item = impl Into<std::ffi::OsString> + Clone>) -> Opt {
    with_cleared_env(|| Opt::try_parse_from(args).expect("parse failed"))
}

fn parse_opt_error(
    args: impl IntoIterator<Item = impl Into<std::ffi::OsString> + Clone>,
) -> clap::Error {
    with_cleared_env(|| Opt::try_parse_from(args).expect_err("expected parse failure"))
}

fn test_secret_value_type(value_type: &str, snapshot_name: &str) {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "get",
        "11111111-1111-1111-1111-111111111111",
        value_type,
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(snapshot_name, &opt);
}

fn parse_secret_value_type(value_type: &str) -> serde_json::Value {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "get",
        "11111111-1111-1111-1111-111111111111",
        value_type,
    ];

    let opt = parse_opt(args);

    serde_json::to_value(&opt).expect("serialization failed")
}

// Helper function for secret set value type tests to enable IntelliSense support
fn test_secret_set_value_type(value_type: &str, snapshot_name: &str) {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "set",
        "11111111-1111-1111-1111-111111111111",
        value_type,
        "new-value",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(snapshot_name, &opt);
}

fn parse_secret_set_value_type(value_type: &str) -> serde_json::Value {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "set",
        "11111111-1111-1111-1111-111111111111",
        value_type,
        "new-value",
    ];

    let opt = parse_opt(args);

    serde_json::to_value(&opt).expect("serialization failed")
}

// Simplified macro that generates thin test wrappers calling the helper function
macro_rules! secret_value_type_test {
    ($test_name:ident, $value_type:literal) => {
        #[test]
        fn $test_name() {
            test_secret_value_type($value_type, stringify!($test_name));
        }
    };
}

// Macro for secret set value type tests to generate thin test wrappers calling the helper function
macro_rules! secret_set_value_type_test {
    ($test_name:ident, $value_type:literal) => {
        #[test]
        fn $test_name() {
            test_secret_set_value_type($value_type, stringify!($test_name));
        }
    };
}

secret_value_type_test!(parse_secret_get_password, "password");
secret_value_type_test!(parse_secret_get_username, "username");
secret_value_type_test!(parse_secret_get_notes, "notes");
secret_value_type_test!(parse_secret_get_url, "url");
secret_value_type_test!(parse_secret_get_title, "title");
secret_value_type_test!(parse_secret_get_secret_type, "secret_type");
secret_value_type_test!(parse_secret_get_identity_title, "identity_title");
secret_value_type_test!(parse_secret_get_identity_first_name, "identity_first_name");
secret_value_type_test!(parse_secret_get_identity_last_name, "identity_last_name");
secret_value_type_test!(parse_secret_get_identity_company, "identity_company");
secret_value_type_test!(parse_secret_get_identity_address, "identity_address");
secret_value_type_test!(parse_secret_get_identity_city, "identity_city");
secret_value_type_test!(
    parse_secret_get_identity_postal_code,
    "identity_postal_code"
);
secret_value_type_test!(parse_secret_get_identity_state, "identity_state");
secret_value_type_test!(parse_secret_get_identity_country, "identity_country");
secret_value_type_test!(
    parse_secret_get_identity_phone_number,
    "identity_phone_number"
);
secret_value_type_test!(parse_secret_get_identity_email, "identity_email");
secret_value_type_test!(parse_secret_get_identity_notes, "identity_notes");
secret_value_type_test!(parse_secret_get_env_vars, "env_vars");
secret_value_type_test!(parse_secret_get_totp_period, "totp_period");
secret_value_type_test!(parse_secret_get_totp_algorithm, "totp_algorithm");
secret_value_type_test!(parse_secret_get_totp_digits, "totp_digits");
secret_value_type_test!(parse_secret_get_totp_code, "totp_code");
secret_value_type_test!(parse_secret_get_ssh_key_public, "ssh_key_public");
secret_value_type_test!(parse_secret_get_ssh_key_private, "ssh_key_private");
secret_value_type_test!(parse_secret_get_gpg_key_email, "gpg_key_email");
secret_value_type_test!(parse_secret_get_gpg_key_name, "gpg_key_name");
secret_value_type_test!(parse_secret_get_gpg_key_private, "gpg_key_private");
secret_value_type_test!(parse_secret_get_gpg_key_public, "gpg_key_public");
secret_value_type_test!(parse_secret_get_credit_card_number, "credit_card_number");
secret_value_type_test!(parse_secret_get_credit_card_cvc, "credit_card_cvc");
secret_value_type_test!(parse_secret_get_credit_card_name, "credit_card_name");
secret_value_type_test!(
    parse_secret_get_credit_card_valid_through,
    "credit_card_valid_through"
);
secret_value_type_test!(parse_secret_get_credit_card_pin, "credit_card_pin");
secret_value_type_test!(
    parse_secret_get_elster_certificate_file_content,
    "elster_certificate_file_content"
);
secret_value_type_test!(
    parse_secret_get_elster_certificate_password,
    "elster_certificate_password"
);
secret_value_type_test!(
    parse_secret_get_elster_certificate_retrieval_code,
    "elster_certificate_retrieval_code"
);
secret_value_type_test!(parse_secret_get_json, "json");

#[test]
fn parse_secret_get_accepts_snake_case_and_kebab_case_for_all_multi_word_value_types() {
    for (snake_case, kebab_case) in [
        ("url_filter", "url-filter"),
        ("gpg_key_email", "gpg-key-email"),
        ("gpg_key_name", "gpg-key-name"),
        ("gpg_key_private", "gpg-key-private"),
        ("gpg_key_public", "gpg-key-public"),
        ("secret_type", "secret-type"),
        ("identity_title", "identity-title"),
        ("identity_first_name", "identity-first-name"),
        ("identity_last_name", "identity-last-name"),
        ("identity_company", "identity-company"),
        ("identity_address", "identity-address"),
        ("identity_city", "identity-city"),
        ("identity_postal_code", "identity-postal-code"),
        ("identity_state", "identity-state"),
        ("identity_country", "identity-country"),
        ("identity_phone_number", "identity-phone-number"),
        ("identity_email", "identity-email"),
        ("identity_notes", "identity-notes"),
        ("env_vars", "env-vars"),
        ("ssh_key_public", "ssh-key-public"),
        ("ssh_key_private", "ssh-key-private"),
        ("totp_period", "totp-period"),
        ("totp_algorithm", "totp-algorithm"),
        ("totp_digits", "totp-digits"),
        ("totp_code", "totp-code"),
        ("credit_card_number", "credit-card-number"),
        ("credit_card_cvc", "credit-card-cvc"),
        ("credit_card_name", "credit-card-name"),
        ("credit_card_valid_through", "credit-card-valid-through"),
        ("credit_card_pin", "credit-card-pin"),
        (
            "elster_certificate_file_content",
            "elster-certificate-file-content",
        ),
        ("elster_certificate_password", "elster-certificate-password"),
        (
            "elster_certificate_retrieval_code",
            "elster-certificate-retrieval-code",
        ),
    ] {
        let snake_case_opt = parse_secret_value_type(snake_case);
        let kebab_case_opt = parse_secret_value_type(kebab_case);

        assert_eq!(
            snake_case_opt, kebab_case_opt,
            "snake_case and kebab-case should parse identically for {snake_case}"
        );
    }
}

// Secret set tests for all value types to ensure comprehensive coverage
secret_set_value_type_test!(parse_secret_set_json, "json");
secret_set_value_type_test!(parse_secret_set_notes, "notes");
secret_set_value_type_test!(parse_secret_set_password, "password");
secret_set_value_type_test!(parse_secret_set_title, "title");
secret_set_value_type_test!(parse_secret_set_url, "url");
secret_set_value_type_test!(parse_secret_set_url_filter, "url_filter");
secret_set_value_type_test!(parse_secret_set_username, "username");
secret_set_value_type_test!(parse_secret_set_gpg_key_email, "gpg_key_email");
secret_set_value_type_test!(parse_secret_set_gpg_key_name, "gpg_key_name");
secret_set_value_type_test!(parse_secret_set_gpg_key_private, "gpg_key_private");
secret_set_value_type_test!(parse_secret_set_gpg_key_public, "gpg_key_public");
secret_set_value_type_test!(parse_secret_set_secret_type, "secret_type");
secret_set_value_type_test!(parse_secret_set_identity_title, "identity_title");
secret_set_value_type_test!(parse_secret_set_identity_first_name, "identity_first_name");
secret_set_value_type_test!(parse_secret_set_identity_last_name, "identity_last_name");
secret_set_value_type_test!(parse_secret_set_identity_company, "identity_company");
secret_set_value_type_test!(parse_secret_set_identity_address, "identity_address");
secret_set_value_type_test!(parse_secret_set_identity_city, "identity_city");
secret_set_value_type_test!(
    parse_secret_set_identity_postal_code,
    "identity_postal_code"
);
secret_set_value_type_test!(parse_secret_set_identity_state, "identity_state");
secret_set_value_type_test!(parse_secret_set_identity_country, "identity_country");
secret_set_value_type_test!(
    parse_secret_set_identity_phone_number,
    "identity_phone_number"
);
secret_set_value_type_test!(parse_secret_set_identity_email, "identity_email");
secret_set_value_type_test!(parse_secret_set_identity_notes, "identity_notes");
secret_set_value_type_test!(parse_secret_set_env_vars, "env_vars");
secret_set_value_type_test!(parse_secret_set_ssh_key_public, "ssh_key_public");
secret_set_value_type_test!(parse_secret_set_ssh_key_private, "ssh_key_private");
secret_set_value_type_test!(parse_secret_set_totp_period, "totp_period");
secret_set_value_type_test!(parse_secret_set_totp_algorithm, "totp_algorithm");
secret_set_value_type_test!(parse_secret_set_totp_digits, "totp_digits");
secret_set_value_type_test!(parse_secret_set_totp_code, "totp_code");
secret_set_value_type_test!(parse_secret_set_credit_card_number, "credit_card_number");
secret_set_value_type_test!(parse_secret_set_credit_card_cvc, "credit_card_cvc");
secret_set_value_type_test!(parse_secret_set_credit_card_name, "credit_card_name");
secret_set_value_type_test!(
    parse_secret_set_credit_card_valid_through,
    "credit_card_valid_through"
);
secret_set_value_type_test!(parse_secret_set_credit_card_pin, "credit_card_pin");
secret_set_value_type_test!(
    parse_secret_set_elster_certificate_file_content,
    "elster_certificate_file_content"
);
secret_set_value_type_test!(
    parse_secret_set_elster_certificate_password,
    "elster_certificate_password"
);
secret_set_value_type_test!(
    parse_secret_set_elster_certificate_retrieval_code,
    "elster_certificate_retrieval_code"
);

#[test]
fn parse_secret_set_accepts_legacy_snake_case() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "set",
        "11111111-1111-1111-1111-111111111111",
        // legacy snake_case should be accepted via alias
        "url_filter",
        "new-value",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_secret_set_kebab_case() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "set",
        "11111111-1111-1111-1111-111111111111",
        // canonical kebab-case
        "url-filter",
        "new-value",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_secret_set_accepts_snake_case_and_kebab_case_for_all_multi_word_value_types() {
    for (snake_case, kebab_case) in [
        ("url_filter", "url-filter"),
        ("gpg_key_email", "gpg-key-email"),
        ("gpg_key_name", "gpg-key-name"),
        ("gpg_key_private", "gpg-key-private"),
        ("gpg_key_public", "gpg-key-public"),
        ("secret_type", "secret-type"),
        ("identity_title", "identity-title"),
        ("identity_first_name", "identity-first-name"),
        ("identity_last_name", "identity-last-name"),
        ("identity_company", "identity-company"),
        ("identity_address", "identity-address"),
        ("identity_city", "identity-city"),
        ("identity_postal_code", "identity-postal-code"),
        ("identity_state", "identity-state"),
        ("identity_country", "identity-country"),
        ("identity_phone_number", "identity-phone-number"),
        ("identity_email", "identity-email"),
        ("identity_notes", "identity-notes"),
        ("env_vars", "env-vars"),
        ("ssh_key_public", "ssh-key-public"),
        ("ssh_key_private", "ssh-key-private"),
        ("totp_period", "totp-period"),
        ("totp_algorithm", "totp-algorithm"),
        ("totp_digits", "totp-digits"),
        ("totp_code", "totp-code"),
        ("credit_card_number", "credit-card-number"),
        ("credit_card_cvc", "credit-card-cvc"),
        ("credit_card_name", "credit-card-name"),
        ("credit_card_valid_through", "credit-card-valid-through"),
        ("credit_card_pin", "credit-card-pin"),
        (
            "elster_certificate_file_content",
            "elster-certificate-file-content",
        ),
        ("elster_certificate_password", "elster-certificate-password"),
        (
            "elster_certificate_retrieval_code",
            "elster-certificate-retrieval-code",
        ),
    ] {
        let snake_case_opt = parse_secret_set_value_type(snake_case);
        let kebab_case_opt = parse_secret_set_value_type(kebab_case);

        assert_eq!(
            snake_case_opt, kebab_case_opt,
            "snake_case and kebab-case should parse identically for {snake_case}"
        );
    }
}

#[test]
fn parse_api_key_info() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "api-key",
        "info",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_api_key_secrets() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "api-key",
        "secrets",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_config_commands_save_no_overwrite() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "config",
        "save",
        "/path/to/config.toml",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

// Individual tests for config commands to ensure deterministic snapshot naming
#[test]
fn parse_config_commands_pack() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "config",
        "pack",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_config_save() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "config",
        "save",
        "--overwrite",
        "/path/to/config.toml",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_config_show() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "config",
        "show",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_onboard() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
        "--path",
        "/path/to/config.toml",
        "--overwrite",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_onboard_plain() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
        "--stdout",
        "--plain",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_onboard_without_server_url() {
    let args = ["psonoci", "onboard", "--stdout"];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_backend_auto() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-backend",
        "auto",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_backend_rustls() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-backend",
        "rustls",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_backend_native() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-backend",
        "native",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_root_store_auto() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-root-store",
        "auto",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_root_store_system() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-root-store",
        "system",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_root_store_bundled() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-root-store",
        "bundled",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_root_store_custom_only() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--pem-root-certificate-path",
        "/tmp/custom-ca.pem",
        "--tls-root-store",
        "custom-only",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_backend_and_root_store_combined() {
    let opt = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "--tls-backend",
        "rustls",
        "--tls-root-store",
        "bundled",
        "api-key",
        "info",
    ]);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_tls_backend_for_onboarding() {
    let opt = parse_opt(["psonoci", "--tls-backend", "rustls", "onboard", "--stdout"]);
    let (_, _, http_options) = opt.raw_config.into_onboarding_settings().unwrap();
    assert_eq!(http_options.tls_backend, Some(TlsBackend::Rustls));
}

#[test]
fn tls_backend_overrides_saved_config() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    std::fs::write(
        &path,
        r#"version = "1"
[psono_settings]
api_key_id = "00000000-0000-0000-0000-000000000000"
api_secret_key_hex = "0000000000000000000000000000000000000000000000000000000000000000"
server_url = "https://psonoci.example/"

[http_options]
timeout = 60
max_redirects = 0
use_native_tls = true
"#,
    )
    .unwrap();
    let opt = parse_opt([
        "psonoci",
        "--config-path",
        path.to_str().unwrap(),
        "--tls-backend",
        "rustls",
        "api-key",
        "info",
    ]);
    let (_, config) = opt.raw_config.into_config().unwrap();
    assert_eq!(config.http_options.tls_backend, Some(TlsBackend::Rustls));
    assert!(!config.http_options.use_native_tls);
}

#[test]
fn parse_tls_backend_from_env() {
    let opt = with_cleared_env(|| {
        unsafe { std::env::set_var("PSONO_CI_TLS_BACKEND", "native") };
        let parsed = Opt::try_parse_from(["psonoci", "onboard", "--stdout"]).unwrap();
        unsafe { std::env::remove_var("PSONO_CI_TLS_BACKEND") };
        parsed
    });
    let (_, _, http_options) = opt.raw_config.into_onboarding_settings().unwrap();
    assert_eq!(http_options.tls_backend, Some(TlsBackend::Native));
}

#[test]
fn parse_tls_root_store_for_onboarding_and_env() {
    let opt = parse_opt([
        "psonoci",
        "--tls-root-store",
        "system",
        "onboard",
        "--stdout",
    ]);
    let (_, _, http_options) = opt.raw_config.into_onboarding_settings().unwrap();
    assert_eq!(http_options.tls_root_store, Some(TlsRootStore::System));

    let opt = with_cleared_env(|| {
        unsafe { std::env::set_var("PSONO_CI_TLS_ROOT_STORE", "system") };
        let parsed = Opt::try_parse_from(["psonoci", "onboard", "--stdout"]).unwrap();
        unsafe { std::env::remove_var("PSONO_CI_TLS_ROOT_STORE") };
        parsed
    });
    let (_, _, http_options) = opt.raw_config.into_onboarding_settings().unwrap();
    assert_eq!(http_options.tls_root_store, Some(TlsRootStore::System));
}

#[test]
fn tls_root_store_overrides_saved_config_and_validates_custom_only() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    std::fs::write(
        &path,
        r#"version = "1"
[psono_settings]
api_key_id = "00000000-0000-0000-0000-000000000000"
api_secret_key_hex = "0000000000000000000000000000000000000000000000000000000000000000"
server_url = "https://psonoci.example/"

[http_options]
timeout = 60
max_redirects = 0
"#,
    )
    .unwrap();

    let opt = parse_opt([
        "psonoci",
        "--config-path",
        path.to_str().unwrap(),
        "--tls-root-store",
        "system",
        "api-key",
        "info",
    ]);
    let (_, config) = opt.raw_config.into_config().unwrap();
    assert_eq!(
        config.http_options.tls_root_store,
        Some(TlsRootStore::System)
    );

    let opt_invalid = parse_opt([
        "psonoci",
        "--config-path",
        path.to_str().unwrap(),
        "--tls-root-store",
        "custom-only",
        "api-key",
        "info",
    ]);
    let err = opt_invalid.raw_config.into_config().unwrap_err();
    assert!(
        err.to_string()
            .contains("tls_root_store = \"custom-only\" requires"),
        "unexpected error: {err:#}"
    );

    let opt_with_cert_overrides = parse_opt([
        "psonoci",
        "--config-path",
        path.to_str().unwrap(),
        "--tls-root-store",
        "custom-only",
        "--pem-root-certificate-path",
        "/tmp/override-ca.pem",
        "--der-root-certificate-path",
        "/tmp/override-ca.der",
        "api-key",
        "info",
    ]);
    let (_, config) = opt_with_cert_overrides.raw_config.into_config().unwrap();
    assert_eq!(
        config.http_options.tls_root_store,
        Some(TlsRootStore::CustomOnly)
    );
    assert_eq!(
        config
            .http_options
            .pem_root_certificate_path
            .as_deref()
            .and_then(|p| p.to_str()),
        Some("/tmp/override-ca.pem")
    );
    assert_eq!(
        config
            .http_options
            .der_root_certificate_path
            .as_deref()
            .and_then(|p| p.to_str()),
        Some("/tmp/override-ca.der")
    );

    // Saved config with `tls_root_store = "custom-only"` should validate after applying
    // a CLI-supplied certificate path.
    let custom_only_path = directory.path().join("custom-only.toml");
    std::fs::write(
        &custom_only_path,
        r#"version = "2"
[psono_settings]
api_key_id = "00000000-0000-0000-0000-000000000000"
api_secret_key_hex = "0000000000000000000000000000000000000000000000000000000000000000"
server_url = "https://psonoci.example/"

[http_options]
timeout = 60
max_redirects = 0
tls_root_store = "custom-only"
"#,
    )
    .unwrap();
    let disabled = parse_opt([
        "psonoci",
        "--config-path",
        custom_only_path.to_str().unwrap(),
        "--pem-root-certificate-path",
        "/tmp/cli-ca.pem",
        "--danger-disable-tls-verification",
        "api-key",
        "info",
    ]);
    let err = disabled.raw_config.into_config().unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot be combined with danger_disable_tls_verification"),
        "{err:#}"
    );

    let opt_saved_custom_only_with_cli_pem = parse_opt([
        "psonoci",
        "--config-path",
        custom_only_path.to_str().unwrap(),
        "--pem-root-certificate-path",
        "/tmp/cli-ca.pem",
        "api-key",
        "info",
    ]);
    let (_, config) = opt_saved_custom_only_with_cli_pem
        .raw_config
        .into_config()
        .unwrap();
    assert_eq!(
        config.http_options.tls_root_store,
        Some(TlsRootStore::CustomOnly)
    );
    assert_eq!(
        config
            .http_options
            .pem_root_certificate_path
            .as_deref()
            .and_then(|p| p.to_str()),
        Some("/tmp/cli-ca.pem")
    );
}

#[test]
fn tls_backend_conflicts_with_legacy_cli_flag() {
    let error = parse_opt_error([
        "psonoci",
        "--use-native-tls",
        "--tls-backend",
        "rustls",
        "onboard",
        "--stdout",
    ]);
    assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn parse_onboard_with_config_path() {
    let args = [
        "psonoci",
        "--config-path",
        "/path/to/config.toml",
        "onboard",
        "--stdout",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_onboard_with_config_packed() {
    let args = [
        "psonoci",
        "--config-packed",
        "packed-config-value",
        "onboard",
        "--stdout",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_onboard_stdout_packed() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
        "--stdout",
        "--format",
        "packed",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_onboard_with_polling_options() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
        "--stdout",
        "--polling-timeout",
        "90",
        "--polling-interval",
        "5",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_run() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "run",
        "--clear-env",
        "--filter",
        "11111111-1111-1111-1111-111111111111",
        "--",
        "echo",
        "hello",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn env_vars_rejects_empty_password_alphabet() {
    for command in ["get-or-create", "update-or-create"] {
        let error = parse_opt_error([
            "psonoci",
            "env-vars",
            command,
            "11111111-1111-1111-1111-111111111111",
            "MY_VAR",
            "--danger-password-allowed-chars=",
        ]);
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
        assert!(
            error
                .to_string()
                .contains("--danger-password-allowed-chars")
        );
    }
}

#[test]
fn parse_env_vars_get_or_create() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "env-vars",
        "get-or-create",
        "11111111-1111-1111-1111-111111111111",
        "MY_VAR",
        "--password-length",
        "16",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_env_vars_update_or_create() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "env-vars",
        "update-or-create",
        "11111111-1111-1111-1111-111111111111",
        "MY_VAR",
        "new_value",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_totp_get_token() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "totp",
        "get-token",
        "11111111-1111-1111-1111-111111111111",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_totp_validate_token() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "totp",
        "validate-token",
        "11111111-1111-1111-1111-111111111111",
        "123456",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_totp_get_url() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "totp",
        "get-url",
        "11111111-1111-1111-1111-111111111111",
        "--issuer",
        "MyApp",
        "--account-name",
        "user@example.com",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_ssh_add() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "ssh",
        "add",
        "11111111-1111-1111-1111-111111111111",
        "--key-lifetime",
        "3600",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_gpg_sign() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "gpg",
        "sign",
        "11111111-1111-1111-1111-111111111111",
        "--armor",
        "-o",
        "/path/to/output",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_gpg_verify() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "gpg",
        "verify",
        "11111111-1111-1111-1111-111111111111",
        "-s",
        "/path/to/sig",
        "--verbose",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_license() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "license",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_secret_get() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "get",
        "11111111-1111-1111-1111-111111111111",
        "json",
    ];

    let opt = parse_opt(args);

    insta::assert_json_snapshot!(&opt);
}

#[test]
fn parse_secret_get_fails_without_globals() {
    let args = [
        "psonoci",
        "secret",
        "get",
        "11111111-1111-1111-1111-111111111111",
        "json",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_invalid_subcommand() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "invalid-command",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_missing_required_argument() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "get",
        // Missing secret_id argument
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_invalid_value_type() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "secret",
        "get",
        "11111111-1111-1111-1111-111111111111",
        "invalid-type",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_invalid_api_key_format() {
    let args = [
        "psonoci",
        "--api-key-id",
        "invalid-uuid-format",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "api-key",
        "info",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_missing_server_url() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        // Missing --server-url
        "api-key",
        "info",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_invalid_hex_key() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "invalid-hex-format",
        "--server-url",
        "https://psono.pw/server",
        "api-key",
        "info",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_conflicting_arguments() {
    let args = [
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--server-url",
        "https://psono.pw/server",
        "config",
        "save",
        "--overwrite",
        "/path/to/config.toml",
        "--overwrite", // Duplicate flag
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_onboard_missing_output_target() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_onboard_conflicting_output_targets() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
        "--stdout",
        "--path",
        "/path/to/config.toml",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn parse_fails_onboard_overwrite_with_stdout() {
    let args = [
        "psonoci",
        "--server-url",
        "https://psono.pw/server",
        "onboard",
        "--stdout",
        "--overwrite",
    ];

    let error = parse_opt_error(args);
    insta::assert_snapshot!(error.to_string());
}

#[test]
fn custom_only_rejects_disabled_verification_from_saved_configs() {
    use psonoci::config::ConfigSaveFormat;

    let saved = parse_opt([
        "psonoci",
        "--api-key-id",
        "00000000-0000-0000-0000-000000000000",
        "--api-secret-key-hex",
        &"00".repeat(32),
        "--server-url",
        "https://psonoci.example/",
        "--danger-disable-tls-verification",
        "config",
        "show",
    ])
    .raw_config
    .into_config()
    .unwrap()
    .1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    saved.save(&path, ConfigSaveFormat::Toml, false).unwrap();
    let packed = saved
        .to_string(ConfigSaveFormat::MessagePackBase58)
        .unwrap();
    for (flag, value) in [
        ("--config-path", path.to_str().unwrap()),
        ("--config-packed", packed.as_str()),
    ] {
        for backend in ["native", "rustls"] {
            let args = [
                "psonoci",
                flag,
                value,
                "--tls-backend",
                backend,
                "--tls-root-store",
                "custom-only",
                "--pem-root-certificate-path",
                "root.pem",
            ];
            let regular = parse_opt(args.into_iter().chain(["api-key", "info"]));
            let onboard = parse_opt(args.into_iter().chain(["onboard", "--stdout"]));
            for err in [
                regular.raw_config.into_config().unwrap_err(),
                onboard.raw_config.into_onboarding_settings().unwrap_err(),
            ] {
                assert!(
                    err.to_string()
                        .contains("cannot be combined with danger_disable_tls_verification"),
                    "{err:#}"
                );
            }
        }
    }
}
