use std::ffi::OsString;
use std::fmt::Display;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::api::{SecretValueType, parse_url};
use crate::config::{Config, ConfigLoader, HttpOptions, PsonoSettings};
use crate::crypto::parse_secret_key;
use crate::sensitive::SensitiveString;

#[derive(Debug, Serialize)]
pub struct Opt {
    pub command: Command,
    pub raw_config: RawConfig,
}

#[derive(Parser, Debug, Serialize)]
#[command(
    name = "psonoci",
    about = "Psono CI Client (https://gitlab.com/esaqa/psono/psono-ci)",
    author = "Bernd Kaiser",
    version,
    help_template = "{name} {version}\n{author-with-newline}{about-with-newline}\n{usage-heading} {usage}\n\n{all-args}"
)]
struct ParsedOpt {
    #[clap(subcommand)]
    command: Command,
    #[clap(flatten)]
    raw_config: RawConfig,
}

#[derive(Parser, Debug, Serialize)]
#[command(
    name = "psonoci",
    about = "Psono CI Client (https://gitlab.com/esaqa/psono/psono-ci)",
    author = "Bernd Kaiser",
    version,
    help_template = "{name} {version}\n{author-with-newline}{about-with-newline}\n{usage-heading} {usage}\n\n{all-args}"
)]
struct ParsedOnboardingOpt {
    #[clap(subcommand)]
    command: Command,
    #[clap(flatten)]
    raw_config: OnboardingRawConfig,
}

impl Opt {
    pub fn parse() -> Self {
        Self::try_parse_from(std::env::args_os()).unwrap_or_else(|err| err.exit())
    }

    pub fn try_parse_from<I, T>(itr: I) -> std::result::Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let args: Vec<OsString> = itr.into_iter().map(Into::into).collect();

        if is_onboarding_invocation(&args) {
            ParsedOnboardingOpt::try_parse_from(args).map(|parsed| Self {
                command: parsed.command,
                raw_config: parsed.raw_config.into(),
            })
        } else {
            ParsedOpt::try_parse_from(args).map(|parsed| Self {
                command: parsed.command,
                raw_config: parsed.raw_config,
            })
        }
    }
}

#[derive(Parser, Debug, Serialize)]
pub struct RawConfig {
    // psono server options
    #[clap(flatten)]
    pub psono_settings: RawPsonoSettings,
    #[clap(flatten)]
    pub http_options: HttpOptions,

    #[clap(
        long,
        name = "config_packed",
        env = "PSONO_CI_CONFIG_PACKED",
        help = "psonci config as packed string"
    )]
    pub config_packed: Option<String>,

    #[clap(
        short = 'c',
        long,
        name = "config_path",
        env = "PSONO_CI_CONFIG_PATH",
        help = "psonoci config path"
    )]
    pub config_path: Option<PathBuf>,
}

#[derive(Parser, Debug, Serialize)]
struct OnboardingRawConfig {
    #[clap(flatten)]
    psono_settings: OnboardingRawPsonoSettings,
    #[clap(flatten)]
    http_options: HttpOptions,

    #[clap(
        long,
        name = "config_packed",
        env = "PSONO_CI_CONFIG_PACKED",
        help = "psonci config as packed string"
    )]
    config_packed: Option<String>,

    #[clap(
        short = 'c',
        long,
        name = "config_path",
        env = "PSONO_CI_CONFIG_PATH",
        help = "psonoci config path"
    )]
    config_path: Option<PathBuf>,
}

impl From<OnboardingRawConfig> for RawConfig {
    fn from(value: OnboardingRawConfig) -> Self {
        Self {
            psono_settings: RawPsonoSettings {
                api_key_id: value.psono_settings.api_key_id,
                api_secret_key_hex: value.psono_settings.api_secret_key_hex,
                server_url: value.psono_settings.server_url,
            },
            http_options: value.http_options,
            config_packed: value.config_packed,
            config_path: value.config_path,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum ConfigSource {
    Args,
    File(String),
    Pack,
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum OnboardOutputFormat {
    Toml,
    Packed,
}

impl Display for ConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ConfigSource::Args => "command line args".to_string(),
            ConfigSource::File(fp) => format!("--config-path '{}'", fp),
            ConfigSource::Pack => "--config-packed".to_string(),
        };

        write!(f, "{}", s)
    }
}

impl RawConfig {
    fn load_saved_config(&self) -> Result<Option<(ConfigSource, Config)>> {
        let (source, mut config) = if let Some(config_packed) = &self.config_packed {
            (
                ConfigSource::Pack,
                ConfigLoader::from_str_for_override(
                    config_packed,
                    crate::config::ConfigSaveFormat::MessagePackBase58,
                )?,
            )
        } else if let Some(config_path) = &self.config_path {
            let path_str = config_path.as_path().display().to_string();
            (
                ConfigSource::File(path_str),
                ConfigLoader::load_for_override(config_path, crate::config::ConfigSaveFormat::Toml)
                    .context("loading config failed")?,
            )
        } else {
            return Ok(None);
        };

        if let Some(backend) = self.http_options.tls_backend {
            config.http_options.tls_backend = Some(backend);
            config.http_options.use_native_tls = false;
        }
        if let Some(root_store) = self.http_options.tls_root_store {
            config.http_options.tls_root_store = Some(root_store);
        }
        if let Some(der_path) = &self.http_options.der_root_certificate_path {
            config.http_options.der_root_certificate_path = Some(der_path.clone());
        }
        if let Some(pem_path) = &self.http_options.pem_root_certificate_path {
            config.http_options.pem_root_certificate_path = Some(pem_path.clone());
        }
        // A CLI danger flag must conflict with a saved custom-only store too.
        // Never enable it implicitly when loading saved settings.
        config
            .http_options
            .validate_with_cli_flags(self.http_options.danger_disable_tls_verification)?;
        Ok(Some((source, config)))
    }

    pub fn into_config(self) -> Result<(ConfigSource, Config)> {
        if let Some(saved) = self.load_saved_config()? {
            return Ok(saved);
        }

        self.http_options.validate()?;

        let psono_settings = PsonoSettings {
            api_key_id: self
                .psono_settings
                .api_key_id
                .ok_or_else(|| anyhow::anyhow!("api_key_id not set"))?,
            api_secret_key_hex: self
                .psono_settings
                .api_secret_key_hex
                .ok_or_else(|| anyhow::anyhow!("api_secret_key_hex not set"))?,
            server_url: self
                .psono_settings
                .server_url
                .ok_or_else(|| anyhow::anyhow!("server_url not set"))?,
        };

        Ok((
            ConfigSource::Args,
            Config {
                psono_settings,
                http_options: self.http_options,
            },
        ))
    }

    pub fn into_onboarding_settings(self) -> Result<(ConfigSource, Option<Url>, HttpOptions)> {
        if let Some((source, config)) = self.load_saved_config()? {
            return Ok((
                source,
                Some(config.psono_settings.server_url),
                config.http_options,
            ));
        }

        self.http_options.validate()?;

        Ok((
            ConfigSource::Args,
            self.psono_settings.server_url,
            self.http_options,
        ))
    }
}

#[derive(Parser, Debug, Serialize)]
pub struct RawPsonoSettings {
    #[clap(
        long,
        env = "PSONO_CI_API_KEY_ID",
        help = "Api key as uuid",
        required_unless_present_any = ["config_packed", "config_path"]
    )]
    pub api_key_id: Option<Uuid>,
    #[clap(
        long,
        env = "PSONO_CI_API_SECRET_KEY_HEX",
        value_parser = parse_secret_key,
        help = "Api secret key as 64 byte hex string",
        required_unless_present_any = ["config_packed", "config_path"]
    )]
    pub api_secret_key_hex: Option<SensitiveString>,
    #[clap(
        long,
        env = "PSONO_CI_SERVER_URL",
        value_parser = parse_url,
        help = "Url of the psono backend server",
        required_unless_present_any = ["config_packed", "config_path"]
    )]
    pub server_url: Option<Url>,
}

#[derive(Parser, Debug, Serialize)]
struct OnboardingRawPsonoSettings {
    #[clap(long, env = "PSONO_CI_API_KEY_ID", help = "Api key as uuid")]
    api_key_id: Option<Uuid>,
    #[clap(
        long,
        env = "PSONO_CI_API_SECRET_KEY_HEX",
        value_parser = parse_secret_key,
        help = "Api secret key as 64 byte hex string"
    )]
    api_secret_key_hex: Option<SensitiveString>,
    #[clap(
        long,
        env = "PSONO_CI_SERVER_URL",
        value_parser = parse_url,
        help = "Url of the psono backend server",
    )]
    server_url: Option<Url>,
}

fn is_onboarding_invocation(args: &[OsString]) -> bool {
    let mut positionals = Vec::new();
    let mut skip_next = false;

    for arg in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }

        let arg_str = arg.to_string_lossy();
        if matches!(
            arg_str.as_ref(),
            "--api-key-id"
                | "--api-secret-key-hex"
                | "--server-url"
                | "--timeout"
                | "--max-redirects"
                | "--der-root-certificate-path"
                | "--pem-root-certificate-path"
                | "--tls-backend"
                | "--tls-root-store"
                | "--config-packed"
                | "--config-path"
                | "-c"
        ) {
            skip_next = true;
            continue;
        }

        if arg_str.starts_with('-') {
            continue;
        }

        positionals.push(arg_str.into_owned());
    }

    matches!(positionals.as_slice(), [command, ..] if command == "onboard")
}

#[derive(Subcommand, Debug, Serialize)]
pub enum Command {
    #[clap(about = "Bootstraps a psonoci config via device authentication")]
    Onboard(OnboardCommand),
    #[clap(about = "Psono secret commands (/api-key-access/secret/)")]
    Secret {
        #[clap(subcommand)]
        command: SecretCommand,
    },
    #[clap(about = "Psono api-key inspect (/api-key-access/inspect/)")]
    ApiKey {
        #[clap(subcommand)]
        command: ApiKeyCommand,
    },
    #[clap(about = "Config commands (create, save, pack,...)")]
    Config {
        #[clap(subcommand)]
        command: ConfigCommand,
    },
    #[clap(about = "Spawns processes with environment vars from the api-keys secrets")]
    Run {
        #[clap(flatten)]
        run: RunCommand,
    },
    #[clap(about = "Convenience commands on environment variable secrets")]
    EnvVars {
        #[clap(subcommand)]
        command: EnvVarsCommand,
    },
    #[clap(about = "TOTP commands")]
    Totp {
        #[clap(subcommand)]
        command: TotpCommand,
    },
    #[clap(about = "SSH commands")]
    #[cfg(unix)]
    Ssh {
        #[clap(subcommand)]
        command: SshCommand,
    },
    #[clap(about = "GPG commands")]
    Gpg {
        #[clap(subcommand)]
        command: GpgCommand,
    },
    #[clap(about = "Prints psonoci's license")]
    License,
}

#[derive(Args, Debug, Serialize)]
#[command(group(
    ArgGroup::new("output_target")
        .args(["path", "stdout"])
        .required(true)
        .multiple(false)
))]
pub struct OnboardCommand {
    #[clap(short, long, help = "Write the generated config to this file")]
    pub path: Option<PathBuf>,
    #[clap(long, help = "Print the generated config to standard output")]
    pub stdout: bool,
    #[clap(
        long,
        help = "Use the plain text prompt instead of the interactive selector"
    )]
    pub plain: bool,
    #[clap(
        long,
        value_enum,
        default_value_t = OnboardOutputFormat::Toml,
        help = "Output format for --path or --stdout"
    )]
    pub format: OnboardOutputFormat,
    #[clap(
        long = "polling-timeout",
        default_value_t = 60,
        help = "Maximum time to wait for device approval, in seconds"
    )]
    pub polling_timeout: u64,
    #[clap(
        long = "polling-interval",
        default_value_t = 3,
        help = "Seconds between device approval polling requests"
    )]
    pub polling_interval: u64,
    #[clap(
        short,
        long,
        help = "Overwrite the output file if it already exists",
        requires = "path",
        conflicts_with = "stdout"
    )]
    pub overwrite: bool,
}

#[derive(Subcommand, Debug, Serialize)]
pub enum SecretCommand {
    #[clap(about = "Get a psono secret")]
    Get {
        #[clap(required = true, help = "The secret's uuid")]
        secret_id: Uuid,
        #[clap(
            required = true,
            value_enum,
            ignore_case = true,
            help = "Which secret value-type to return ('json' returns all value-types in a json object)"
        )]
        secret_value_type: SecretValueType,
    },
    #[clap(about = "Set a psono secret")]
    Set {
        #[clap(required = true, help = "The secret's uuid")]
        secret_id: Uuid,
        #[clap(
            required = true,
            value_enum,
            ignore_case = true,
            help = "Which secret value-type to set ('json' not yet supported)"
        )]
        secret_value_type: SecretValueType,
        #[clap(required = true, help = "The new value to set for type")]
        secret_new_value: String,
    },
}

#[derive(Subcommand, Debug, Serialize)]
pub enum ApiKeyCommand {
    #[clap(about = "Prints the meta info of a api-key and lists all its secret ids")]
    Info,
    #[clap(about = "Prints all secrets of an api-key as JSON")]
    Secrets,
}

#[derive(Subcommand, Debug, Serialize)]
pub enum ConfigCommand {
    #[clap(
        about = "Pack psonoci config into base58 encoded MessagePack string which can be used by --config-packed"
    )]
    Pack,
    #[clap(about = "Save psonoci config into a toml file which can be loaded with --config-path")]
    Save {
        #[clap(
            short,
            long,
            help = "Only if overwrite is set, psonoci will replace a config"
        )]
        overwrite: bool,
        #[clap(required = true, help = "Output path")]
        path: PathBuf,
    },
    #[clap(about = "Displays the current config in toml format")]
    Show,
}

#[derive(Parser, Debug, Serialize)]
pub struct RunCommand {
    #[clap(
        short,
        long,
        help = "Spawn process only with the env vars from the psono datastore"
    )]
    pub clear_env: bool,
    #[clap(
        short = 'f',
        long,
        name = "secret_uuid",
        help = "Only include env vars from secrets explicitly supplied"
    )]
    pub filter: Option<Vec<Uuid>>,
    #[clap(
        help = "The command you want to run. It's recommended to prefix it with '--' so additional flags won't be interpreted by psonoci"
    )]
    pub command_values: Vec<OsString>,
}

#[derive(Parser, Debug, Serialize)]
pub struct PasswordCreationSettings {
    #[clap(
        short = 'n',
        long,
        name = "num_chars",
        default_value = "21",
        help = "If a password needs to be created use l chars (unicode graphemes).\nImportant: if you are using unicode chars/graphemes with more than one byte per char, the password byte length will be bigger than the num of chars"
    )]
    pub password_length: usize,
    #[clap(
        short = 'a',
        long,
        name = "allowed_password_chars",
        value_parser = clap::builder::NonEmptyStringValueParser::new(),
        help = "By default psono uses alphanumeric chars ([a-zA-Z0-9]) for the created passwords.\nThis option overwrites the default charset.\nIMPORTANT: Make sure to supply enough chars, otherwise the password will be insecure."
    )]
    pub danger_password_allowed_chars: Option<String>,
}

impl Default for PasswordCreationSettings {
    fn default() -> Self {
        Self {
            password_length: 21,
            danger_password_allowed_chars: None,
        }
    }
}

#[derive(Subcommand, Debug, Serialize)]
pub enum EnvVarsCommand {
    #[clap(
        about = "Get or create env var for a specific secret. Will always get the first secret the first secret with the specified name in the env var list"
    )]
    GetOrCreate {
        #[clap(
            required = true,
            help = "The uuid of the secret containing the env var"
        )]
        secret_id: Uuid,
        #[clap(required = true, help = "The name of the env var")]
        env_var_name: String,
        #[clap(flatten)]
        password_creation_settings: PasswordCreationSettings,
    },
    #[clap(
        about = "Update or create env var for a specific secret and then returns the value. Will always update the first secret with the specified name in the env var list. If no new value is supplied, a random value will be created"
    )]
    UpdateOrCreate {
        #[clap(
            required = true,
            help = "The uuid of the secret containing the env var"
        )]
        secret_id: Uuid,
        #[clap(required = true, help = "The name of the env var")]
        env_var_name: String,
        #[clap(
            help = "The value of the env var. If no value is provided, a random one will be created"
        )]
        env_var_value: Option<String>,
        #[clap(flatten)]
        password_creation_settings: PasswordCreationSettings,
    },
}

#[derive(Subcommand, Debug, Serialize)]
pub enum TotpCommand {
    #[clap(about = "Get the current token for a TOTP or website secret")]
    GetToken {
        #[clap(
            required = true,
            help = "The uuid of the secret containing the totp data"
        )]
        secret_id: Uuid,
    },
    #[clap(about = "Check if a token is currently valid for a TOTP or website secret")]
    ValidateToken {
        #[clap(
            required = true,
            help = "The uuid of the secret containing the totp data"
        )]
        secret_id: Uuid,
        #[clap(required = true, help = "The token to validate")]
        token: String,
    },
    #[clap(about = "Get the otpauth url for a TOTP or website secret")]
    GetUrl {
        #[clap(
            required = true,
            help = "The uuid of the secret containing the totp data"
        )]
        secret_id: Uuid,
        #[clap(long, help = "TOTP issuer for URL")]
        issuer: Option<String>,
        #[clap(long, help = "TOTP account name for URL")]
        account_name: Option<String>,
    },
}

#[derive(Subcommand, Debug, Serialize)]
pub enum SshCommand {
    Add(SshAddCommand),
}

#[derive(Parser, Debug, Serialize)]
pub struct SshAddCommand {
    #[clap(
        required = true,
        help = "The uuid of the secret containing the ssh key"
    )]
    pub secret_id: Uuid,

    #[clap(long, help = "Path of the SSH_AUTH_SOCK (overwrites $SSH_AUTH_SOCK)")]
    pub ssh_auth_sock_path: Option<PathBuf>,

    #[clap(long, help = "Optional passphrase which was used to encrypt the key")]
    pub key_passphrase: Option<String>,

    #[clap(
        long,
        help = "This constraint requests that the agent limit the key's lifetime by deleting it after the specified duration (in seconds) has elapsed from the time the key was added to the agent"
    )]
    pub key_lifetime: Option<u32>,

    #[clap(
        long,
        help = "This constraint requests that the agent require explicit user confirmation for each private key operation using the key"
    )]
    pub key_confirmation: bool,
}

#[derive(Subcommand, Debug, Serialize)]
pub enum GpgCommand {
    Sign(GpgSignCommand),
    Verify(GpgVerifyCommand),
}

#[derive(Parser, Debug, Serialize)]
pub struct GpgSignCommand {
    #[clap(
        required = true,
        help = "The uuid of the secret containing the gpg private key"
    )]
    pub secret_id: Uuid,

    #[clap(help = "Input file path. If no path is given, reads from stdin")]
    pub input_file: Option<PathBuf>,

    #[clap(
        short = 'o',
        long,
        name = "output path",
        help = "Output file path. If no path is given, writes to stdout"
    )]
    pub output: Option<PathBuf>,

    #[clap(short = 'a', long, help = "Armor the gpg signature")]
    pub armor: bool,
}

#[derive(Parser, Debug, Serialize)]
pub struct GpgVerifyCommand {
    #[clap(
        required = true,
        help = "The uuid of the secret containing the gpg private key"
    )]
    pub secret_id: Uuid,

    #[clap(help = "Input file path. If no path is given, reads from stdin")]
    pub input_file: Option<PathBuf>,

    #[clap(
        short = 's',
        long,
        name = "signature path",
        help = "Signature file path"
    )]
    pub signature: PathBuf,

    #[clap(short = 'q', long, help = "Do not print verification error")]
    pub quiet: bool,

    #[clap(short = 'v', long, help = "Print success message")]
    pub verbose: bool,
}
