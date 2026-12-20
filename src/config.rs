use std::fs;
use std::fs::Permissions;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use clap::{Args, ValueEnum};
use const_format::concatcp;
use rmp_serde::Deserializer as MessagePackDeserializer;
use rmp_serde::Serializer as MessagePackSerializer;
use serde::de::DeserializeOwned;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tempfile::NamedTempFile;
use url::Url;
use uuid::Uuid;

use crate::crypto::parse_secret_key;
use crate::sensitive::SensitiveString;

static CONFIG_LOADER_BASE58_ERROR: &str = "decoding base58 failed";

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "version")]
pub enum ConfigLoader {
    #[serde(rename = "1")]
    V1(ConfigV1),
    #[serde(rename = "2")]
    V2(ConfigV1),
}

static CONFIG_DESERIALIZING_MESSAGE_PACK_FAILED: &str = "deserializing message pack failed";

pub fn deserialize_message_pack<O: DeserializeOwned>(raw: &[u8]) -> Result<O> {
    let cursor = Cursor::new(raw);
    let mut d = MessagePackDeserializer::new(cursor);
    Deserialize::deserialize(&mut d).context(CONFIG_DESERIALIZING_MESSAGE_PACK_FAILED)
}

static CONFIG_SERIALIZING_MESSAGE_PACK_FAILED: &str = "serializing to message pack failed";

pub fn serialize_message_pack<I: Serialize>(input: I) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut s = MessagePackSerializer::new(&mut buf);
    input
        .serialize(&mut s)
        .context(CONFIG_SERIALIZING_MESSAGE_PACK_FAILED)?;

    Ok(buf)
}

impl ConfigLoader {
    fn format_version_error(err: anyhow::Error) -> anyhow::Error {
        let msg = err.to_string();
        if msg.contains("unknown variant") && msg.contains("expected `1` or `2`") {
            return err.context("unsupported config version; update psonoci to read this config");
        }
        err
    }

    fn parse_raw(s: &str, format: ConfigSaveFormat) -> Result<Config> {
        let cl: ConfigLoader = match format {
            ConfigSaveFormat::Toml => {
                toml::from_str(s).map_err(|err| Self::format_version_error(err.into()))?
            }
            // ConfigSaveFormat::JSON => {
            //     todo!()
            // }
            ConfigSaveFormat::MessagePackBase58 => {
                let raw: Vec<u8> = bs58::decode(s)
                    .into_vec()
                    .context(CONFIG_LOADER_BASE58_ERROR)?;
                deserialize_message_pack(&raw).map_err(Self::format_version_error)?
            }
        };

        match cl {
            ConfigLoader::V1(config) => {
                if config.http_options.tls_backend.is_some()
                    || config.http_options.tls_root_store.is_some()
                {
                    return Err(anyhow!(
                        "tls_backend and tls_root_store require config version = \"2\"; set `version = \"2\"` in your config file"
                    ));
                }
                Ok(config)
            }
            ConfigLoader::V2(config) => Ok(config),
        }
    }

    pub fn from_str(s: &str, format: ConfigSaveFormat) -> Result<Config> {
        let config = Self::parse_raw(s, format)?;
        config.http_options.validate()?;
        Ok(config)
    }

    pub(crate) fn from_str_for_override(s: &str, format: ConfigSaveFormat) -> Result<Config> {
        let config = Self::parse_raw(s, format)?;
        config.http_options.validate_backend_conflict()?;
        Ok(config)
    }

    pub fn load(path: &PathBuf, format: ConfigSaveFormat) -> Result<Config> {
        let raw = fs::read_to_string(path)?;

        ConfigLoader::from_str(&raw, format)
    }

    pub(crate) fn load_for_override(path: &PathBuf, format: ConfigSaveFormat) -> Result<Config> {
        let raw = fs::read_to_string(path)?;

        ConfigLoader::from_str_for_override(&raw, format)
    }
}

#[derive(Args, Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ConfigV1 {
    // psono server options
    #[clap(flatten)]
    pub psono_settings: PsonoSettings,
    #[clap(flatten)]
    #[serde(default)]
    pub http_options: HttpOptions,
}

pub type Config = ConfigV1;

#[derive(Clone, Copy)]
pub enum ConfigSaveFormat {
    Toml,
    // JSON,
    MessagePackBase58,
}

impl ConfigV1 {
    pub fn to_string(&self, format: ConfigSaveFormat) -> Result<String> {
        // Emit V2 whenever new TLS options are present so older clients reject
        // policies they cannot enforce instead of silently ignoring them.
        let config_loader = if self.http_options.tls_backend.is_some()
            || self.http_options.tls_root_store.is_some()
        {
            ConfigLoader::V2(self.clone())
        } else {
            ConfigLoader::V1(self.clone())
        };

        let serialized = match format {
            ConfigSaveFormat::Toml => {
                toml::to_string(&config_loader).context("serializing to toml failed")?
            }
            // ConfigSaveFormat::JSON => {
            //     serde_json::to_string(&config_loader).context("serializing to json failed")?
            // }
            ConfigSaveFormat::MessagePackBase58 => {
                let buf = serialize_message_pack(config_loader)
                    .context("serializing to messagepack failed")?;
                bs58::encode(&buf).into_string()
            }
        };

        Ok(serialized)
    }

    pub fn save(&self, path: &PathBuf, format: ConfigSaveFormat, overwrite: bool) -> Result<()> {
        if path.is_dir() {
            return Err(anyhow!("toml path is a directory"));
        }

        if path.exists() && !overwrite {
            return Err(anyhow!(
                "toml output path already exists and overwrite is not set"
            ));
        }

        let serialized = self.to_string(format)?;

        #[cfg(unix)]
        save_unix(path, &serialized)?;

        #[cfg(windows)]
        save_windows(path, &serialized)?;

        #[cfg(not(any(unix, windows)))]
        save_default(path, &serialized)?;

        Ok(())
    }
}

fn create_tmp_file(parent: &Path, permissions: Option<Permissions>) -> Result<NamedTempFile> {
    use tempfile::Builder;

    let mut builder = Builder::new();
    builder.prefix(".psonoci-config-").suffix(".tmp");

    if let Some(perms) = permissions {
        builder.permissions(perms);
    }

    builder
        .tempfile_in(parent)
        .context("failed to create named temporary config file")
}

#[cfg(unix)]
fn save_unix(path: &Path, serialized: &str) -> Result<()> {
    use std::fs::{File, Permissions};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let owner_only_rw_permissions = Permissions::from_mode(0o600);

    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    let mut temp_file = create_tmp_file(parent, Some(owner_only_rw_permissions.clone()))?;

    temp_file
        .as_file_mut()
        .write_all(serialized.as_bytes())
        .context("writing serialized config failed to temporary file")?;
    temp_file
        .as_file()
        .sync_all()
        .context("syncing temporary config file failed")?;
    fs::set_permissions(temp_file.path(), owner_only_rw_permissions.clone())
        .context("setting temporary config file permissions failed")?;

    temp_file.persist(path).map_err(|err| {
        anyhow!(
            "renaming temporary config file failed from {} to {}: {}",
            err.file.path().display(),
            path.display(),
            err.error
        )
    })?;
    fs::set_permissions(path, owner_only_rw_permissions)
        .context("setting final config file permissions failed")?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing config directory failed at {}", parent.display()))?;

    Ok(())
}

#[cfg(windows)]
fn save_windows(path: &Path, serialized: &str) -> Result<()> {
    use std::io::Write;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    // 1. Create a secure temp file with your "psonoci" branding
    // On Windows, tempfile creates the file with restricted access by default.
    let mut temp_file = create_tmp_file(parent, None)?;

    // 2. Apply your secure DACL immediately (before writing data)
    // This ensures only the user can read the content we are about to write.
    apply_windows_secure_dacl(temp_file.path())?;

    // 3. Write and Sync
    temp_file
        .write_all(serialized.as_bytes())
        .context("writing serialized config failed")?;
    temp_file
        .as_file()
        .sync_all()
        .context("syncing temporary file failed")?;

    // 4. Atomic Replace
    // persist() on Windows uses MoveFileEx which is atomic if on the same drive.
    temp_file.persist(path).map_err(|err| {
        anyhow!(
            "failed to replace config file: {}. Temp file left at: {}",
            err.error,
            err.file.path().display()
        )
    })?;

    // 5. Final DACL check
    // MoveFileEx usually preserves the DACL of the source (the temp file),
    // but it's good practice to ensure the final path is locked down.
    apply_windows_secure_dacl(path)?;

    Ok(())
}

#[cfg(windows)]
fn apply_windows_secure_dacl(path: &Path) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SetFileSecurityW,
    };

    let user_sid = current_process_user_sid_string()?;
    // SDDL breakdown:
    // - `D:` starts the DACL definition
    // - `P` marks the DACL as protected so parent ACLs are not inherited
    // - `(A;;FA;;;SY)` allows full access to LocalSystem
    // - `(A;;FA;;;BA)` allows full access to built-in Administrators
    // - `(A;;FA;;;{user_sid})` allows full access to the current user
    let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})");

    let sddl_wide: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

    let mut security_descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1 as u32,
            &mut security_descriptor,
            null_mut(),
        )
    };
    if converted == 0 {
        return Err(anyhow!(
            "creating windows security descriptor failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let applied = unsafe {
        SetFileSecurityW(
            path_wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            security_descriptor,
        )
    };
    let free_result = unsafe { LocalFree(security_descriptor as _) };

    if free_result != std::ptr::null_mut() {
        return Err(anyhow!(
            "freeing windows security descriptor failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    if applied == 0 {
        return Err(anyhow!(
            "setting windows config file permissions failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}

#[cfg(windows)]
fn current_process_user_sid_string() -> Result<String> {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token_handle: HANDLE = null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
    if opened == 0 {
        return Err(anyhow!(
            "opening current process token failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let result = (|| -> Result<String> {
        let mut token_info_length = 0u32;
        unsafe {
            let _ = GetTokenInformation(
                token_handle,
                TokenUser,
                null_mut(),
                0,
                &mut token_info_length,
            );
        }

        let mut token_info = vec![0u8; token_info_length as usize];
        let populated = unsafe {
            GetTokenInformation(
                token_handle,
                TokenUser,
                token_info.as_mut_ptr().cast(),
                token_info_length,
                &mut token_info_length,
            )
        };
        if populated == 0 {
            return Err(anyhow!(
                "reading current process token user failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let token_user = unsafe { &*(token_info.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_wide = null_mut();
        let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) };
        if converted == 0 {
            return Err(anyhow!(
                "converting current process user sid failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let sid_string = (|| -> Result<String> {
            let mut len = 0usize;
            unsafe {
                while *sid_wide.add(len) != 0 {
                    len += 1;
                }
                Ok(String::from_utf16(&std::slice::from_raw_parts(
                    sid_wide, len,
                ))?)
            }
        })();

        let free_result = unsafe { LocalFree(sid_wide as _) };
        if free_result != std::ptr::null_mut() {
            return Err(anyhow!(
                "freeing windows sid string failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        sid_string
    })();

    let close_result = unsafe { CloseHandle(token_handle) };
    if close_result == 0 {
        return Err(anyhow!(
            "closing current process token handle failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    result
}

#[cfg(not(any(unix, windows)))]
fn save_default(path: &Path, serialized: &str) -> Result<()> {
    fs::write(path, serialized).context("writing serialized config failed")
}

pub const DEFAULT_TIMEOUT: usize = 60;
pub const DEFAULT_MAX_REDIRECTS: usize = 0;

fn default_timeout() -> usize {
    DEFAULT_TIMEOUT
}

fn default_as_false() -> bool {
    false
}

#[derive(ValueEnum, Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TlsBackend {
    Auto,
    Rustls,
    Native,
}

#[derive(ValueEnum, Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TlsRootStore {
    /// Use system roots, fall back to bundled Mozilla roots if the system CA bundle is missing on Linux, and add any supplied PEM/DER roots
    Auto,
    /// Use system roots and add any supplied PEM/DER roots
    System,
    /// Use bundled Mozilla roots (webpki-root-certs) and add any supplied PEM/DER roots
    Bundled,
    /// Trust only roots supplied via --pem-root-certificate-path or --der-root-certificate-path (at least one required)
    CustomOnly,
}

#[derive(Args, Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct HttpOptions {
    #[clap(
        long,
        env = "PSONO_CI_TIMEOUT",
        default_value = concatcp!(DEFAULT_TIMEOUT),
        help = "Connection timeout in seconds"
    )]
    #[serde(default = "default_timeout")]
    pub timeout: usize,
    #[clap(
        long,
        env = "PSONO_CI_MAX_REDIRECTS",
        default_value = concatcp!(DEFAULT_MAX_REDIRECTS),
        help = "Maximum numbers of redirects"
    )]
    pub max_redirects: usize,

    // TLS options and flags
    #[clap(long, help = "Deprecated: use --tls-backend native instead")]
    #[serde(default = "default_as_false")]
    pub use_native_tls: bool,
    #[clap(
        long,
        help = "DANGER: completely disables all TLS (common name and certificate) verification. You should not use this. A better approach is just using plain http so there's no false sense of security (Psono secrets are still authenticated)"
    )]
    #[serde(default = "default_as_false")]
    pub danger_disable_tls_verification: bool,
    #[clap(
        long,
        env = "PSONO_CI_ADD_DER_ROOT_CERTIFICATE_PATH",
        value_parser,
        help = "Path to a DER encoded root certificate which should be added to the trust store"
    )]
    pub der_root_certificate_path: Option<PathBuf>,
    #[clap(
        long,
        env = "PSONO_CI_ADD_PEM_ROOT_CERTIFICATE_PATH",
        value_parser,
        help = "Path to a pem encoded root certificate which should be added to the trust store"
    )]
    pub pem_root_certificate_path: Option<PathBuf>,

    // Keep trailing optional fields in order for compatibility with existing packed configs.
    #[clap(
        long,
        env = "PSONO_CI_TLS_BACKEND",
        value_enum,
        conflicts_with = "use_native_tls",
        help = "Select the TLS backend (defaults to auto)"
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_backend: Option<TlsBackend>,

    #[clap(
        long,
        env = "PSONO_CI_TLS_ROOT_STORE",
        value_enum,
        help = "Select the TLS root certificate store (defaults to auto)"
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_root_store: Option<TlsRootStore>,
}

impl Serialize for HttpOptions {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let human_readable = serializer.is_human_readable();
        let include_tls_root_store = self.tls_root_store.is_some();
        let include_tls_backend =
            self.tls_backend.is_some() || (!human_readable && include_tls_root_store);

        let field_count =
            6 + usize::from(include_tls_backend) + usize::from(include_tls_root_store);
        let mut state = serializer.serialize_struct("HttpOptions", field_count)?;
        state.serialize_field("timeout", &self.timeout)?;
        state.serialize_field("max_redirects", &self.max_redirects)?;
        state.serialize_field("use_native_tls", &self.use_native_tls)?;
        state.serialize_field(
            "danger_disable_tls_verification",
            &self.danger_disable_tls_verification,
        )?;
        state.serialize_field("der_root_certificate_path", &self.der_root_certificate_path)?;
        state.serialize_field("pem_root_certificate_path", &self.pem_root_certificate_path)?;
        if include_tls_backend {
            state.serialize_field("tls_backend", &self.tls_backend)?;
        }
        if include_tls_root_store {
            state.serialize_field("tls_root_store", &self.tls_root_store)?;
        }
        state.end()
    }
}

impl HttpOptions {
    pub(crate) fn validate_backend_conflict(&self) -> Result<()> {
        if self.use_native_tls && self.tls_backend.is_some() {
            return Err(anyhow!(
                "use_native_tls cannot be combined with tls_backend; remove use_native_tls and use tls_backend instead"
            ));
        }

        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_cli_flags(false)
    }

    pub(crate) fn validate_with_cli_flags(&self, disable_verification: bool) -> Result<()> {
        self.validate_backend_conflict()?;

        if self.tls_root_store == Some(TlsRootStore::CustomOnly) {
            if self.danger_disable_tls_verification || disable_verification {
                return Err(anyhow!(
                    "tls_root_store = \"custom-only\" cannot be combined with danger_disable_tls_verification"
                ));
            }
            if self.der_root_certificate_path.is_none() && self.pem_root_certificate_path.is_none()
            {
                return Err(anyhow!(
                    "tls_root_store = \"custom-only\" requires --der-root-certificate-path or --pem-root-certificate-path"
                ));
            }
        }

        Ok(())
    }
}

impl Default for HttpOptions {
    fn default() -> Self {
        HttpOptions {
            danger_disable_tls_verification: false,
            der_root_certificate_path: None,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            pem_root_certificate_path: None,
            timeout: DEFAULT_TIMEOUT,
            use_native_tls: false,
            tls_backend: None,
            tls_root_store: None,
        }
    }
}

#[derive(Args, Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PsonoSettings {
    pub api_key_id: Uuid,
    #[serde(deserialize_with = "deserialize_secret_key")]
    pub api_secret_key_hex: SensitiveString,
    pub server_url: Url,
}

fn deserialize_secret_key<'de, D>(deserializer: D) -> Result<SensitiveString, D::Error>
where
    D: Deserializer<'de>,
{
    let buf = String::deserialize(deserializer)?;

    parse_secret_key(&buf).map_err(serde::de::Error::custom)
}

#[cfg(test)]
pub mod tests {
    use std::fs;
    use std::str::FromStr;

    use super::*;

    pub fn debug_config_v1() -> ConfigV1 {
        ConfigV1 {
            psono_settings: PsonoSettings {
                api_key_id: Uuid::from_str("0e1ed23d-cac8-4a04-868b-275bf43b81cd")
                    .expect("api_key_id error"),
                api_secret_key_hex: SensitiveString::from(
                    "acf25040d90e3c73abf1c395e7262bc3b5f9b1e35b96c74dcf72faba4663e98b",
                ),
                server_url: Url::from_str("https://www.psono.pw/server").expect("serer_url error"),
            },
            http_options: HttpOptions {
                timeout: 60,
                max_redirects: 0,
                use_native_tls: false,
                danger_disable_tls_verification: false,
                der_root_certificate_path: None,
                pem_root_certificate_path: None,
                tls_backend: None,
                tls_root_store: None,
            },
        }
    }

    #[test]
    #[allow(non_snake_case)]
    fn parse_config_v1_with_config_loader_from_base58_message_pack__success() {
        let input_debug_config_v1 = "XLZ6owS4rtdgFxsBmWbpxeNhScHsMHJZAaXDrrcTxQK7f1vyomg4jiRW6yoAt1qUzE1qdNzGtMw64hi2kG6qXc4aTHrpikZkYiJLAGe5L1HWfo8deWx761CZapVpkqRT5tZM2jAJjLpbdD74A5XaJoNQq4dGX5LhBpUB8Pi7";
        let target_config = debug_config_v1();

        let config_loader_result =
            ConfigLoader::from_str(input_debug_config_v1, ConfigSaveFormat::MessagePackBase58);
        assert!(config_loader_result.is_ok());

        let config_loader_result = config_loader_result.unwrap();

        assert_eq!(config_loader_result, target_config);
    }

    #[test]
    fn tls_backend_round_trips_in_saved_configs() {
        use ConfigSaveFormat::{MessagePackBase58, Toml};

        let mut config = debug_config_v1();
        config.http_options.tls_backend = Some(TlsBackend::Rustls);

        let toml = config.to_string(Toml).unwrap();
        let packed = config.to_string(MessagePackBase58).unwrap();
        assert_eq!(ConfigLoader::from_str(&toml, Toml).unwrap(), config);
        assert_eq!(
            ConfigLoader::from_str(&packed, MessagePackBase58).unwrap(),
            config
        );
    }

    #[test]
    fn default_packed_config_remains_wire_compatible_with_v1() {
        let expected_v1 = "XLZ6owS4rtdgFxsBmWbpxeNhScHsMHJZAaXDrrcTxQK7f1vyomg4jiRW6yoAt1qUzE1qdNzGtMw64hi2kG6qXc4aTHrpikZkYiJLAGe5L1HWfo8deWx761CZapVpkqRT5tZM2jAJjLpbdD74A5XaJoNQq4dGX5LhBpUB8Pi7";
        let packed = debug_config_v1()
            .to_string(ConfigSaveFormat::MessagePackBase58)
            .unwrap();
        assert_eq!(packed, expected_v1);
    }

    #[test]
    fn config_rejects_combining_use_native_tls_and_tls_backend() {
        let toml = r#"version = "2"
[psono_settings]
api_key_id = "0e1ed23d-cac8-4a04-868b-275bf43b81cd"
api_secret_key_hex = "acf25040d90e3c73abf1c395e7262bc3b5f9b1e35b96c74dcf72faba4663e98b"
server_url = "https://www.psono.pw/server"

[http_options]
timeout = 60
max_redirects = 0
use_native_tls = true
tls_backend = "rustls"
"#;

        let err = ConfigLoader::from_str(toml, ConfigSaveFormat::Toml).unwrap_err();
        assert!(
            err.to_string()
                .contains("use_native_tls cannot be combined with tls_backend"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn config_v1_rejects_v2_only_tls_fields() {
        for field in ["tls_backend = \"rustls\"", "tls_root_store = \"system\""] {
            let toml = format!(
                r#"version = "1"
[psono_settings]
api_key_id = "0e1ed23d-cac8-4a04-868b-275bf43b81cd"
api_secret_key_hex = "acf25040d90e3c73abf1c395e7262bc3b5f9b1e35b96c74dcf72faba4663e98b"
server_url = "https://www.psono.pw/server"

[http_options]
timeout = 60
max_redirects = 0
{field}
"#
            );

            let err = ConfigLoader::from_str(&toml, ConfigSaveFormat::Toml).unwrap_err();
            assert!(
                err.to_string().contains("version = \"2\""),
                "expected actionable version error for {field}, got: {err:#}"
            );
        }
    }

    #[test]
    fn config_future_version_suggests_updating_psonoci() {
        let toml = r#"version = "3"
[psono_settings]
api_key_id = "0e1ed23d-cac8-4a04-868b-275bf43b81cd"
api_secret_key_hex = "acf25040d90e3c73abf1c395e7262bc3b5f9b1e35b96c74dcf72faba4663e98b"
server_url = "https://www.psono.pw/server"
"#;

        let err = ConfigLoader::from_str(toml, ConfigSaveFormat::Toml).unwrap_err();
        assert!(
            format!("{err:#}").contains("update psonoci to read this config"),
            "expected upgrade hint, got: {err:#}"
        );
    }

    #[test]
    fn tls_root_store_round_trips_with_and_without_tls_backend() {
        use ConfigSaveFormat::{MessagePackBase58, Toml};

        let mut config_only_root_store = debug_config_v1();
        config_only_root_store
            .http_options
            .pem_root_certificate_path = Some(PathBuf::from("/etc/ssl/custom-ca.pem"));
        config_only_root_store.http_options.tls_root_store = Some(TlsRootStore::CustomOnly);

        let toml = config_only_root_store.to_string(Toml).unwrap();
        let packed = config_only_root_store.to_string(MessagePackBase58).unwrap();
        assert!(
            toml.contains("version = \"2\""),
            "expected V2 TOML when tls_root_store is set: {toml}"
        );
        assert_eq!(
            ConfigLoader::from_str(&toml, Toml).unwrap(),
            config_only_root_store
        );
        assert_eq!(
            ConfigLoader::from_str(&packed, MessagePackBase58).unwrap(),
            config_only_root_store
        );

        let mut config_both = debug_config_v1();
        config_both.http_options.tls_backend = Some(TlsBackend::Rustls);
        config_both.http_options.tls_root_store = Some(TlsRootStore::System);

        let toml = config_both.to_string(Toml).unwrap();
        let packed = config_both.to_string(MessagePackBase58).unwrap();
        assert!(
            toml.contains("version = \"2\""),
            "expected V2 TOML when tls_backend/tls_root_store are set: {toml}"
        );
        assert_eq!(ConfigLoader::from_str(&toml, Toml).unwrap(), config_both);
        assert_eq!(
            ConfigLoader::from_str(&packed, MessagePackBase58).unwrap(),
            config_both
        );

        let default_toml = debug_config_v1().to_string(Toml).unwrap();
        assert!(
            default_toml.contains("version = \"1\""),
            "expected V1 TOML when new TLS options are unset: {default_toml}"
        );
    }

    #[test]
    fn custom_only_always_requires_verification() {
        let mut config = debug_config_v1();
        config.http_options.danger_disable_tls_verification = true;
        config.http_options.tls_root_store = Some(TlsRootStore::CustomOnly);
        for path in [None, Some(PathBuf::from("custom.pem"))] {
            config.http_options.pem_root_certificate_path = path;
            for format in [ConfigSaveFormat::Toml, ConfigSaveFormat::MessagePackBase58] {
                let serialized = config.to_string(format).unwrap();
                let err = ConfigLoader::from_str(&serialized, format).unwrap_err();
                assert!(
                    err.to_string()
                        .contains("cannot be combined with danger_disable_tls_verification"),
                    "{err:#}"
                );
            }
        }
    }

    #[test]
    fn config_rejects_custom_only_root_store_without_custom_certs() {
        let toml = r#"version = "2"
[psono_settings]
api_key_id = "0e1ed23d-cac8-4a04-868b-275bf43b81cd"
api_secret_key_hex = "acf25040d90e3c73abf1c395e7262bc3b5f9b1e35b96c74dcf72faba4663e98b"
server_url = "https://www.psono.pw/server"

[http_options]
timeout = 60
max_redirects = 0
tls_root_store = "custom-only"
"#;

        let err = ConfigLoader::from_str(toml, ConfigSaveFormat::Toml).unwrap_err();
        assert!(
            err.to_string()
                .contains("tls_root_store = \"custom-only\" requires"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn parse_config_v1_with_config_loader_from_base58_message_pack__base58_illegal_char_error() {
        // I is an illegal base58 char
        let input_debug_config_v1 = "IXLZ6owS4rtdgFxsBmWbpxeNhScHsMHJZAaXDrrcTxQK7f1vyomg4jiRW6yoAt1qUzE1qdNzGtMw64hi2kG6qXc4aTHrpikZkYiJLAGe5L1HWfo8deWx761CZapVpkqRT5tZM2jAJjLpbdD74A5XaJoNQq4dGX5LhBpUB8Pi7";

        let config_loader_result =
            ConfigLoader::from_str(input_debug_config_v1, ConfigSaveFormat::MessagePackBase58);
        assert!(config_loader_result.is_err());

        let config_loader_error = config_loader_result.unwrap_err();

        assert_eq!(config_loader_error.to_string(), CONFIG_LOADER_BASE58_ERROR);
    }

    #[test]
    #[allow(non_snake_case)]
    fn parse_config_v1_with_config_loader_from_base58_message_pack__message_pack_deserialize_error()
    {
        // random data encoded as base58 string
        let input_debug_config_v1 =
            "2HUhVoziURdMHEhHpwF5DAx7mdToMn5V2a8DzCNKmCAjVTEAxTzfHKJwPz2RCzEqEUfYR";

        let config_loader_result =
            ConfigLoader::from_str(input_debug_config_v1, ConfigSaveFormat::MessagePackBase58);
        assert!(config_loader_result.is_err());

        let config_loader_error = config_loader_result.unwrap_err();

        println!("{}", config_loader_error);
        assert_eq!(
            config_loader_error.to_string(),
            CONFIG_DESERIALIZING_MESSAGE_PACK_FAILED
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_writes_config_with_user_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let config = debug_config_v1();
        let path =
            std::env::temp_dir().join(format!("psonoci-config-test-{}.toml", Uuid::new_v4()));

        config
            .save(&path, ConfigSaveFormat::Toml, false)
            .expect("saving config failed");

        let mode = fs::metadata(&path)
            .expect("reading metadata failed")
            .permissions()
            .mode()
            & 0o777;
        let _ = fs::remove_file(&path);

        assert_eq!(mode, 0o600);
    }
}

// impl PsonoSettings {
//     pub fn as_base64(&self) -> Result<String> {
//         let key_raw = hex::decode(&self.api_secret_key_hex)?;

//         let id: &[u8] = self.api_key_id.as_bytes();
//         let key: &[u8] = key_raw.as_slice();
//         let url: &[u8] = self.server_url.as_str().as_bytes();

//         let mut joined: Vec<u8> = Vec::with_capacity(id.len() + key.len() + url.len());
//         joined.extend_from_slice(id);
//         joined.extend_from_slice(key);
//         joined.extend_from_slice(url);

//         let encoded = base64::encode_config(joined, base64::STANDARD_NO_PAD);

//         Ok(encoded)
//     }

//     pub fn from_base64(b: &str) -> Result<Self> {
//         let raw = base64::decode_config(b, base64::STANDARD_NO_PAD).context("decode base64")?;

//         let id_raw = &raw[0..16];
//         let api_key_id = Uuid::from_slice(id_raw)?;

//         let key_raw = &raw[16..(16 + 32)];
//         let api_secret_key_hex = hex::encode(key_raw);

//         let url_raw = &raw[(16 + 32)..];
//         let url_str = std::str::from_utf8(&url_raw).context("url is not valid utf-8")?;
//         let server_url = Url::from_str(url_str).context("url is not a valid url")?;

//         Ok(Self {
//             api_key_id,
//             api_secret_key_hex,
//             server_url,
//         })
//     }
// }
