# psonoci

[PSONO](https://psono.com/) CI Client.

PSONO is a secure Open Source Password Manager, which can be self hosted by anyone so you have to trust no one.

`psonoci` allows a secure access to your psono passwords (and other values) within your CI process.

## Repositories and releases

[GitLab](https://gitlab.com/esaqa/psono/psono-ci) is the primary repository for
development and releases. Please use GitLab for
[issues](https://gitlab.com/esaqa/psono/psono-ci/-/issues) and
[merge requests](https://gitlab.com/esaqa/psono/psono-ci/-/merge_requests).
The [primary releases](https://gitlab.com/esaqa/psono/psono-ci/-/releases) link
to signed stable archives and SBOMs hosted on `get.psono.com`.

[GitHub](https://github.com/meldron/psonoci) is a secondary repository with its
own CI and [release builds](https://github.com/meldron/psonoci/releases).

## Usage

`psonoci --help`

```
psonoci 0.7.0
Bernd Kaiser
Psono CI Client (https://gitlab.com/esaqa/psono/psono-ci)

Usage: psonoci [OPTIONS] <COMMAND>

Commands:
  onboard   Bootstraps a psonoci config via device authentication
  secret    Psono secret commands (/api-key-access/secret/)
  api-key   Psono api-key inspect (/api-key-access/inspect/)
  config    Config commands (create, save, pack,...)
  run       Spawns processes with environment vars from the api-keys secrets
  env-vars  Convenience commands on environment variable secrets
  totp      TOTP commands
  ssh       SSH commands
  gpg       GPG commands
  license   Prints psonoci's license
  help      Print this message or the help of the given subcommand(s)

Options:
      --api-key-id <API_KEY_ID>
          Api key as uuid [env: PSONO_CI_API_KEY_ID=]
      --api-secret-key-hex <API_SECRET_KEY_HEX>
          Api secret key as 64 byte hex string [env: PSONO_CI_API_SECRET_KEY_HEX=]
      --server-url <SERVER_URL>
          Url of the psono backend server [env: PSONO_CI_SERVER_URL=]
      --timeout <TIMEOUT>
          Connection timeout in seconds [env: PSONO_CI_TIMEOUT=] [default: 60]
      --max-redirects <MAX_REDIRECTS>
          Maximum numbers of redirects [env: PSONO_CI_MAX_REDIRECTS=] [default: 0]
      --use-native-tls
          Deprecated: use --tls-backend native instead
      --danger-disable-tls-verification
          DANGER: completely disables all TLS (common name and certificate) verification. You should
          not use this. A better approach is just using plain http so there's no false sense of
          security (Psono secrets are still authenticated)
      --der-root-certificate-path <DER_ROOT_CERTIFICATE_PATH>
          Path to a DER encoded root certificate which should be added to the trust store [env:
          PSONO_CI_ADD_DER_ROOT_CERTIFICATE_PATH=]
      --pem-root-certificate-path <PEM_ROOT_CERTIFICATE_PATH>
          Path to a pem encoded root certificate which should be added to the trust store [env:
          PSONO_CI_ADD_PEM_ROOT_CERTIFICATE_PATH=]
      --tls-backend <TLS_BACKEND>
          Select the TLS backend (defaults to auto) [env: PSONO_CI_TLS_BACKEND=] [possible values:
          auto, rustls, native]
      --tls-root-store <TLS_ROOT_STORE>
          Select the TLS root certificate store (defaults to auto) [env: PSONO_CI_TLS_ROOT_STORE=]
          [possible values: auto, system, bundled, custom-only]
      --config-packed <config_packed>
          psonci config as packed string [env: PSONO_CI_CONFIG_PACKED=]
  -c, --config-path <config_path>
          psonoci config path [env: PSONO_CI_CONFIG_PATH=]
  -h, --help
          Print help
  -V, --version
          Print version
```

### Required Options

To access secrets, supply these settings through command-line options,
environment variables or a config. Put command-line options before the
subcommand. `onboard` needs only the server URL.

| Option                   | Env var                     | Type               | Required | Default | Description                                                               |
| ------------------------ | --------------------------- | ------------------ | -------- | ------- | ------------------------------------------------------------------------- |
| --api-key-id             | PSONO_CI_API_KEY_ID         | UUID               | yes      | None    | The UUID of your API key                                                  |
| --api-secret-key-hex     | PSONO_CI_API_SECRET_KEY_HEX | 64 hex characters  | yes      | None    | 32-byte key that decrypts the assigned secrets' encryption keys             |
| --server-url             | PSONO_CI_SERVER_URL         | URL                | yes      | None    | Address of the PSONO's backend server - e.g.: https://www.psono.pw/server |

There are several more options, please use the `help` commands for more info.

Since version `0.6.0`, `psonoci` uses `clap` for command-line parsing. The canonical option and enum value spelling shown in help output is kebab-case (for example `url-filter`), but for backward compatibility the legacy snake_case forms (for example `url_filter`) are still accepted for secret value types.

Identity secrets are available through the same `secret get` interface as the other typed secrets. For example, `psonoci secret get <uuid> identity-email` returns the stored email address, while `psonoci secret get <uuid> json` includes the nested `identity` object in the JSON output.

Since 0.7.0, secret updates keep fields that `psonoci` does not recognize,
including custom fields, tags, attachments and metadata on individual environment
variables. Updates preserve attachment metadata without downloading the files.

When the server returns a secret's `write_date`, updates send that timestamp
back as `old_write_date`. If someone changed the secret in the meantime, the
command stops with `WRITE_DATE_MISMATCH`. Read the secret again and reapply the
change. The client does not retry stale writes. Older server responses without
`write_date` retain the previous write behavior without a conflict check.

Changing a website, application or Elster certificate password also updates
Psono's `password_modification_datetime`. Other edits preserve the password's
timestamp. If an older entry has no valid password timestamp, the previous server
`write_date` is used when available, so a notes edit does not reset its age.

Secret types that this version does not recognize remain available as raw
JSON. `secret get <uuid> json` returns their original payload, and `api-key
secrets` includes them with `secret_type: "Unknown"` and a `raw` object. Typed
updates to these secrets are refused. Supported secret types keep their
existing JSON format. Invalid known fields and decryption errors still fail.

### TLS settings

API requests and onboarding use Rustls by default (`--tls-backend auto`).
To choose a backend explicitly, pass `--tls-backend rustls` or
`--tls-backend native`, or set `PSONO_CI_TLS_BACKEND`. Disabling certificate
verification no longer switches the backend. The legacy `--use-native-tls`
flag is deprecated and conflicts with `--tls-backend`.

Choose a trust store with `--tls-root-store` or `PSONO_CI_TLS_ROOT_STORE`.

| Store | Trusted roots |
| --- | --- |
| `auto` (default) | System roots. On Linux without a system CA bundle, use the bundled Mozilla roots. |
| `system` | System roots with no bundled fallback. |
| `bundled` | Mozilla roots. Native TLS omits roots that require additional name constraints it cannot enforce. |
| `custom-only` | Only the supplied PEM or DER certificates. Requires at least one certificate and rejects disabled verification. |

All modes accept additional roots via `--pem-root-certificate-path` (one
certificate or a PEM bundle) and `--der-root-certificate-path` (one
certificate). CLI and environment settings for the backend, store and
certificate paths override the corresponding saved values.

On Linux, `auto` and `system` validate `SSL_CERT_FILE` and every directory in
the colon-separated `SSL_CERT_DIR`. A missing, unreadable or unusable source
stops the request even if another source is valid. Native TLS expects an
OpenSSL hash directory prepared with `openssl rehash`. The `bundled` and
`custom-only` modes ignore these system paths.

To migrate a saved TOML config, set the top-level `version` to `"2"`, keep
your existing `[psono_settings]` and update `[http_options]`. Remove
`use_native_tls` when setting `tls_backend`. For example, to trust only an
internal CA, use the following settings.

```toml
version = "2"

# Keep the existing [psono_settings] section here.

[http_options]
max_redirects = 0
tls_backend = "rustls"
tls_root_store = "custom-only"
pem_root_certificate_path = "/etc/psonoci/internal-ca.pem"
```

Existing v1 files and packed configs remain readable. Saving or packing a
config with either new TLS selector emits v2, which older clients reject.

## Onboard

Since version `0.6.0` `psonoci` provides an `onboard` command to create a config interactively from a Psono account without manually copying the API key id and secret key.

The onboarding command uses Psono's device code authentication flow to authenticate in the browser and receive the list of API keys available to your account. You then select the API key to use, and `psonoci` writes the resulting config either to a file or to stdout.

`psonoci` does not persist the temporary authentication session used during onboarding.

Unlike the regular commands, onboarding does not require `--api-key-id` or `--api-secret-key-hex`. Only the server URL is needed, either from `--server-url`, an existing config, or the interactive prompt.

### Write a TOML config file

```sh
psonoci --server-url https://www.psono.pw/server \
    onboard --path ./psonoci.toml
```

If the output file already exists, add `--overwrite`.

### Print a packed config to stdout

```sh
psonoci --server-url https://www.psono.pw/server \
    onboard --stdout --format packed
```

This is useful when you want to export the config into a CI secret store instead of writing it to disk.

Check `psonoci onboard --help` for all options.


## SSH

Since version `0.5` `psonoci` supports Psono's SSH sub command, which allows you to add SSH keys stored in your Psono vault to your SSH agent.

This feature is currently **not** available on Windows.

The SSH subcommand provides the following operation:

### `add`

`psonoci ssh add secret-id [OPTIONS]`: adds an SSH key from a Psono secret to your SSH agent.

Options:
- `--ssh-auth-sock-path <PATH>`: Path of the SSH_AUTH_SOCK (overwrites $SSH_AUTH_SOCK environment variable)
- `--key-passphrase <PASSPHRASE>`: Optional passphrase which was used to encrypt the key
- `--key-lifetime <SECONDS>`: Limit the key's lifetime by deleting it after the specified duration in seconds
- `--key-confirmation`: Require explicit user confirmation for each private key operation using the key

The secret must be of type SSH Key and contain a private key. On Unix systems, if `--ssh-auth-sock-path` is not provided, the command will use the `SSH_AUTH_SOCK` environment variable. 

## GPG

Since version `0.5` `psonoci` supports Psono's GPG secret type, allowing you to securely manage GPG keys stored in your Psono vault for signing and verification operations.

The GPG subcommand provides two main operations:

### `sign`

`psonoci gpg sign secret-id [OPTIONS] [INPUT_FILE]`: signs data using the GPG private key stored in the specified secret. 

Options:
- `--input-file <PATH>`: File to sign (if not provided, reads from stdin)
- `--output <PATH>`: Write signature to file (if not provided, writes to stdout)
- `--armor`: Output ASCII armored signature instead of binary

The secret must be of type GPG Key and contain a private key.

### `verify`

`psonoci gpg verify secret-id --signature <SIGNATURE_FILE> [OPTIONS] [INPUT_FILE]`: verifies a signature using the GPG public key stored in the specified secret.

Options:
- `--input-file <PATH>`: File to verify (if not provided, reads from stdin)
- `--signature <PATH>`, `-s <PATH>`: Path to the signature file (required)
- `--quiet`, `-q`: Do not print verification error
- `--verbose`, `-v`: Print success message with signature details

Returns with exit code `0` if the signature is valid, otherwise displays an error and returns with exit code `1`. When using `--verbose`, displays information about when the signature was created and by whom.

## TOTP

Since version `0.4` `psonoci` supports Psono's [Time-based one-time password (TOTP)](https://en.wikipedia.org/wiki/Time-based_one-time_password) secret type.

Since 0.7.0, the TOTP commands also work with authenticators stored in website secrets.
Website TOTP settings default to SHA1, 6 digits and 30 seconds, matching Psono.
The commands accept existing short seeds and period and digit settings stored as
decimal strings. They support SHA1, SHA256 and SHA512 with 6, 7 or 8 digits.
`secret get` and `secret set` expose the embedded settings through `totp-code`,
`totp-algorithm`, `totp-digits` and `totp-period`; `totp-code` is the stored seed.
Reading a token or exporting an otpauth URL does not modify the secret.

Besides the standard functionality to read and write the secret info (`secret` subcommand), 
`psonoci` also supports the creation and validation of tokens (both commands require a correctly configured system time).

### get-token

`psonoci totp get-token secret-id`: returns a currently valid TOTP token.

### validate-token

`psonoci totp validate-token secret-id token`: checks if a token is currently valid. Returns with exit code `0` if valid, otherwise displays an error and returns with exit code `1`.

### get-url

Also there is the option to export the token [otpauth url](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) with `psonoci totp get-url secret-id`.
## Run With Protected Environments

`psonoci` can now inject environment variables from your secrets right into you programs!

First create a new secret of the type "`Environment Variables`":

![create Environment Variables](examples/env_vars_create.png "Create Environment Variables")

Then add this secret to your api key

![create api key with env vars](examples/env_vars_api_key.png "create api key with env vars")

and afterwards run:

```sh
psonoci -c /path/to/config-staging.toml run -- ./my_backend.py --timeout 10
```

Since `v0.6.0`, the spawned process no longer inherits `psonoci`'s own `PSONO_CI_*` config and authentication environment variables. Environment variables loaded from Psono secrets are still injected as usual. Add `--clear-env` if you want the child process to receive only the secret-derived variables.

`run --filter <uuid>` fetches only the selected secrets. Other secret types,
including unsupported types, do not contribute environment variables.
Authentication, network, and decryption errors for requested secrets stop the
command before it starts the child process.

This command will execute `./my_backend.py` and inject all environment variables of all secrets into the process:

```py
#!/usr/bin/python3

# content of my_backend.py
import os
import sys

print("args: {}".format(sys.argv))
print("environment: {}".format(os.environ))
```

Would return:

```
args: ['my_backend.py', '--timeout', '60']
environment: environ({'db_host': 'staging.psono.pw', 'db_password': '5IYqNwDwB6pPSr2YTK5fW', 'db_username': 'staging'})
```

## Environment Variable Convenience Commands (`env-vars`)

Since `v0.3.0` `psonoci` supports the new `env-vars` sub command, which provides convenience functions to get/update or create environment variable names in a specific secret.

Both subcommands work only on secrets of the type environment variables. If they are used with another type of secret, `psonoci` will return an error.

### `get-or-create`

`psonoci env-vars get-or-create` returns the environment variable value by name. If more than one environment variable have the same name/key, the first one will be returned. If there is no environment variable with that name, a new entry will be created with that name and a random value.

`--danger-password-allowed-chars` adjusts of the used characters in the generated value. If this option is not supplied, `psonoci` will create an alphanumeric string (`[a-zA-Z0-9]`).

The length of the newly created random value can set with `--password-length`. Please take notice that this length specifies the number of unicode characters (not bytes).

Example

```sh
psonoci -c psonoci.toml env-vars get-or-create \
    --password-length 10 \
    --danger-password-allowed-chars "🙈🙉🙊👹🦀🦐🦑🍦🍧🍨🍩🎂🏴󠁧󠁢󠁷󠁬󠁳󠁿" \
    e6305462-1d5d-478c-90eb-03da80e85cff DB_PASSWORD
```

creates (for example) this string: `🏴󠁧󠁢󠁷󠁬󠁳󠁿🦑👹🦑🙉🍧🦑🏴󠁧󠁢󠁷󠁬󠁳󠁿🙊🦀`

-   String length: `10`
-   Byte length: `88`

(Please don't use only these chars as `--danger-password-allowed-chars`)

### `update-or-create`

`psonoci env-vars update-or-create` updates or creates environment variable value by name with the supplied value and then returns this value. If there is no environment variable with that name a new one is created. If there are more than one with the same name, only the first will be updated. If no new value is provided a random one will be created. The new value can be adjusted with `--password-length` and `-danger-password-allowed-chars`. Please see above.

## Config

`psonoci` can also be configured with a config file or config string.

### Config File

```sh
psonoci \
    --api-key-id 00000000-0000-0000-0000-000000000000 \
    --api-secret-key-hex 0000000000000000000000000000000000000000000000000000000000000000 \
    --server-url 'https://psono.pw/server' \
    config save /tmp/psonoci.toml
```

Creates the following config file at `/tmp/psonoci.toml`

```toml
version = "1"

[psono_settings]
api_key_id = "00000000-0000-0000-0000-000000000000"
api_secret_key_hex = "0000000000000000000000000000000000000000000000000000000000000000"
server_url = "https://psono.pw/server/"

[http_options]
timeout = 60
max_redirects = 0
use_native_tls = false
danger_disable_tls_verification = false
```

Since `v0.6.0`, `psonoci` writes config files with permissions restricted to the current user only. On Unix this is enforced as mode `0600`; on Windows a user-only ACL is applied. See `src/config.rs` for the implementation details.

The config file then can be loaded with:

```sh
psonoci -c /path/to/config.toml config show
```

or be supplied by an environment variable

```sh
PSONO_CI_CONFIG_PATH="/path/to/config.toml" psonoci config show
```

### Config String

If you don't want to use files to load the config there is also the option to load the config from a base58 encoded string which can be supplied as an environment variable.

```sh
psonoci \
    --api-key-id 00000000-0000-0000-0000-000000000000 \
    --api-secret-key-hex 0000000000000000000000000000000000000000000000000000000000000000 \
    --server-url 'https://psono.pw/server' \
    config pack
```

Returns this string :

```
5dtuTPxg1kDP3Qoz2HKbMxT4kDqTYxbUo8mxR9yEp7YNSYq6dP8Gv4ysoVAjW8qS2iYwEaRm9NxzpbSXuwwXL45aHLiWi8TBSee3KnitgJPGyiuGCREGibB2pVCPCVg1zb11TpsbKuzV3aGhqQyE1NJnYwo9qrVjw6P
```

which than can be used with:

```sh
psonoci \
    --config-packed="5dtuTPxg1kDP3Qoz2HKbMxT4kDqTYxbUo8mxR9yEp7YNSYq6dP8Gv4ysoVAjW8qS2iYwEaRm9NxzpbSXuwwXL45aHLiWi8TBSee3KnitgJPGyiuGCREGibB2pVCPCVg1zb11TpsbKuzV3aGhqQyE1NJnYwo9qrVjw6P" \
    config show
```

or

```sh
PSONO_CI_CONFIG_PACKED="5dtuTPxg1kDP3Qoz2HKbMxT4kDqTYxbUo8mxR9yEp7YNSYq6dP8Gv4ysoVAjW8qS2iYwEaRm9NxzpbSXuwwXL45aHLiWi8TBSee3KnitgJPGyiuGCREGibB2pVCPCVg1zb11TpsbKuzV3aGhqQyE1NJnYwo9qrVjw6P" psonoci config show
```

## Supported secret types:

-   Website
-   Application
-   Note
-   Identity
-   GPGKey
-   Bookmark
-   Environment Variables
-   Credit Card
-   TOTP
-   SSH Key
-   Elster Certificate

You can read passkey and SSH/RDP/VNC connection secrets as raw JSON. These types
have no typed commands. File and attachment downloads need separate APIs, which
`psonoci` does not support.

## Build

Clone the primary repository:

```sh
git clone https://gitlab.com/esaqa/psono/psono-ci.git
cd psono-ci
```

### Rust native

With Rust installed, build the executable for your platform.

```sh
# Linux targets only
git submodule update --init --depth 1 vendor/openssl-src/openssl

# All platforms
cargo build --release
```

Rustls is the default TLS backend. Linux binaries also bundle OpenSSL 3.5 LTS
for `--tls-backend native`. Cargo builds it from the pinned submodule. See
[the source override notes](vendor/openssl-src/README.psonoci.md) for its pins and
[SBOM.md](SBOM.md) for builds with release evidence.

Tests run with Rust `1.101.0`, as pinned in `rust-toolchain.toml`.
The HTTP and TLS integration tests start local servers on `127.0.0.1`.
On Unix, `cargo test --test cli_parse` checks the saved help for every command.
After a CLI change, run `cargo build --locked && scripts/capture-help-output.sh`
and review `git diff -- tests/fixtures/help`.

### Linux builds with Cross

On an x86_64 Linux host with Rust and Docker, use the
[Cross CLI](https://github.com/cross-rs/cross) for a local build.
[Cross.toml](Cross.toml) pins the same upstream
images used by GitLab CI and GitHub Actions. The CLI version is independent
of these image digests.

```sh
git submodule update --init --depth 1 vendor/openssl-src/openssl
. sbom/tool-versions.env
cargo install --locked cross --version "$CROSS_VERSION"

target=aarch64-unknown-linux-musl
cross build --locked --release --target "$target"
```

The executable is in `target/$target/release/psonoci`. The convenience script
`./docker_build_linux_musl.sh` builds x86_64 musl and places a stripped copy
in `build/psonoci`.

When switching between toolchains, give each image a separate Cargo target
directory. In particular, host build scripts cached by a musl image can
require a newer glibc than the ARMv7 GNU image provides. Fetching the locked
crates on the host also lets that older image build offline.

```sh
target=armv7-unknown-linux-gnueabihf
cargo fetch --locked --target "$target"
CARGO_TARGET_DIR="$PWD/target/cross-$target" \
    cross build --locked --offline --release --target "$target"
```

This places the GNU binary in `target/cross-$target/$target/release/psonoci`.

For a release binary with embedded dependency data, linker evidence and an
SBOM, follow [Generate locally](SBOM.md#generate-locally). See
[Updating the Linux images](SBOM.md#updating-the-linux-images) for the
compiler checks and digest refresh procedure.

### Windows GNU builds with Cross

On x86_64 Linux with Cross and Docker installed, run
`cross build --locked --release --target x86_64-pc-windows-gnu`.
The pinned upstream image produces `target/x86_64-pc-windows-gnu/release/psonoci.exe`.
GitLab and GitHub build releases on Windows runners to capture native DLL
versions and embed dependency data.

### Psono compatibility tests

The end-to-end checks use a local `psono-server` checkout with its Python
dependencies installed, Docker and a cached `postgres:17` image. They run the
built CLI against Psono's HTTP API with a disposable database and test accounts.

```sh
cargo build --locked
/path/to/psono-server/.venv/bin/python -B scripts/test-psono-compatibility.py \
    --server-source /path/to/psono-server --binary target/debug/psonoci
```

### Running a local Psono test server

This starts the real Psono API with a separate disposable PostgreSQL container.
It listens on `127.0.0.1:18183`. It seeds test secrets and writes a private CLI
config and fixture IDs under the ignored `.local-psono/` directory. This setup
tests CLI access through an API key. It does not include a browser client.

Use the server's Python environment with its dependencies installed. Docker,
a cached `postgres:17` image, `openssl` and `ssh-keygen` are also required.

```sh
/path/to/psono-server/.venv/bin/python -B scripts/local-psono-server.py serve \
    --server-source /path/to/psono-server --binary target/debug/psonoci \
    --full-validation
```

Keep that process running. In another terminal, check the server or use the CLI:

```sh
python3 scripts/local-psono-server.py check
python3 scripts/local-psono-server.py cli api-key info
```

The `cli` command uses the local config and removes inherited `PSONO_CI_*`
settings. Read the fixture IDs from `.local-psono/server.json`, then use, for
example, `cli secret get <uuid> json`.
If a forwarded command starts with an option, put `--` after `cli`, for example
`cli -- --help`.

The fixtures include a generated Ed25519 SSH key, a self-signed PKCS#12
certificate for the Elster fields, a website authenticator, a note, environment
variables and an unsupported connection entry. The checks compare SSH and
Elster JSON fields with hashes of the seeded values, update and restore the
note, validate a TOTP token and run a process with the fixture environment.
`--full-validation` also runs the password-timestamp and TOTP compatibility
tests against the server.

Press Ctrl-C in the server terminal, or stop it from another terminal:

```sh
python3 scripts/local-psono-server.py stop
```

Stopping removes the database and generated credentials. Starting again creates
new fixtures and IDs. Existing Psono databases and accounts are not used.

## Supported Architectures

The GitLab and GitHub release pipelines build archives for these eight targets:

-   x86_64-unknown-linux-musl
-   x86_64-pc-windows-msvc
-   x86_64-pc-windows-gnu
-   x86_64-apple-darwin
-   aarch64-apple-darwin
-   aarch64-unknown-linux-musl
-   armv7-unknown-linux-gnueabihf
-   armv7-unknown-linux-musleabihf

The three Linux musl binaries are statically linked. The ARMv7 GNU binary
uses the hard-float dynamic loader `/lib/ld-linux-armhf.so.3` and is tested
against glibc 2.23. Both CI systems also run host tests on x86_64 GNU/Linux.

## Install

Download `psonoci` binary, make executable (`chmod +x psonoci`), and place into a directory which is part of your `$PATH`.

Use the [primary GitLab releases](https://gitlab.com/esaqa/psono/psono-ci/-/releases)
to find the versioned archives, SBOMs and signatures on `get.psono.com`.
See [SBOM.md](SBOM.md) for verification instructions.

## Prereleases

Pushing the same prerelease tag to both remotes creates downloadable
prereleases from the same source commit. Supported tags are `vX.Y.Z-alpha.N`,
`vX.Y.Z-beta.N` and `vX.Y.Z-rc.N`; the Cargo package version must match the tag
without its leading `v`.

Find downloads on the [GitLab releases page](https://gitlab.com/esaqa/psono/psono-ci/-/releases)
or the secondary [GitHub releases page](https://github.com/meldron/psonoci/releases).
Each target includes an archive, a CycloneDX SBOM and detached GPG signatures.
GitLab hosts prerelease files in its Package Registry, so release links survive
CI artifact expiration. GitHub hosts its files in release Assets and marks the
release as a prerelease without replacing its latest stable release.
GitLab uses “Prerelease” in the release name because it has no equivalent flag;
its generic latest-release permalink can select a prerelease. Use explicit
stable tags when downloading stable builds.

Prereleases never upload to `get.psono.com` or update its latest binaries.
Only stable `vX.Y.Z` tags enable those GitLab production jobs. GitLab prerelease
tags must be protected (covered by `v*`) to access signing credentials; production
upload credentials must remain scoped to the `release-production` environment.

## Software bill of materials

Since 0.7.0, release archives have a target-specific CycloneDX 1.6 SBOM and detached GPG
signature next to the release archive. The same generator and policy checks are
used by GitLab CI and the secondary GitHub Actions builds. See [SBOM.md](SBOM.md)
for the generation model, verification commands, and declared delivery boundary.

## License

[The MIT License](https://opensource.org/licenses/MIT)

Copyright (c) 2020-2026 Bernd Kaiser
