# psonoci

- [GitLab](README.md#repositories-and-releases) is primary for development, issues, merge requests and releases. GitHub is secondary.
- Preserve CLI backward compatibility (arguments, aliases, defaults, output, exit codes). Explain potential breaks and wait for explicit user approval before implementation.
- Use fake secrets in tests and snapshots. `SensitiveString` redacts `Debug` output but serializes as plaintext.
- Keep `tests/snapshots/` and `tests/fixtures/help/` current with every CLI change. Review each diff and accept only intended changes.
- **CLI** Run `cargo test --locked --test cli_parse`. For help changes, sync `README.md` and the script's command list. Regenerate on Unix with `cargo build --locked && scripts/capture-help-output.sh`.
- **Dependencies** Linux targets need the [OpenSSL submodule](README.md#rust-native). After updates, [verify the local patch](vendor/openssl-src/README.psonoci.md) and run `cargo test --locked --test native_tls` on Linux.
- **Rust (Linux CI, loopback required)** `cargo fmt --all -- --check && cargo test --locked -- --skip badssl_make_request__`
- **[SBOM](SBOM.md#validate-and-verify) (Python 3.11+)** `python3 -m unittest discover -s tests -p 'test_sbom*.py'`
- **GitLab releases** Check [prerelease rules](README.md#prereleases). `python3 -m unittest discover -s tests -p 'test_gitlab*.py'`
