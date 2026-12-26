#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
output_dir="${1:-$root/tests/fixtures/help}"
binary="${2:-${CARGO_TARGET_DIR:-$root/target}/debug/psonoci}"
mkdir -p "$output_dir"

capture() {
    local IFS=_
    local name="${*:-main}"
    # Clap prints environment values in help. Never record the caller's settings.
    env -i PATH="$PATH" TERM=dumb NO_COLOR=1 "$binary" "$@" --help |
        sed 's/[[:blank:]]*$//' > "$output_dir/$name.txt"
}

capture
capture onboard
capture secret
capture secret get
capture secret set
capture api-key
capture api-key info
capture api-key secrets
capture config
capture config pack
capture config save
capture config show
capture run
capture env-vars
capture env-vars get-or-create
capture env-vars update-or-create
capture totp
capture totp get-token
capture totp validate-token
capture totp get-url
if [[ "$OSTYPE" != msys* && "$OSTYPE" != win32* ]]; then
    capture ssh
    capture ssh add
fi
capture gpg
capture gpg sign
capture gpg verify
capture license
