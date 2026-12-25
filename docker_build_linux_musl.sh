#!/bin/bash
# Keep the historical build/psonoci output for local Linux builds.
set -euo pipefail
cd "$(dirname "$0")"

target=x86_64-unknown-linux-musl
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/cross-$target"
cross build --locked --release --target "$target"
mkdir -p build
install -m 755 -s "$CARGO_TARGET_DIR/$target/release/psonoci" build/psonoci
