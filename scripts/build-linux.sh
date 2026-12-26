#!/bin/bash
# Invoked in the unmodified upstream image, without a network or bind mounts.
set -euo pipefail
target=$1
export PATH="/rust/bin:$PATH"
rustc -vV
cargo --version
cargo auditable rustc --locked --offline --release --timings --bin psonoci \
    --message-format=json-render-diagnostics \
    --config 'source.crates-io.replace-with="vendored-sources"' \
    --config 'source.vendored-sources.directory="/crates"' \
    --target "$target" --target-dir /work/target -- -C linker=/rust/bin/sbom-linker \
    > /work/cargo.jsonl
mv /work/cargo.jsonl "target/$target/release/runtime-capture/cargo.jsonl"

binary="target/$target/release/psonoci"
readelf -SW "$binary" | grep -E '[[:space:]]\.dep-v0[[:space:]]'
# Execute the release binary with the image's target sysroot. In particular,
# the GNU armv7 binary must load on the existing glibc 2.23 baseline.
case "$target" in
    armv7-*) qemu-arm "$binary" --version ;;
    aarch64-*) qemu-aarch64 "$binary" --version ;;
    x86_64-*) "$binary" --version ;;
esac
