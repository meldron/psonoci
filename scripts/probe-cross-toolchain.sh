#!/bin/bash
# Runs inside the candidate image. The verified AWS-LC source arrives on stdin.
set -euo pipefail
target=$1
cc=$2
linker=$3
runner=()
case "$target" in
    armv7-*) runner=(qemu-arm) ;;
    aarch64-*) runner=(qemu-aarch64) ;;
    x86_64-*) ;;
    *) exit 2 ;;
esac

# GCC triples can omit the vendor and use "arm" for ARMv7 hard float.
expected=${target/-unknown/}
for driver in "$cc" "$linker"; do
    machine=$("$driver" -dumpmachine)
    triple=${machine/-unknown/}
    if [[ "${triple/armv7-/arm-}" != "${expected/armv7-/arm-}" ]]; then
        echo "$driver targets $machine, expected $target" >&2
        exit 1
    fi
done
echo "Target compiler $cc, linker $linker"
"$cc" --version
cd "${TMPDIR:-/tmp}"
cat > memcmp_invalid_stripped_check.c
status=0
for level in -O2 -O3; do
    echo "GCC 95189 probe $target $level"
    "$cc" "$level" -static memcmp_invalid_stripped_check.c -o "probe$level"
    # Require the program's output as well as a successful exit. A missing
    # emulator or a runner that silently skips the test must fail the build.
    if result=$("${runner[@]}" "./probe$level") && [[ $result =~ ^memcmp\ result\ -?[1-9][0-9]*$ ]]; then
        echo "$result"
    else
        echo "Failed GCC 95189 probe $target $level ($result)" >&2
        status=1
    fi
done
exit "$status"
