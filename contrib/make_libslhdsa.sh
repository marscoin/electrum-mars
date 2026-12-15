#!/usr/bin/env bash
# Build the vendored FIPS 205 SLH-DSA-SHA2-128s shared library (libslhdsa)
# from byte-identical pq-code-package/slhdsa-c sources (commit a0fc1ff2).
# Zero external dependencies — only a C11 compiler (clang / gcc / mingw).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$ROOT_DIR/electrum_mars/crypto"
OUT_DIR="$ROOT_DIR/electrum_mars"

# Verify vendored crypto byte-identity before compiling
bash "$ROOT_DIR/contrib/check_slhdsa_vendor.sh"

if [ -z "${CC:-}" ]; then
    for cand in cc gcc clang /c/msys64/mingw64/bin/gcc /mingw64/bin/gcc; do
        if command -v "$cand" >/dev/null 2>&1; then
            CC="$cand"
            break
        fi
    done
fi
if [ -z "${CC:-}" ]; then
    echo "ERROR: No C compiler found (tried cc, gcc, clang, mingw64 gcc)" >&2
    exit 1
fi

CFLAGS="${CFLAGS:--O2 -std=c11 -Wall -Wextra -fvisibility=hidden}"

SOURCES=(
    "$SRC_DIR/slhdsa/sha2_256.c"
    "$SRC_DIR/slhdsa/sha2_512.c"
    "$SRC_DIR/slhdsa/slh_dsa.c"
    "$SRC_DIR/slhdsa/slh_sha2.c"
    "$SRC_DIR/slhdsa_shim.c"
)

UNAME_S="$(uname -s)"
case "$UNAME_S" in
    Darwin)
        OUT_LIB="$OUT_DIR/libslhdsa.dylib"
        MINOS="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
        "$CC" $CFLAGS -mmacosx-version-min="$MINOS" -fPIC -dynamiclib \
            -install_name "@loader_path/libslhdsa.dylib" \
            -I"$SRC_DIR/slhdsa" \
            "${SOURCES[@]}" \
            -o "$OUT_LIB"
        ;;
    MINGW*|MSYS*|CYGWIN*)
        OUT_LIB="$OUT_DIR/libslhdsa.dll"
        EXTRA_LDFLAGS=""
        if "$CC" --version 2>/dev/null | grep -qi gcc; then
            EXTRA_LDFLAGS="-static-libgcc"
        fi
        "$CC" $CFLAGS -shared $EXTRA_LDFLAGS \
            -I"$SRC_DIR/slhdsa" \
            "${SOURCES[@]}" \
            -o "$OUT_LIB"
        ;;
    *)
        OUT_LIB="$OUT_DIR/libslhdsa.so"
        "$CC" $CFLAGS -fPIC -shared \
            -I"$SRC_DIR/slhdsa" \
            "${SOURCES[@]}" \
            -o "$OUT_LIB"
        ;;
esac

echo "Built $OUT_LIB"
