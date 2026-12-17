#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Build the uploader's WebAssembly module and copy it to the web assets.
#
#   scripts/build-wasm.sh          # writes crates/kipu-web/assets/uploader.wasm
#
# Needs a Rust toolchain with the wasm32-unknown-unknown standard library. With rustup:
#   rustup target add wasm32-unknown-unknown
# Without rustup, unpack the official rustc, cargo and rust-std (host and wasm32) tarballs from
# static.rust-lang.org with their install.sh into a prefix and point KIPU_RUST at it:
#   KIPU_RUST=$HOME/.local/share/kipu-rust scripts/build-wasm.sh
# A distribution's rustc cannot use the official wasm32 library (the compiler version strings
# differ), so the whole toolchain has to be the official one. The module is committed; this script
# only needs to run when crates/kipu-wasm changes, and the recorded hash shows if it did.
set -euo pipefail

cd "$(dirname "$0")/.."
if [ -n "${KIPU_RUST:-}" ]; then
    export PATH="$KIPU_RUST/bin:$PATH"
elif [ -d "$HOME/.local/share/kipu-rust/bin" ] && ! rustup target list --installed 2>/dev/null | grep -q wasm32; then
    export PATH="$HOME/.local/share/kipu-rust/bin:$PATH"
fi

out=crates/kipu-web/assets/uploader.wasm

# Panic messages in the dependencies embed the path of their source files. Rewrite the cargo
# directory and the checkout to fixed names so the module is the same on every machine, whatever
# its home directory or CARGO_HOME. Without this the recorded hash only matches a build made with
# the cargo directory at the same path. Each path is remapped as written and in its normalized form
# (no `..`, no symlinks), because cargo reports whichever one it resolved.
remap=""
for dir in "${CARGO_HOME:-$HOME/.cargo}" "$(realpath -m "${CARGO_HOME:-$HOME/.cargo}")" "$(realpath -m "$(readlink -f "${CARGO_HOME:-$HOME/.cargo}")")"; do
    remap="$remap --remap-path-prefix=$dir=/cargo"
done
for dir in "$PWD" "$(realpath "$PWD")"; do
    remap="$remap --remap-path-prefix=$dir=/src"
done
export RUSTFLAGS="${RUSTFLAGS:-}$remap"
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_LTO=true \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_PROFILE_RELEASE_STRIP=true \
    cargo build --release --locked -p kipu-wasm --target wasm32-unknown-unknown \
    --target-dir target/wasm
cp target/wasm/wasm32-unknown-unknown/release/kipu_wasm.wasm "$out"
sha256sum "$out" | tee crates/kipu-wasm/uploader.wasm.sha256
ls -l "$out"
