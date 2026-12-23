#!/usr/bin/env bash
# Fetches the pinned sources, builds dmcli and runs its tests. Installs nothing.
# Needs git, a C compiler and rustup (rust-toolchain.toml picks the Rust version).
set -euo pipefail
cd "$(dirname "$0")"
fetch() { # name, commit
  [ -d "deps/$1/.git" ] || git clone -q "https://github.com/iceroot-network/$1.git" "deps/$1"
  git -C "deps/$1" cat-file -e "$2^{commit}" 2>/dev/null || git -C "deps/$1" fetch -q --tags origin
  git -C "deps/$1" -c advice.detachedHead=false checkout -q "$2"
  [ "$(git -C "deps/$1" rev-parse HEAD)" = "$2" ] || { echo "deps/$1 is not at $2"; exit 1; }
}
mkdir -p deps
fetch sdk-rust 09694a82326fcd7be0be7750edb6a0da3aef8ca9
fetch heartwood-core ce2153546c3d178b4a139273972940f3ec42e183   # v0.1.0-testnet.2
cargo build --release --locked ${DMCLI_CARGO_FLAGS:-}
cargo test --release --locked ${DMCLI_CARGO_FLAGS:-}
sha256sum target/release/dmcli
echo "Built target/release/dmcli"
