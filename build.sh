#!/usr/bin/env bash
set -euo pipefail

# Build both the eBPF object and userspace loader.
# eBPF build requires nightly + rust-src + bpf-linker.

rustup component add rust-src --toolchain nightly
if ! command -v bpf-linker >/dev/null 2>&1; then
  cargo install bpf-linker
fi

RUSTFLAGS='-C linker=bpf-linker' cargo +nightly build \
  -Z build-std=core \
  --target bpfel-unknown-none \
  -p xdp-entropy-ebpf \
  --release

cargo build -p xdp-entropy --release

echo "Build complete."
echo "eBPF object: target/bpfel-unknown-none/release/xdp-entropy-ebpf"
echo "Loader:      target/release/xdp-entropy"
