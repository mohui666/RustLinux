#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/llvm/bin:/usr/local/opt/llvm/bin:$PATH"
out=target/images
target=x86_64-unknown-none
mkdir -p "$out"
export RUSTFLAGS="${RUSTFLAGS:-} -C relocation-model=static --remap-path-prefix=$HOME=/build"
cargo build -j 1 --locked --release --target "$target" -p kernel -p user ${BUILD_FLAGS:-}
llvm-objcopy -O binary "target/$target/release/kernel" $out/kernel.bin
cargo run --locked --quiet -p tools --bin mkfont -- "$out/cjk.bin"
export RUSTLINUX_GLYPHS="$PWD/$out/cjk.bin"
export RUSTLINUX_KERNEL_BIN="$PWD/$out/kernel.bin"
rustc -C link-arg=/timestamp:0 -C link-arg=/debug:none --edition=2024 --target x86_64-unknown-uefi -C opt-level=s -C panic=abort -Dwarnings \
    -o "$out/BOOTX64.EFI" crates/kernel/boot/uefi.rs
cargo run --locked --quiet -p tools --bin mkboot -- "$out/BOOTX64.EFI" "$out/boot.img"
bin=target/$target/release
cargo run --locked --quiet -p tools --bin mkroot -- "$bin/sh" "$bin/box" $out/root.img
