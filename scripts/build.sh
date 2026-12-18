#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/llvm/bin:/usr/local/opt/llvm/bin:$PATH"
source scripts/version.sh
target=x86_64-unknown-none
mkdir -p "$out"
clang -target i386-none-elf -c crates/kernel/boot/bios.S -o $out/bios.o
ld.lld -m elf_i386 --image-base=0 -Ttext=0x7c00 --oformat=binary -e boot $out/bios.o -o $out/bios.bin
cargo build --locked --release --target "$target" -p kernel -p user ${version_flags[@]+"${version_flags[@]}"} ${BUILD_FLAGS:-}
llvm-objcopy -O binary "target/$target/release/kernel" $out/kernel.bin
test "$(wc -c < $out/bios.bin)" -eq 512
test "$(wc -c < $out/kernel.bin)" -le 458752
cat $out/bios.bin $out/kernel.bin > $out/boot.img
dd if=/dev/zero bs=512 count=1 seek=2879 of=$out/boot.img 2>/dev/null
bin=target/$target/release
cp "$bin/init" "$out/rustinit"
cargo run --locked --quiet -p tools --bin mkroot -- "$bin/sh" "$bin/box" $out/root.img
