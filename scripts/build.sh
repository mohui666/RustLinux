#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/llvm/bin:/usr/local/opt/llvm/bin:$PATH"
target=x86_64-unknown-none
mkdir -p target
clang -target i386-none-elf -c boot/bios.S -o target/bios.o
ld.lld -m elf_i386 --image-base=0 -Ttext=0x7c00 --oformat=binary -e boot target/bios.o -o target/bios.bin
cargo build --locked --release --target "$target" -p kernel -p user ${BUILD_FLAGS:-}
llvm-objcopy -O binary "target/$target/release/kernel" target/kernel.bin
test "$(wc -c < target/bios.bin)" -eq 512
test "$(wc -c < target/kernel.bin)" -le 458752
cat target/bios.bin target/kernel.bin > target/boot.img
dd if=/dev/zero bs=512 count=1 seek=2879 of=target/boot.img 2>/dev/null
bin=target/$target/release
cargo run --locked --quiet -p tools --bin mkroot -- "$bin/sh" "$bin/box" target/root.img
