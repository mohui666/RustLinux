#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
exec qemu-system-x86_64 -machine pc -accel tcg -cpu qemu64 -m 64M -smp 1 \
    -drive file=target/boot.img,format=raw,if=ide,index=0,readonly=off,snapshot=on \
    -display none -serial stdio -monitor none -no-reboot "$@"
