#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
floppy=${RUSTLINUX_FLOPPY:-target/floppy.img}
if [[ ${1:-} == --legacy ]]; then
    shift
    set -- -drive file=target/boot.img,if=floppy,index=0,format=raw,snapshot=on -boot order=a "$@"
else
    set -- -drive file=target/boot.img,if=ide,index=0,format=raw,snapshot=on \
        -drive file="$floppy",format=raw,if=floppy,index=0 -boot order=c "$@"
fi
exec qemu-system-x86_64 -machine pc -accel tcg -cpu qemu64 -m 64M -smp 1 \
    -nic none \
    -display "${RUSTLINUX_DISPLAY:-none}" -chardev stdio,id=term,signal=off -serial chardev:term -serial "${RUSTLINUX_COM2:-null}" -serial "${RUSTLINUX_COM3:-null}" -monitor none -no-reboot "$@"
