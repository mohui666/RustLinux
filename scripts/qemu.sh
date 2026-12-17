#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
source scripts/version.sh
floppy=${RUSTLINUX_FLOPPY:-$out/floppy.img}
if [[ ${1:-} == --legacy ]]; then
    shift
    set -- -drive file=$out/boot.img,if=floppy,index=0,format=raw,snapshot=on -boot order=a "$@"
else
    set -- -drive file=$out/boot.img,if=ide,index=0,format=raw,snapshot=on \
        -drive file="$floppy",format=raw,if=floppy,index=0 -boot order=c "$@"
fi
ram=64M
if [[ $RUSTLINUX_VERSION == 0.12 ]]; then
    ram=16M
    set -- -drive file="$out/swap.img",if=ide,index=2,media=disk,format=raw,snapshot=on "$@"
fi
exec qemu-system-x86_64 -machine pc -accel tcg -cpu qemu64 -m "$ram" -smp 1 \
    -nic none \
    -display "${RUSTLINUX_DISPLAY:-none}" -chardev stdio,id=term,signal=off -serial chardev:term -serial "${RUSTLINUX_COM2:-null}" -serial "${RUSTLINUX_COM3:-null}" -monitor none -no-reboot "$@"
