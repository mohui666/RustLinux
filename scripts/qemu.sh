#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
out=target/images
qemu=$(command -v qemu-system-x86_64)
firmware="$(dirname "$qemu")/../share/qemu"
code=${RUSTLINUX_UEFI_CODE:-}
vars=${RUSTLINUX_UEFI_VARS:-}
if [[ -z "$code" && -z "$vars" ]]; then
    for pair in "$firmware/edk2-x86_64-code.fd|$firmware/edk2-i386-vars.fd" \
        "/usr/share/OVMF/OVMF_CODE_4M.fd|/usr/share/OVMF/OVMF_VARS_4M.fd" \
        "/usr/share/OVMF/OVMF_CODE.fd|/usr/share/OVMF/OVMF_VARS.fd"; do
        code=${pair%|*}
        vars=${pair#*|}
        [[ -f $code && -f $vars ]] && break
    done
fi
if [[ ! -f $code || ! -f $vars ]]; then
    echo 'Missing x86-64 UEFI firmware. Set RUSTLINUX_UEFI_CODE and RUSTLINUX_UEFI_VARS.' >&2
    exit 1
fi
root=target/images/root.img
if [[ ${1:-} == --root ]]; then root=$2; shift 2; fi
set -- -device virtio-keyboard-pci,disable-legacy=on,addr=8 \
    -object rng-random,id=entropy,filename=/dev/urandom \
    -device virtio-rng-pci,rng=entropy,disable-legacy=on,addr=0xe \
    -drive file=$out/boot.img,if=none,id=boot,format=raw,snapshot=on \
    -device virtio-blk-pci,disable-legacy=on,drive=boot,addr=4,bootindex=1 \
    -drive file="$root",if=none,id=root,format=raw \
    -device virtio-blk-pci,disable-legacy=on,drive=root,addr=5 \
    -drive file="$out/swap.img",if=none,id=swap,format=raw,snapshot=on \
    -device virtio-blk-pci,disable-legacy=on,drive=swap,addr=6 "$@"
if [[ -n "${RUSTLINUX_MEDIA:-}" ]]; then
    set -- -drive file="$RUSTLINUX_MEDIA",if=none,id=media,format=raw,readonly=on,snapshot=off \
        -device virtio-blk-pci,disable-legacy=on,drive=media,addr=0xd "$@"
fi
if [[ ${RUSTLINUX_NET:-user} == none ]]; then
    set -- -nic none "$@"
else
    set -- -netdev "user,id=lan,ipv6=off${RUSTLINUX_FORWARD:+,$RUSTLINUX_FORWARD}" \
        -device virtio-net-pci,disable-legacy=on,netdev=lan,addr=7,mac=52:54:00:12:34:56 "$@"
fi
if [[ ${RUSTLINUX_DISPLAY:-none} != none || ${RUSTLINUX_FRAMEBUFFER:-0} == 1 ]]; then
    set -- -device bochs-display,addr=2 -device virtio-tablet-pci,disable-legacy=on,addr=0xc "$@"
fi
exec "$qemu" -machine q35,i8042=off,pic=off,pit=off -accel tcg -cpu qemu64 -m 384M -smp 1 -vga none \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$code" \
    -drive if=pflash,format=raw,unit=1,snapshot=on,file="$vars" \
    -display "${RUSTLINUX_DISPLAY:-none}" -serial none -monitor none -no-reboot \
    -chardev stdio,id=term,signal=off \
    -device virtio-serial-pci,disable-legacy=on,max_ports=1,id=vc0,addr=9 -device virtconsole,bus=vc0.0,nr=0,chardev=term \
    -chardev "${RUSTLINUX_HVC1:-null},id=aux1" \
    -device virtio-serial-pci,disable-legacy=on,max_ports=1,id=vc1,addr=0xa -device virtconsole,bus=vc1.0,nr=0,chardev=aux1 \
    -chardev "${RUSTLINUX_HVC2:-null},id=aux2" \
    -device virtio-serial-pci,disable-legacy=on,max_ports=1,id=vc2,addr=0xb -device virtconsole,bus=vc2.0,nr=0,chardev=aux2 "$@"
