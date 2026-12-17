#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/version.sh
mkdir -p target/reference
base=https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-$RUSTLINUX_VERSION
fetch_image() {
    local file="target/reference/$1" url="$2" digest="$3"
    if [[ ! -f "$file" ]]; then
        curl -fsSL --retry 2 "$base/$url" | gzip -dc > "$file.tmp"
        echo "$digest  $file.tmp" | shasum -a 256 -c -
        mv "$file.tmp" "$file"
    else
        echo "$digest  $file" | shasum -a 256 -c -
    fi
}
if [[ $RUSTLINUX_VERSION == 0.12 ]]; then
    fetch_image root012 images/rootimage-0.12.Z f412ce911aa959a79044b33af69416f3501a1bdd49afa82c0c0b12bf4f4e76c0
else
    fetch_image rootimage images/rootimage-0.11.Z 7c7abe17390084f1c2c9476c12fb872ac475d6e158253a0435995976d34f59f2
    fetch_image sed binaries/usr.bin/sed.Z 351a14736fe628cff3941b005bc696210495bcb72f9cf8dcb14b52f9c880a2d7
fi
cargo run --quiet --locked -p tools --bin legacy
if [[ ${1:-} == --prepare ]]; then exit 0; fi
exec ./scripts/qemu.sh --legacy -drive file=$out/legacy.img,if=floppy,index=1,format=raw,snapshot=on "$@"
