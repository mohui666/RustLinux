#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=target/images
mkdir -p target/reference
root=target/reference/root012
url=https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.12/images/rootimage-0.12.Z
digest=f412ce911aa959a79044b33af69416f3501a1bdd49afa82c0c0b12bf4f4e76c0
if [[ ! -f "$root" ]]; then
    curl -fsSL --retry 2 "$url" | gzip -dc > "$root.tmp"
    echo "$digest  $root.tmp" | shasum -a 256 -c -
    mv "$root.tmp" "$root"
else
    echo "$digest  $root" | shasum -a 256 -c -
fi
cargo run --quiet --locked -p tools --bin legacy
if [[ ${1:-} == --prepare ]]; then exit 0; fi
exec ./scripts/qemu.sh --legacy -drive file=$out/legacy.img,if=floppy,index=1,format=raw,snapshot=on "$@"
