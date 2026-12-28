#!/bin/bash
# Static mutation control for the pinned v3 ELF. No image is executed.
set -euo pipefail
cd -- "$(dirname -- "$0")/../../.."
[[ ! -L .bloodos && ! -L .bloodos/tmp ]] || exit 2
mkdir -p -m 700 .bloodos/tmp
scratch=$(mktemp -d .bloodos/tmp/boot-identity.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
checker=boot/tests/hardening/check_emitted_wx.sh
(cd boot/out/v3 && sha256sum -c ../../expected-sha256sums.v3)
image=$scratch/image
cp boot/out/v3/boot-image.elf "$image"
bash "$checker" "$image"
# Second PT_LOAD at file offset 0x4000; PT_BOOT is page 5.
offset=$((0x4000 + 5 * 4096 + 0x100 * 8))
[[ $(xxd -p -s "$offset" -l 8 "$image") == 0100100000000000 ]] || exit 2
# Keep RX permissions but redirect the entry to the following frame.
printf '\x10' | dd of="$image" bs=1 seek=$((offset+1)) conv=notrunc status=none
rc=0
out=$(bash "$checker" "$image" 2>&1) || rc=$?
if [[ $rc != 1 || $out != *'PT_BOOT[0x100] identity'* ]]; then
    printf 'Expected boot identity refusal, got rc=%s: %s\n' "$rc" "$out" >&2
    exit 1
fi
echo 'PASS: boot RX frame substitution rejected'
