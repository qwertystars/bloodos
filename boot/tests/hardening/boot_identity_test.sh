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
for field in 16 18 20 24; do
    cp boot/out/v3/boot-image.elf "$image"
    # At offset 24 this redirects entry to the same RX page's header.
    printf '\x00' | dd of="$image" bs=1 seek="$field" conv=notrunc status=none
    expected='expected ELF32 ET_EXEC EM_386 EV_CURRENT'
    if [[ $field == 24 ]]; then expected='expected ELF32 entry 0x100010'; fi
    rc=0
    out=$(bash "$checker" "$image" 2>&1) || rc=$?
    if [[ $rc != 1 || $out != *"$expected"* ]]; then
        printf 'Unexpected result at ELF offset %s: rc=%s: %s\n' "$field" "$rc" "$out" >&2
        exit 1
    fi
    case $field in
        16) echo 'PASS: ELF header change at offset 16 rejected' ;;
        18) echo 'PASS: ELF header change at offset 18 rejected' ;;
        20) echo 'PASS: ELF header change at offset 20 rejected' ;;
        24) echo 'PASS: ELF header change at offset 24 rejected' ;;
        *) exit 2 ;;
    esac
done
cp boot/out/v3/boot-image.elf "$image"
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

# First RX payload leaf in the pinned image. A missing mapping cannot be
# excused as a hole: readelf -l places this page in the executable PT_LOAD.
cp boot/out/v3/boot-image.elf "$image"
offset=$((0x4000 + 4 * 4096 + 2 * 8))
[[ $(xxd -p -s "$offset" -l 8 "$image") == 0120400000000000 ]] || exit 2
dd if=/dev/zero of="$image" bs=1 seek="$offset" count=8 conv=notrunc status=none
rc=0
out=$(bash "$checker" "$image" 2>&1) || rc=$?
if [[ $rc != 1 || $out != *'PT_PAYLOAD[2] expected'* ]]; then
    printf 'Expected missing RX refusal, got rc=%s: %s\n' "$rc" "$out" >&2
    exit 1
fi
echo 'PASS: missing payload RX mapping rejected'

cp boot/out/v3/boot-image.elf "$image"
printf '\x04' | dd of="$image" bs=1 seek=$((52+32+24)) conv=notrunc status=none
rc=0
out=$(bash "$checker" "$image" 2>&1) || rc=$?
[[ $rc == 1 && $out == *'unexpected bootstrap PT_LOAD 1'* ]] || exit 1
echo 'PASS: page-table segment flag drift rejected'
