#!/bin/bash
# Generate fixed synthetic ELF64 probe payload fixtures for QEMU hardening controls.
#
# No compiler/build/live input is used: fixed start stub + fixed probe machine code at
# main 0x402020, rodata 0x400000, text 0x402000. Output ELFs pass the emitter's pinned
# freestanding input contract. Reads fixed fault_abi.json expectations and emits
# manifest.tsv with `id expected_exit emitter_option` lines.
#
# Shell replacement for the retired make_probe_fixtures.py; fixed bytes are identical.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: make_probe_fixtures.sh FIXTURES_DIR OUT_DIR" >&2
    exit 2
fi

fixtures="$1"
out="$2"
fault_json="$fixtures/fault_abi.json"
[ -r "$fault_json" ] || { echo "make_probe_fixtures: missing $fault_json" >&2; exit 1; }
mkdir -p "$out"

fail() { echo "make_probe_fixtures: $*" >&2; exit 1; }

# Little-endian hex for 32/64-bit addresses.
le32() {
    printf '%08x' "$1" | sed 's/\(..\)\(..\)\(..\)\(..\)/\4\3\2\1/'
}
le64() {
    printf '%016x' "$1" | sed 's/\(..\)\(..\)\(..\)\(..\)\(..\)\(..\)\(..\)\(..\)/\8\7\6\5\4\3\2\1/'
}
write_byte() {
    local addr="$1" val="${2:-0}"
    printf 'c60425%s%02x' "$(le32 "$addr")" "$(( val & 0xff ))"
}
read_byte() {
    printf '8a0425%s' "$(le32 "$1")"
}
exec_addr() {
    printf '48b8%sffe0' "$(le64 "$1")"
}

success="b030c3"
stack_overflow="4881ec00100000c6042400ebf3"
out_of_limit_ds="66b828008ed8"
int81="cd81"
ud_7f="bf7f0000000f0b"

declare -A probe_hex=()
declare -A probe_opt=()

probe_hex[WX-BOOT-WRITE]="$(write_byte 0x100000 0)"
probe_hex[WX-GDT-EXEC]="$(exec_addr 0x101000)"
probe_hex[WX-IDT-WRITE]="$(write_byte 0x102000 0)"
probe_hex[WX-IDT-EXEC]="$(exec_addr 0x102000)"
probe_hex[WX-PT-EXEC]="$(exec_addr 0x1000000)"
probe_hex[WX-LOW-WRITE]="$(write_byte 0x9000 0)"
probe_hex[WX-LOW-EXEC]="$(exec_addr 0x9000)"
probe_hex[WX-RODATA-WRITE]="$(write_byte 0x400000 0)"
probe_hex[WX-RODATA-EXEC]="$(exec_addr 0x400000)"
probe_hex[WX-TEXT-WRITE]="$(write_byte 0x402000 0)"
probe_hex[WX-STACK-WRITE]="$(write_byte 0x2001000 0)${success}"
probe_hex[WX-STACK-EXEC]="$(exec_addr 0x2001000)"
probe_hex[WX-HANDOFF-EXEC]="$(exec_addr 0x2005000)"
probe_hex[WX-BITMAP-EXEC]="$(exec_addr 0x2006000)"
probe_hex[WX-EXCSTACK-EXEC]="$(exec_addr 0x2010000)"
probe_hex[WX-HIGH-DATA-EXEC]="$(exec_addr 0x300000)"
probe_hex[WX-PAYLOAD-HOLE-READ]="$(read_byte 0x500000)"
probe_hex[WX-GUARD-NORMAL-READ]="$(read_byte 0x2000000)"
probe_hex[WX-GUARD-EXC-READ]="$(read_byte 0x200f000)"
probe_hex[WX-ALLOWED-SMOKE]="$(read_byte 0x9000)$(write_byte 0x2001000 0)$(read_byte 0x101000)$(read_byte 0x400000)${success}"
probe_hex[FAULT-UD-UNEXPECTED]="${ud_7f}"
probe_hex[FAULT-PF-NOTPRESENT]="$(read_byte 0x500000)"
probe_hex[FAULT-PF-WRITE]="$(write_byte 0x402000 0)"
probe_hex[FAULT-PF-EXEC]="$(exec_addr 0x400000)"
probe_hex[FAULT-STACK-OVERFLOW]="${stack_overflow}"
probe_hex[FAULT-EXC-GUARD]="$(read_byte 0x200f000)"
probe_hex[FAULT-NP]="${int81}${success}"
probe_hex[FAULT-GP]="${out_of_limit_ds}${success}"
probe_hex[FAULT-DF]="${int81}${success}"
probe_opt[FAULT-DF]="--fixture-df"
probe_hex[FAULT-RESERVED-PTE]="$(read_byte 0x500000)${success}"
probe_opt[FAULT-RESERVED-PTE]="--fixture-rsvd"

required_ids="$(jq -r '.qemu_controls[].id' "$fault_json" | grep -vx 'FAULT-UD-OVERFLOW' | LC_ALL=C sort)"
defined_ids="$(printf '%s\n' "${!probe_hex[@]}" | LC_ALL=C sort)"
if [ "$required_ids" != "$defined_ids" ]; then
    fail "probe definitions do not match fault_abi qemu_controls (minus FAULT-UD-OVERFLOW)"
fi

patch_hex() {
    local file="$1" off="$2" hex="$3"
    printf '%s' "$hex" | xxd -r -p | dd of="$file" bs=1 seek="$off" conv=notrunc 2>/dev/null
}

contains_byte_pair() {
    local file="$1" off="$2" count="$3" pair="$4"
    xxd -p -s "$off" -l "$count" "$file" | tr -d '\n' | sed 's/../& /g; s/^/ /' \
        | grep -Fq " $pair "
}

base="$out/.probe-base.$$.elf"
manifest_tmp="$out/.manifest.$$.tmp"
cleanup() { rm -f "$base" "$manifest_tmp"; }
trap cleanup EXIT

# Fixed base ELF64 image (0x1100 bytes): header, 2 PT_LOADs, rodata, text template.
head -c 4352 /dev/zero > "$base"
ehdr_hex="7f454c46020101000000000000000000"
ehdr_hex+="02003e0001000000"
ehdr_hex+="0020400000000000"
ehdr_hex+="4000000000000000"
ehdr_hex+="0000000000000000"
ehdr_hex+="00000000"
ehdr_hex+="400038000200000000000000"
patch_hex "$base" 0 "$ehdr_hex"

pt_load="01000000"
p_r="04000000"
p_rx="05000000"
off_ro="0002000000000000"
va_ro="0000400000000000"
off_rx="0010000000000000"
va_rx="0020400000000000"
seg_size="0001000000000000"
seg_align="0010000000000000"
phdr1="${pt_load}${p_r}${off_ro}${va_ro}${va_ro}${seg_size}${seg_size}${seg_align}"
phdr2="${pt_load}${p_rx}${off_rx}${va_rx}${va_rx}${seg_size}${seg_size}${seg_align}"
patch_hex "$base" 64 "${phdr1}${phdr2}"

ro_hex=""
for i in $(seq 0 255); do
    printf -v byte '%02x' "$i"
    ro_hex+="$byte"
done
patch_hex "$base" $((0x200)) "$ro_hex"

cc_hex="$(yes cc | head -n 256 | tr -d '\n')"
patch_hex "$base" $((0x1000)) "$cc_hex"
patch_hex "$base" $((0x1000)) "31ed4883e4f0e8"
patch_hex "$base" $((0x1000 + 7)) "15000000"
patch_hex "$base" $((0x1000 + 11)) "0f0bf4ebfecccccccccccccc"

: > "$manifest_tmp"
count=0
while IFS= read -r id; do
    [ -n "$id" ] || continue
    hex="${probe_hex[$id]}"
    if [ "$(( ${#hex} % 2 ))" -ne 0 ] || [ "${#hex}" -gt 256 ]; then
        fail "invalid probe byte length for $id"
    fi
    expected="$(jq -r --arg id "$id" '.qemu_controls[] | select(.id==$id) | .exit' "$fault_json")"
    [ -n "$expected" ] || fail "missing expected exit for $id"
    opt="${probe_opt[$id]:--}"
    cp "$base" "$out/$id.elf"
    patch_hex "$out/$id.elf" $((0x1000 + 32)) "$hex"
    if contains_byte_pair "$out/$id.elf" $((0x1000)) 256 "0f 05"; then
        fail "probe $id contains Linux syscall opcode"
    fi
    printf '%s\t%s\t%s\n' "$id" "$expected" "$opt" >> "$manifest_tmp"
    count=$((count + 1))
done <<< "$defined_ids"

mv "$manifest_tmp" "$out/manifest.tsv"
printf 'probe_fixtures_ok: %d fixed ELF64 controls\n' "$count"
