#!/bin/bash
# Static parser/checker for emitted boot image full W^X and fixed boot layout.
#
# Usage: check_emitted_wx.sh IMAGE [--fixture-payload]
# Only fixed addresses/fixture expectations; no QEMU/live input.
#
# Permission checks are effective, not just raw leaf checks: every present entry must be
# supervisor (U/S=0), non-leaf pointers must keep RW=1/NX=0/PS=0, effective RW is the AND
# across PML4/PDPT/PD/leaf levels, and executable mappings are checked for effective NX.
#
# Shell replacement for the retired check_emitted_wx.py.
set -u
export LC_ALL=C

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: check_emitted_wx.sh IMAGE [--fixture-payload]" >&2
    exit 2
fi

image="$1"
fixture_payload=0
if [ "$#" -eq 2 ]; then
    if [ "$2" != "--fixture-payload" ]; then
        echo "usage: check_emitted_wx.sh IMAGE [--fixture-payload]" >&2
        exit 2
    fi
    fixture_payload=1
fi

fail() {
    echo "check_emitted_wx: FAIL: $*" >&2
    exit 1
}
hx() { printf '0x%016x' "$1"; }

[ -r "$image" ] || fail "cannot read image $image"
img_hex="$(xxd -p "$image" | tr -d '\n')"
[ "${#img_hex}" -ge 104 ] || fail "image too short to be ELF32"
[ "${img_hex:0:12}" = "7f454c460101" ] || fail "not ELF32 little-endian"
# The first 16 bytes of the RX page hold Multiboot data and padding.
# Page permissions alone cannot establish where execution begins.
[ "${img_hex:32:16}" = "0200030001000000" ] || fail "expected ELF32 ET_EXEC EM_386 EV_CURRENT"
[ "${img_hex:48:8}" = "10001000" ] || fail "expected ELF32 entry 0x100010"

NX_MASK=$((0x8000000000000000))
P_BIT=1
RW_BIT=2
US_BIT=4
PS_BIT=0x80
PAGE=$((0x1000))
PT=$((0x1000000))
BOOT=$((0x100000))
STACK=$((0x2000000))

u_at_off() {
    local off="$1" n="$2" h rev="" j
    h="${img_hex:$((off * 2)):$((n * 2))}"
    for ((j = n - 1; j >= 0; j--)); do
        rev+="${h:$((j * 2)):2}"
    done
    printf '%d' "$((0x$rev))"
}

phoff="$(u_at_off 28 4)"
phent="$(u_at_off 42 2)"
phnum="$(u_at_off 44 2)"
if ((phent != 32 || phnum != 6 || phoff != 52 || phoff + phnum * phent > ${#img_hex}/2)); then
    fail "invalid v3 program header table"
fi
seg_count=0
declare -a seg_va=() seg_off=() seg_size=() seg_flags=()
for ((i = 0; i < phnum; i++)); do
    base=$((phoff + i * phent))
    p_type="$(u_at_off "$base" 4)"
    [ "$p_type" -eq 1 ] || continue
    p_off="$(u_at_off $((base + 4)) 4)"
    p_va="$(u_at_off $((base + 8)) 4)"
    p_pa="$(u_at_off $((base + 12)) 4)"
    p_fs="$(u_at_off $((base + 16)) 4)"
    p_ms="$(u_at_off $((base + 20)) 4)"
    p_fl="$(u_at_off $((base + 24)) 4)"
    p_al="$(u_at_off $((base + 28)) 4)"
    if ((p_fs == 0 || p_off < PAGE || p_off + p_fs > ${#img_hex}/2)); then
        fail "PT_LOAD $i is empty or outside file"
    fi
    if ((i > 0 && p_off < seg_off[i-1] + seg_size[i-1])); then
        fail "PT_LOAD $i overlaps or precedes previous load"
    fi
    if [ "$p_va" -ne "$p_pa" ] || [ "$p_fs" -ne "$p_ms" ] \
        || [ $((p_off % PAGE)) -ne 0 ] || [ "$p_al" -ne "$PAGE" ]; then
        fail "bad PT_LOAD $i: off=$p_off va=$p_va pa=$p_pa filesz=$p_fs memsz=$p_ms flags=$p_fl align=$p_al"
    fi
    seg_va[$seg_count]=$p_va
    seg_off[$seg_count]=$p_off
    seg_size[$seg_count]=$p_fs
    seg_flags[$seg_count]=$p_fl
    seg_count=$((seg_count + 1))
done
[ "$seg_count" -eq 6 ] || fail "expected 6 PT_LOADs, got $seg_count"
# This checker is for the pinned v3 layout and its two-load fixture only.
# Bind the four fixed segments before interpreting any physical address.
fixed_va=(0x100000 0x1000000 0x2001000 0x2010000)
fixed_size=(0x3000 0x7000 0x7000 0x4000)
fixed_flags=(5 6 6 6)
for ((i=0; i<4; i++)); do
    ((seg_va[i] == fixed_va[i] && seg_size[i] == fixed_size[i] && seg_flags[i] == fixed_flags[i])) ||
        fail "unexpected bootstrap PT_LOAD $i"
done

VAL=0
read_addr_le() {
    local addr="$1" n="$2" i j off h out=""
    for ((i = 0; i < seg_count; i++)); do
        if ((addr >= seg_va[i] && addr + n <= seg_va[i] + seg_size[i])); then
            off=$((seg_off[i] + addr - seg_va[i]))
            [ $((off * 2 + n * 2)) -le "${#img_hex}" ] || fail "address range $(hx "$addr")+$(hx "$n") outside file"
            h="${img_hex:$((off * 2)):$((n * 2))}"
            out=""
            for ((j = n - 1; j >= 0; j--)); do
                out+="${h:$((j * 2)):2}"
            done
            VAL=$((0x$out))
            return 0
        fi
    done
    fail "address range $(hx "$addr")+$(hx "$n") not file-backed"
}

check_present_entry() {
    local e="$1" where="$2"
    if ! ((e & P_BIT)); then
        fail "$where: not present $(hx "$e")"
    fi
    if ((e & US_BIT)); then
        fail "$where: user-accessible U/S=1 entry $(hx "$e")"
    fi
}

LEAF_RW=0
LEAF_EX=0
declare -a exec_pages=()
check_leaf() {
    local e="$1" where="$2" arw="$3" anx="$4"
    local raw_rw=0 raw_nx=0 eff_rw=0 eff_nx=0
    check_present_entry "$e" "$where"
    if ((e & PS_BIT)); then
        fail "$where: unexpected PS bit on 4 KiB leaf $(hx "$e")"
    fi
    ((e & RW_BIT)) && raw_rw=1
    ((e & NX_MASK)) && raw_nx=1
    ((arw && raw_rw)) && eff_rw=1
    if ((anx || raw_nx)); then eff_nx=1; fi
    if ((raw_rw && !raw_nx)); then
        fail "$where: raw writable+executable PTE $(hx "$e")"
    fi
    if ((eff_rw && !eff_nx)); then
        fail "$where: effective writable+executable mapping $(hx "$e")"
    fi
    if ((eff_rw && !(e & NX_MASK))); then
        fail "$where: effective writable leaf missing NX $(hx "$e")"
    fi
    LEAF_RW=$eff_rw
    if ((eff_nx)); then LEAF_EX=0; else LEAF_EX=1; fi
    if ((LEAF_EX)); then
        exec_pages+=("$where")
    fi
}

# Root non-leaf pointers: present, supervisor, RW=1, NX=0, not PS.
read_addr_le "$PT" 8
pml4=$VAL
check_present_entry "$pml4" "PML4[0]"
if ((pml4 != ((PT + PAGE) | 3))); then
    fail "PML4[0] $(hx "$pml4")"
fi
if ((pml4 & NX_MASK)) || ((pml4 & PS_BIT)); then
    fail "PML4[0] must be non-leaf NX=0/PS=0, got $(hx "$pml4")"
fi
pml4_rw=0; pml4_nx=0
((pml4 & RW_BIT)) && pml4_rw=1
((pml4 & NX_MASK)) && pml4_nx=1

read_addr_le $((PT + PAGE)) 8
pdpt=$VAL
check_present_entry "$pdpt" "PDPT[0]"
if ((pdpt != ((PT + 2 * PAGE) | 3))); then
    fail "PDPT[0] $(hx "$pdpt")"
fi
if ((pdpt & NX_MASK)) || ((pdpt & PS_BIT)); then
    fail "PDPT[0] must be non-leaf NX=0/PS=0, got $(hx "$pdpt")"
fi
pdpt_rw=0; pdpt_nx=0
((pdpt & RW_BIT)) && pdpt_rw=1
((pdpt & NX_MASK)) && pdpt_nx=1
upper_rw=$((pml4_rw && pdpt_rw))
upper_nx=$((pml4_nx || pdpt_nx))

pd_addr=$((PT + 2 * PAGE))
declare -A expected_pt=(
    [0]=$((PT + 5 * PAGE))
    [2]=$((PT + 4 * PAGE))
    [8]=$((PT + 6 * PAGE))
    [16]=$((PT + 3 * PAGE))
)
for ((i = 0; i < 512; i++)); do
    read_addr_le $((pd_addr + i * 8)) 8
    pde=$VAL
    if [ -n "${expected_pt[$i]+set}" ]; then
        want=$((expected_pt[$i] | 3))
        if ((pde != want)); then
            fail "PD[$i] $(hx "$pde"), want pointer $(hx "$want")|3"
        fi
        check_present_entry "$pde" "PD[$i]"
        if ((pde & PS_BIT)) || ((pde & NX_MASK)); then
            fail "PD[$i] non-leaf pointer must keep PS=0/NX=0, got $(hx "$pde")"
        fi
    else
        want=$(((i * 0x200000) | 0x83 | NX_MASK))
        if ((pde != want)); then
            fail "PD[$i] $(hx "$pde"), want RW+NX 2MiB $(hx "$want")"
        fi
        check_present_entry "$pde" "PD[$i]"
        if ! ((pde & PS_BIT)); then
            fail "PD[$i]: 2 MiB leaf missing PS $(hx "$pde")"
        fi
        if ! ((pde & NX_MASK)); then
            fail "PD[$i]: 2 MiB data leaf missing NX $(hx "$pde")"
        fi
        if ! ((pde & RW_BIT)); then
            fail "PD[$i]: 2 MiB identity leaf not writable $(hx "$pde")"
        fi
        eff_rw=$((upper_rw && (pde & RW_BIT ? 1 : 0)))
        eff_nx=$((upper_nx || (pde & NX_MASK ? 1 : 0)))
        if ((eff_rw && !eff_nx)); then
            fail "PD[$i]: effective writable+executable 2 MiB page $(hx "$pde")"
        fi
    fi
done

CTX_RW=0
CTX_NX=0
table_context() {
    local pdi="$1" pde
    read_addr_le $((pd_addr + pdi * 8)) 8
    pde=$VAL
    check_present_entry "$pde" "PD[$pdi]"
    if ((pde & PS_BIT)) || ((pde & NX_MASK)); then
        fail "PD[$pdi] table pointer must be PS=0/NX=0 $(hx "$pde")"
    fi
    CTX_RW=$((upper_rw && (pde & RW_BIT ? 1 : 0)))
    CTX_NX=$((upper_nx || (pde & NX_MASK ? 1 : 0)))
}

# PT_BOOT exact permissions/paddrs: only index 0x100 executes.
pt_boot=$((PT + 5 * PAGE))
table_context 0
boot_rw=$CTX_RW
boot_nx=$CTX_NX
for ((i = 0; i < 512; i++)); do
    read_addr_le $((pt_boot + i * 8)) 8
    e=$VAL
    paddr=$((i * PAGE))
    if ((i == 0x100)); then
        check_leaf "$e" "PT_BOOT[0x100]" "$boot_rw" "$boot_nx"
        # The emitter maps the entry page to itself. RX alone could alias
        # a writable data frame through a second virtual address.
        if ((e != (paddr | P_BIT))); then
            fail "PT_BOOT[0x100] identity RX mapping required, got $(hx "$e")"
        fi
    elif ((i == 0x101)); then
        want=$((paddr | 3 | NX_MASK))
        check_leaf "$e" "PT_BOOT[0x101]" "$boot_rw" "$boot_nx"
        if ((e != want)); then
            fail "PT_BOOT[0x101] $(hx "$e") != $(hx "$want")"
        fi
    elif ((i == 0x102 || i < 0x100)); then
        want=$((paddr | 1 | NX_MASK))
        check_leaf "$e" "PT_BOOT[$(printf '0x%x' "$i")]" "$boot_rw" "$boot_nx"
        if ((e != want)); then
            fail "PT_BOOT[$(printf '0x%x' "$i")] $(hx "$e") != $(hx "$want")"
        fi
    else
        want=$((paddr | 3 | NX_MASK))
        check_leaf "$e" "PT_BOOT[$(printf '0x%x' "$i")]" "$boot_rw" "$boot_nx"
        if ((e != want)); then
            fail "PT_BOOT[$(printf '0x%x' "$i")] $(hx "$e") != $(hx "$want")"
        fi
    fi
done

# PT_TABLES all RW+NX identity (hardware A/D writes; never executable).
pt_tables=$((PT + 6 * PAGE))
table_context 8
tables_rw=$CTX_RW
tables_nx=$CTX_NX
for ((i = 0; i < 512; i++)); do
    want=$(((PT + i * PAGE) | 3 | NX_MASK))
    read_addr_le $((pt_tables + i * 8)) 8
    e=$VAL
    check_leaf "$e" "PT_TABLES[$i]" "$tables_rw" "$tables_nx"
    if ((e != want || LEAF_RW != 1 || LEAF_EX != 0)); then
        fail "PT_TABLES[$i] mismatch/ineffective permission $(hx "$e") want $(hx "$want")"
    fi
done

# PT_STACK two absent guards (normal page 0, exception page 15), rest RW+NX identity.
pt_stack=$((PT + 3 * PAGE))
table_context 16
stack_rw=$CTX_RW
stack_nx=$CTX_NX
for ((i = 0; i < 512; i++)); do
    read_addr_le $((pt_stack + i * 8)) 8
    e=$VAL
    where="PT_STACK[$i]"
    if [ "$i" -eq 0 ] || [ "$i" -eq 15 ]; then
        if [ "$e" -ne 0 ]; then
            fail "$where: guard page present $(hx "$e")"
        fi
        continue
    fi
    want=$(((STACK + i * PAGE) | 3 | NX_MASK))
    check_leaf "$e" "$where" "$stack_rw" "$stack_nx"
    if ((e != want || LEAF_RW != 1 || LEAF_EX != 0)); then
        fail "$where mismatch/ineffective permission $(hx "$e") want $(hx "$want")"
    fi
done

# PT_PAYLOAD: fixture exact R/NX and RX pages, holes absent; generic no W+X/supervisor.
pt_payload=$((PT + 4 * PAGE))
table_context 2
payload_rw=$CTX_RW
payload_nx=$CTX_NX
# Derive expected frames from the emitted ELF, independently of the PTEs.
# The fixed v3 layout has four bootstrap loads and two payload loads.
declare -a expected_pte=()
executable_payload=0
for ((s = 4; s < 6; s++)); do
    va=${seg_va[s]}
    end=$((va + seg_size[s]))
    if ((va < 0x400000 || va % PAGE != 0 || end > 0x600000)); then
        fail "invalid payload PT_LOAD $s range"
    fi
    case "${seg_flags[s]}" in
        4) flags=$((P_BIT | NX_MASK)) ;;
        5) flags=$P_BIT; executable_payload=1 ;;
        *) fail "invalid payload PT_LOAD $s flags" ;;
    esac
    for ((addr = va; addr < end; addr += PAGE)); do
        idx=$(((addr - 0x400000) / PAGE))
        [[ ! -v expected_pte[idx] ]] || fail "overlapping payload page $idx"
        expected_pte[idx]=$((addr | flags))
    done
done
((executable_payload)) || fail "missing executable payload segment"
if [ "$fixture_payload" -eq 1 ]; then
    for ((i = 0; i < 512; i++)); do
        read_addr_le $((pt_payload + i * 8)) 8
        e=$VAL
        where="PT_PAYLOAD[$i]"
        ((e == ${expected_pte[i]:-0})) || fail "$where expected fixture PT_LOAD mapping"
        if [ "$i" -eq 0 ]; then
            check_leaf "$e" "$where" "$payload_rw" "$payload_nx"
            want=$((0x400000 | 1 | NX_MASK))
            if ((e != want || LEAF_RW != 0 || LEAF_EX != 0)); then
                fail "PT_PAYLOAD[0] $(hx "$e")"
            fi
        elif [ "$i" -eq 2 ]; then
            check_leaf "$e" "$where" "$payload_rw" "$payload_nx"
            want=$((0x402000 | 1))
            if ((e != want || LEAF_RW != 0 || LEAF_EX != 1)); then
                fail "PT_PAYLOAD[2] $(hx "$e")"
            fi
        else
            if [ "$e" -ne 0 ]; then
                fail "$where hole present $(hx "$e")"
            fi
        fi
    done
else
    for ((i = 0; i < 512; i++)); do
        read_addr_le $((pt_payload + i * 8)) 8
        e=$VAL
        want=${expected_pte[i]:-0}
        ((e == want)) || fail "PT_PAYLOAD[$i] expected $(hx "$want"), got $(hx "$e")"
        if [ "$e" -eq 0 ]; then continue; fi
        where="PT_PAYLOAD[$i]"
        check_leaf "$e" "$where" "$payload_rw" "$payload_nx"
        if ((LEAF_RW != 0)) || ((e & RW_BIT)); then
            fail "$where writable payload mapping $(hx "$e")"
        fi
    done
fi

# Only white-listed executable mappings may exist anywhere in the identity map.
if [ "${#exec_pages[@]}" -gt 0 ]; then
    exec_sorted="$(printf '%s\n' "${exec_pages[@]}" | LC_ALL=C sort)"
else
    exec_sorted=""
fi
if [ "$fixture_payload" -eq 1 ]; then
    allowed_exec=$'PT_BOOT[0x100]\nPT_PAYLOAD[2]'
    if [ "$exec_sorted" != "$allowed_exec" ]; then
        fail "fixture executable pages [[${exec_pages[*]}]] != allowed PT_BOOT[0x100], PT_PAYLOAD[2]"
    fi
else
    while IFS= read -r page_name; do
        [ -n "$page_name" ] || continue
        case "$page_name" in
            "PT_BOOT[0x100]"|PT_PAYLOAD\[*\]) ;;
            *) fail "unexpected executable mappings: $page_name" ;;
        esac
    done <<< "$exec_sorted"
fi

# Boot page layout: GDT/TSS/IDT tables and exception stack.
read_addr_le 0x101040 2; glimit=$VAL
read_addr_le 0x101042 4; gbase=$VAL
if ((glimit != 0x27 || gbase != 0x101000)); then
    fail "GDTR limit=$(hx "$glimit") base=$(hx "$gbase")"
fi
read_addr_le 0x101060 2; ilimit=$VAL
read_addr_le 0x101062 4; ibase=$VAL
if ((ilimit != 4095 || ibase != 0x102000)); then
    fail "IDTR limit=$(hx "$ilimit") base=$(hx "$ibase")"
fi
read_addr_le 0x101018 2; tss_limit=$VAL
read_addr_le 0x10101a 2; tss_base_lo=$VAL
read_addr_le 0x10101c 1; tss_base_mid=$VAL
read_addr_le 0x10101d 1; tss_access=$VAL
read_addr_le 0x10101e 1; tss_grand=$VAL
read_addr_le 0x10101f 1; tss_base_hi=$VAL
read_addr_le 0x101020 4; tss_base_top=$VAL
if ((tss_limit != 0x67 || tss_access != 0x89 || tss_grand != 0)); then
    fail "TSS descriptor limit=$(hx "$tss_limit") access=$(hx "$tss_access") grand=$(hx "$tss_grand")"
fi
tss_base=$((tss_base_lo | (tss_base_mid << 16) | (tss_base_hi << 24) | (tss_base_top << 32)))
if ((tss_base != 0x101100)); then
    fail "TSS base $(hx "$tss_base")"
fi
read_addr_le $((0x101100 + 36)) 8
if ((VAL != 0x2013ff0)); then
    fail "TSS IST1 mismatch $(hx "$VAL")"
fi
read_addr_le $((0x101100 + 102)) 2
if ((VAL != 0x68)); then
    fail "TSS I/O map base mismatch $(hx "$VAL")"
fi

# IDT gates: only 6,8,11,13,14 present, IST1, type 0x8e, selector 8; targets distinct.
declare -A seen_target=()
gate_count=0
for ((vec = 0; vec < 256; vec++)); do
    addr=$((0x102000 + vec * 16))
    read_addr_le "$addr" 2; off_lo=$VAL
    read_addr_le $((addr + 2)) 2; sel=$VAL
    read_addr_le $((addr + 4)) 1; ist=$VAL
    read_addr_le $((addr + 5)) 1; typ=$VAL
    read_addr_le $((addr + 6)) 2; off_mid=$VAL
    read_addr_le $((addr + 8)) 4; off_hi=$VAL
    read_addr_le $((addr + 12)) 4; rsvd=$VAL
    case "$vec" in
        6|8|11|13|14)
            if ((sel != 8 || ist != 1 || typ != 0x8e || rsvd != 0)); then
                fail "IDT gate $vec sel=$sel ist=$ist typ=$(hx "$typ") rsvd=$rsvd"
            fi
            target=$((off_lo | (off_mid << 16) | (off_hi << 32)))
            if ((target < BOOT + 0x10 || target >= BOOT + 0x1000)); then
                fail "IDT gate $vec target $(hx "$target")"
            fi
            seen_target[$target]=1
            gate_count=$((gate_count + 1))
            ;;
        *)
            # Absent gates remain valid not-present interrupt gates so INT n raises #NP
            # (not #GP from a malformed/zero gate) and #NP delivery failure raises #DF.
            if ((typ & 0x80)) || (( (typ & 0x1f) != 0x0e || sel != 8 || rsvd != 0 )); then
                fail "absent IDT gate $vec is not a valid not-present gate: sel=$sel typ=$(hx "$typ") rsvd=$rsvd"
            fi
            ;;
    esac
done
if [ "$gate_count" -ne 5 ] || [ "${#seen_target[@]}" -ne 5 ]; then
    fail "IDT handlers not distinct (gates=$gate_count distinct=${#seen_target[@]})"
fi

# Handoff page static header/ranges (version 2): six fixed ranges plus every payload
# PT_LOAD segment range. Derive payload ranges from the emitted ELF32 PT_LOADs so both
# the real positive image and the fixed --fixture-payload synthetic image validate.
payload_lines=()
for ((i = 0; i < seg_count; i++)); do
    va=${seg_va[$i]}
    if ((va >= 0x400000 && va < 0x600000)); then
        payload_lines+=("$va $((va + seg_size[i]))")
    fi
done
if [ "${#payload_lines[@]}" -gt 0 ]; then
    mapfile -t payload_lines < <(printf '%s\n' "${payload_lines[@]}" | sort -n)
fi
if [ "$fixture_payload" -eq 1 ]; then
    expected_payload="$((0x400000)) $((0x400100))"$'\n'"$((0x402000)) $((0x402100))"
    got_payload="$(printf '%s\n' "${payload_lines[@]}")"
    if [ "$got_payload" != "$expected_payload" ]; then
        fail "fixture payload ranges [$got_payload] != fixed synthetic payload"
    fi
fi
if [ "${#payload_lines[@]}" -eq 0 ]; then
    fail "emitted image has no payload PT_LOAD range"
fi
want_ranges=(
    "$((0x100000)) $((0x103000))"
    "$((0x1000000)) $((0x1007000))"
    "$((0x2000000)) $((0x2005000))"
    "$((0x2005000)) $((0x2006000))"
    "$((0x2006000)) $((0x2008000))"
    "$((0x200f000)) $((0x2014000))"
)
for line in "${payload_lines[@]}"; do
    want_ranges+=("$line")
done
expected_count=${#want_ranges[@]}
handoff=0x2005000
read_addr_le $((handoff + 4)) 4; version=$VAL
read_addr_le $((handoff + 16)) 4; magic=$VAL
read_addr_le $((handoff + 20)) 4; count=$VAL
read_addr_le $((handoff + 24)) 8; bitmap_base=$VAL
read_addr_le $((handoff + 32)) 8; bitmap_bytes=$VAL
read_addr_le $((handoff + 40)) 8; bitmap_words=$VAL
if ((version != 2 || magic != 0x444f4c42 || count != expected_count || bitmap_base != 0x2006000 || bitmap_bytes != 0x2000 || bitmap_words != 1024)); then
    fail "handoff header mismatch version=$version magic=$(hx "$magic") count=$count expected_count=$expected_count bitmap_base=$(hx "$bitmap_base") bitmap_bytes=$(hx "$bitmap_bytes") bitmap_words=$bitmap_words"
fi
for ((i = 0; i < count; i++)); do
    read_addr_le $((handoff + 0x40 + i * 16)) 8; start=$VAL
    read_addr_le $((handoff + 0x40 + i * 16 + 8)) 8; finish=$VAL
    got="$start $finish"
    if [ "$got" != "${want_ranges[$i]}" ]; then
        fail "handoff range $i [$got] != ${want_ranges[$i]}"
    fi
done
read_addr_le $((handoff + 0x180)) 8; mutable_base=$VAL
read_addr_le $((handoff + 0x188)) 8; mutable_words=$VAL
if ((mutable_base != 0x2006000 || mutable_words != 1024)); then
    fail "handoff mutable bitmap header mismatch base=$(hx "$mutable_base") words=$mutable_words"
fi

echo "emitted_wx_static_ok: full no-W+X, effective permissions, page tables, GDT/TSS/IDT, handoff v2 ranges (real/fixture mode)"
exit 0
