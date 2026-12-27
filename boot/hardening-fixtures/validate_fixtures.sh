#!/bin/bash
# Lightweight offline consistency checks for boot-hardening fixtures.
#
# Runs only static file/JSON/ELF arithmetic checks. No builds, QEMU, heavy gate,
# live QEMU map, live compiler output, or repository writes.
#
# Shell replacement for the retired validate_fixtures.py. The offline synthetic
# early-map reference model (formerly early_map_fixture_tests.py) is not ported;
# this script validates the fixed early-map fixture JSON contract instead.
set -u

BR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
if [ -f "$BR/fixtures/wx_permissions.json" ]; then
    FD="$BR/fixtures"
else
    FD="$BR"
fi

WX="$FD/wx_permissions.json"
FAULT="$FD/fault_abi.json"
EARLY="$FD/early_map_cases.json"

fail() {
    echo "validate_fixtures: FAIL: $*" >&2
    exit 1
}

for tool in jq xxd sha256sum bc; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing required host tool $tool"
done
for f in "$WX" "$FAULT" "$EARLY"; do
    [ -r "$f" ] || fail "missing fixture file $f"
    jq empty "$f" >/dev/null 2>&1 || fail "invalid JSON in $f"
done

NX_MASK=$((0x8000000000000000))
VAL=0
read_le_off() {
    local file="$1" off="$2" n="$3" h rev="" j
    h="$(xxd -p -s "$off" -l "$n" "$file" | tr -d '\n')"
    [ "${#h}" -eq $((n * 2)) ] || fail "short read $file@$off ($n bytes)"
    for ((j = n - 1; j >= 0; j--)); do
        rev+="${h:$((j * 2)):2}"
    done
    VAL=$((0x$rev))
}

pte_present() { local v=$(( $1 )); (( (v & 1) != 0 )); }
pte_rw() { local v=$(( $1 )); (( (v & 2) != 0 )); }
pte_us() { local v=$(( $1 )); (( (v & 4) != 0 )); }
pte_ps() { local v=$(( $1 )); (( (v & 0x80) != 0 )); }
pte_nx() { local v=$(( $1 )); (( (v & NX_MASK) != 0 )); }
pte_exec() { pte_present "$1" && ! pte_nx "$1"; }
pte_addr() { local v=$(( $1 )); printf '%d' "$(( v & 0x000ffffffffff000 ))"; }

has_byte_seq() {
    local file="$1" off="$2" count="$3" seq="$4"
    xxd -p -s "$off" -l "$count" "$file" | tr -d '\n' | sed 's/../& /g; s/^/ /' \
        | grep -Fq " $seq "
}

jq_true() {
    local label="$1" file="$2" expr="$3"
    if ! jq -e "$expr" "$file" >/dev/null 2>&1; then
        fail "$label"
    fi
}

check_synthetic_payload() {
    local fixture_name want_sha path actual_sha text_hex rel main_off
    local i p_type p_flags p_off p_va p_pa p_fs p_ms p_al
    fixture_name="$(jq -r '.fixture' "$WX")"
    want_sha="$(jq -r '.fixture_sha256' "$WX")"
    path="$FD/$fixture_name"
    [ -r "$path" ] || fail "missing synthetic payload $path"
    actual_sha="$(sha256sum "$path" | awk '{print $1}')"
    [ "$actual_sha" = "$want_sha" ] || fail "synthetic payload sha drift"

    [ "$(xxd -p -s 0 -l 4 "$path" | tr -d '\n')" = "7f454c46" ] || fail "synthetic payload not ELF"
    [ "$(xxd -p -s 4 -l 2 "$path" | tr -d '\n')" = "0201" ] || fail "synthetic payload not ELF64 little-endian"
    read_le_off "$path" 16 2; [ "$VAL" -eq 2 ] || fail "synthetic payload e_type != 2"
    read_le_off "$path" 18 2; [ "$VAL" -eq 62 ] || fail "synthetic payload e_machine != 62"
    read_le_off "$path" 20 4; [ "$VAL" -eq 1 ] || fail "synthetic payload e_version != 1"
    read_le_off "$path" 24 8; [ "$VAL" -eq $((0x402000)) ] || fail "synthetic payload entry != 0x402000"
    read_le_off "$path" 32 8; [ "$VAL" -eq 64 ] || fail "synthetic payload phoff != 64"
    read_le_off "$path" 40 8; [ "$VAL" -eq 0 ] || fail "synthetic payload shoff != 0"
    read_le_off "$path" 48 4; [ "$VAL" -eq 0 ] || fail "synthetic payload flags != 0"
    read_le_off "$path" 52 2; [ "$VAL" -eq 64 ] || fail "synthetic payload ehsize != 64"
    read_le_off "$path" 54 2; [ "$VAL" -eq 56 ] || fail "synthetic payload phentsize != 56"
    read_le_off "$path" 56 2; [ "$VAL" -eq 2 ] || fail "synthetic payload phnum != 2"
    read_le_off "$path" 58 2; [ "$VAL" -eq 0 ] || fail "synthetic payload shentsize != 0"
    read_le_off "$path" 60 2; [ "$VAL" -eq 0 ] || fail "synthetic payload shnum != 0"
    read_le_off "$path" 62 2; [ "$VAL" -eq 0 ] || fail "synthetic payload shstrndx != 0"
    [ "$(stat -c %s "$path")" -ge 176 ] || fail "synthetic payload too short for program headers"

    for i in 0 1; do
        base=$((64 + i * 56))
        read_le_off "$path" $((base + 0)) 4; p_type=$VAL
        read_le_off "$path" $((base + 4)) 4; p_flags=$VAL
        read_le_off "$path" $((base + 8)) 8; p_off=$VAL
        read_le_off "$path" $((base + 16)) 8; p_va=$VAL
        read_le_off "$path" $((base + 24)) 8; p_pa=$VAL
        read_le_off "$path" $((base + 32)) 8; p_fs=$VAL
        read_le_off "$path" $((base + 40)) 8; p_ms=$VAL
        read_le_off "$path" $((base + 48)) 8; p_al=$VAL
        if [ "$i" -eq 0 ]; then
            [ "$p_type" -eq 1 ] && [ "$p_flags" -eq 4 ] && [ "$p_off" -eq $((0x200)) ] \
                && [ "$p_va" -eq $((0x400000)) ] && [ "$p_pa" -eq $((0x400000)) ] \
                && [ "$p_fs" -eq $((0x100)) ] && [ "$p_ms" -eq $((0x100)) ] && [ "$p_al" -eq 4096 ] \
                || fail "synthetic payload PT_LOAD[0] contract mismatch"
        else
            [ "$p_type" -eq 1 ] && [ "$p_flags" -eq 5 ] && [ "$p_off" -eq $((0x1000)) ] \
                && [ "$p_va" -eq $((0x402000)) ] && [ "$p_pa" -eq $((0x402000)) ] \
                && [ "$p_fs" -eq $((0x100)) ] && [ "$p_ms" -eq $((0x100)) ] && [ "$p_al" -eq 4096 ] \
                || fail "synthetic payload PT_LOAD[1] contract mismatch"
        fi
    done

    text_hex="$(xxd -p -s $((0x1000)) -l $((0x100)) "$path" | tr -d '\n')"
    [ "${#text_hex}" -eq 512 ] || fail "synthetic payload text segment truncated"
    [ "${text_hex:0:14}" = "31ed4883e4f0e8" ] || fail "synthetic payload start stub mismatch"
    read_le_off "$path" $((0x1000 + 7)) 4; rel=$VAL
    main_off=$((0x402000 + 11 + rel))
    [ "$main_off" -eq $((0x402020)) ] && [ $((main_off % 16)) -eq 0 ] \
        && [ "$main_off" -ge $((0x402000 + 23)) ] || fail "synthetic payload main offset mismatch"
    [ "${text_hex:22:24}" = "0f0bf4ebfecccccccccccccc" ] || fail "synthetic payload trap/tail bytes mismatch"
    [ "${text_hex:64:6}" = "31c0c3" ] || fail "synthetic payload fixture main bytes mismatch"
    if has_byte_seq "$path" $((0x1000)) $((0x100)) "0f 05"; then
        fail "synthetic payload text contains Linux syscall opcode"
    fi
    jq_true "fixture_segments mismatch" "$WX" \
        '(.fixture_segments | length) == 2 and .fixture_segments[0].vaddr == "0x400000" and .fixture_segments[1].vaddr == "0x402000"'
}

check_wx() {
    local name start end present rw ex nx sample got want
    local key idx raw v key2 pdi table pde pval
    check_synthetic_payload

    local want_sample
    while IFS=$'\t' read -r name start end present rw ex nx sample; do
        case "$name" in
            low_memory) want="0x0 0x100000 true false false true"; want_sample=$((0x9000)) ;;
            boot_code) want="0x100000 0x101000 true false true false"; want_sample=$((0x100000)) ;;
            gdt_tss) want="0x101000 0x102000 true true false true"; want_sample=$((0x101000)) ;;
            idt) want="0x102000 0x103000 true false false true"; want_sample=$((0x102000)) ;;
            boot_data) want="0x103000 0x200000 true true false true"; want_sample=$((0x103000)) ;;
            *) fail "unexpected boot_layout entry $name" ;;
        esac
        got="$start $end $present $rw $ex $nx"
        [ "$got" = "$want" ] || fail "boot_layout $name: got [$got], want [$want]"
        v=$((sample))
        pte_present "$v" || fail "boot_layout $name: sample PTE not present"
        (( (v & 4) == 0 )) || fail "boot_layout $name: user-accessible sample_pte"
        if [ "$rw" = "true" ]; then pte_rw "$v" || fail "boot_layout $name: sample PTE not RW"; else ! pte_rw "$v" || fail "boot_layout $name: sample PTE unexpectedly RW"; fi
        if [ "$ex" = "true" ]; then pte_exec "$v" || fail "boot_layout $name: sample PTE not executable"; else ! pte_exec "$v" || fail "boot_layout $name: sample PTE unexpectedly executable"; fi
        [ "$(pte_addr "$v")" -eq "$want_sample" ] || fail "boot_layout $name: sample PTE address mismatch"
    done < <(jq -r '.boot_layout[] | [.name, .start, .end, (.present|tostring), (.rw|tostring), (.exec|tostring), (.nx|tostring), .sample_pte] | @tsv' "$WX")

    jq_true "stack_layout present/absent permission mismatch" "$WX" \
        '[.stack_layout[] | if .present then (.rw and (.exec|not) and .nx) else (.pte == "0x0") end] | all'
    jq_true "stack_layout guard mismatch" "$WX" \
        '([.stack_layout[] | select(.present|not) | [.name, .page]] | sort) == [["exc_guard","0x200f000"],["normal_guard","0x2000000"]]'
    jq_true "stack_layout exception stack mismatch" "$WX" \
        '.stack_layout[] | select(.name == "exc_stack") | .ist_top == "0x2013ff0" and .start == "0x2010000" and .end == "0x2014000"'

    jq_true "invariants executable range mismatch" "$WX" \
        '.invariants.only_executable_ranges == [["0x100000","0x101000"],["0x402000","0x403000"]]'
    jq_true "invariants supervisor/WX flags mismatch" "$WX" \
        '.invariants.no_present_wx_anywhere == true and .invariants.all_supervisor == true'
    jq_true "invariants absent_pages mismatch" "$WX" \
        '([.invariants.absent_pages[]] | sort) == (["0x2000000","0x200f000","0x500000"] | sort)'
    jq_true "page_table_pages mismatch" "$WX" \
        '((.page_table_pages | keys) | sort) == (["pml4","pdpt","pd","pt_stack","pt_payload","pt_boot","pt_tables"] | sort)'
    jq_true "page_table_size mismatch" "$WX" '.page_table_size == "0x7000"'
    jq_true "reserved_ranges mismatch" "$WX" \
        '.reserved_ranges == [["0x100000","0x103000"],["0x1000000","0x1007000"],["0x2000000","0x2008000"],["0x200f000","0x2014000"]]'

    while IFS=$'\t' read -r key idx raw; do
        [ -n "$key" ] || continue
        v=$((raw))
        if [ "$key" = "pml4" ] || [ "$key" = "pdpt" ]; then
            pte_present "$v" && pte_rw "$v" && ! pte_nx "$v" && ! pte_ps "$v" && ! pte_us "$v" \
                || fail "selected_entries[$key][$idx]: bad non-leaf pointer $raw"
            continue
        fi
        if ! pte_present "$v"; then
            [ "$v" -eq 0 ] || fail "selected_entries[$key][$idx]: non-present nonzero $raw"
            continue
        fi
        ! pte_us "$v" || fail "selected_entries[$key][$idx]: user-accessible entry $raw"
        if [ "$key" = "pd" ] && { [ "$idx" = "0" ] || [ "$idx" = "2" ] || [ "$idx" = "8" ] || [ "$idx" = "16" ]; }; then
            pte_rw "$v" && ! pte_nx "$v" && ! pte_ps "$v" \
                || fail "selected_entries[pd][$idx]: bad table pointer $raw"
            continue
        fi
        if pte_rw "$v" && pte_exec "$v"; then
            fail "selected_entries[$key][$idx]: W+X $raw"
        fi
        if [ "$key" = "pd" ]; then
            pte_ps "$v" && pte_nx "$v" && ! pte_exec "$v" \
                || fail "selected_entries[pd][$idx]: bad huge leaf $raw"
        fi
    done < <(jq -r '.selected_entries | to_entries[] as $t | $t.value | to_entries[] | [$t.key, .key, .value] | @tsv' "$WX")

    expect_sel() {
        local key="$1" idx="$2" want="$3" raw got want_n
        raw="$(jq -r --arg k "$key" --arg i "$idx" '.selected_entries[$k][$i]' "$WX")"
        [ "$raw" != "null" ] || fail "missing selected_entries[$key][$idx]"
        got=$((raw))
        want_n=$((want))
        (( got == want_n )) || fail "selected_entries[$key][$idx] $raw != $(printf '0x%x' "$want_n")"
    }
    expect_sel pd 0 $((0x1005003))
    expect_sel pd 2 $((0x1004003))
    expect_sel pd 8 $((0x1006003))
    expect_sel pd 16 $((0x1003003))
    expect_sel pd 1 $((0x200000 | 0x83 | NX_MASK))
    expect_sel pd 511 $((0x3fe00000 | 0x83 | NX_MASK))
    expect_sel pt_boot 256 $((0x100001))
    expect_sel pt_boot 257 $((0x101000 | 3 | NX_MASK))
    expect_sel pt_boot 258 $((0x102000 | 1 | NX_MASK))
    expect_sel pt_boot 259 $((0x103000 | 3 | NX_MASK))
    expect_sel pt_payload 0x400000 $((0x400000 | 1 | NX_MASK))
    expect_sel pt_payload 0x402000 $((0x402001))
    expect_sel pt_payload 0x500000 0
    expect_sel pt_stack 0 0
    expect_sel pt_stack 15 0
    expect_sel pt_stack 16 $((0x2010000 | 3 | NX_MASK))
    expect_sel pt_tables 0 $((0x1000000 | 3 | NX_MASK))
    expect_sel pt_tables 6 $((0x1006000 | 3 | NX_MASK))
    expect_sel pt_tables 7 $((0x1007000 | 3 | NX_MASK))

    # Effective permissions across all levels for selected leaves.
    local r0 r1 root_rw root_nx pde_rw pde_nx eff_rw eff_nx
    r0=$(( $(jq -r '.selected_entries.pml4["0"]' "$WX") ))
    r1=$(( $(jq -r '.selected_entries.pdpt["0"]' "$WX") ))
    root_rw=0; root_nx=0
    if pte_rw "$r0" && pte_rw "$r1"; then root_rw=1; fi
    if pte_nx "$r0" || pte_nx "$r1"; then root_nx=1; fi
    for pair in "pt_boot 0" "pt_payload 2" "pt_stack 16" "pt_tables 8"; do
        set -- $pair
        table="$1"; pdi="$2"
        raw="$(jq -r --arg k pd --arg i "$pdi" '.selected_entries[$k][$i]' "$WX")"
        pde=$((raw))
        pte_present "$pde" && pte_rw "$pde" && ! pte_nx "$pde" && ! pte_ps "$pde" \
            || fail "effective check: bad PD[$pdi] pointer $raw"
        pde_rw=0; pde_nx=0
        pte_rw "$pde" && pde_rw=1
        pte_nx "$pde" && pde_nx=1
        while IFS=$'\t' read -r idx raw; do
            v=$((raw))
            pte_present "$v" || continue
            eff_rw=0; eff_nx=0
            if [ "$root_rw" -eq 1 ] && [ "$pde_rw" -eq 1 ] && pte_rw "$v"; then eff_rw=1; fi
            if [ "$root_nx" -eq 1 ] || [ "$pde_nx" -eq 1 ] || pte_nx "$v"; then eff_nx=1; fi
            if [ "$eff_rw" -eq 1 ] && [ "$eff_nx" -eq 0 ]; then
                fail "effective W+X at $table[$idx]"
            fi
            if [ "$eff_rw" -eq 1 ] && ! pte_nx "$v"; then
                fail "effective writable leaf without NX $table[$idx]"
            fi
        done < <(jq -r --arg k "$table" '.selected_entries[$k] | to_entries[] | [.key, .value] | @tsv' "$WX")
    done

    # Fault handler contract cross-checks that belong to the WX layout.
    jq_true "fault gates vectors mismatch" "$FAULT" \
        '([.fault_handler_contract.gates[].vector] | sort) == [6,8,11,13,14] and ([.fault_handler_contract.gates[].ist] | all(. == 1))'
    jq_true "fault contract stack/guard mismatch" "$FAULT" \
        '.fault_handler_contract.exception_stack_range == ["0x2010000","0x2014000"] and .fault_handler_contract.exception_guard == ["0x200f000","0x2010000"] and .fault_handler_contract.normal_guard == ["0x2000000","0x2001000"]'
    local wx_top fault_top
    wx_top="$(jq -r '.stack_layout[] | select(.name == "exc_stack") | .ist_top' "$WX")"
    fault_top="$(jq -r '.fault_handler_contract.exception_stack_top' "$FAULT")"
    [ "$wx_top" = "$fault_top" ] || fail "fault exception_stack_top differs from WX exc_stack ist_top"
}

check_fault() {
    local id val ex detection probe cid eid cexit action ecr2 seen
    local -A fault_exit=() seen_values=() control_ids=()
    jq_true "fault success ABI mismatch" "$FAULT" '.success_value == 48 and .success_exit == 97 and .success_exit == ((.success_value * 2) + 1)'
    jq_true "PF check order does not start with P=0" "$FAULT" '.fault_handler_contract.pf_check_order[0] | startswith("P=0")'
    jq_true "PF check order missing I/D" "$FAULT" '[.fault_handler_contract.pf_check_order[] | contains("I/D")] | any'
    jq_true "PF check order missing W/R" "$FAULT" '[.fault_handler_contract.pf_check_order[] | contains("W/R")] | any'
    jq_true "PF check order missing RSVD" "$FAULT" '[.fault_handler_contract.pf_check_order[] | contains("RSVD")] | any'
    jq_true "PF check order missing other" "$FAULT" '[.fault_handler_contract.pf_check_order[] | contains("other")] | any'
    jq_true "fault contract cr2 guard pages mismatch" "$FAULT" '.fault_handler_contract.cr2_guard_pages == ["0x2000","0x200f"]'
    jq_true "fault contract guard width mismatch" "$FAULT" '.fault_handler_contract.guard_compare_width_bits == 64'
    jq_true "fault reserved fixture mismatch" "$FAULT" \
        '.fault_handler_contract.reserved_fixture.pte_reserved_bit == 40 and (.fault_handler_contract.reserved_fixture.note | contains("P=0"))'

    while IFS=$'\t' read -r id val ex detection probe; do
        [ -n "$id" ] || continue
        (( val >= 0 && val <= 255 )) || fail "fault $id invalid debug value $val"
        (( ex == (((val << 1) | 1) & 0xff) )) || fail "fault $id exit $ex != debug value formula"
        fault_exit[$id]=$ex
        case "$id" in
            PF-*|NP|GP|DF)
                if [ -n "${seen_values[$val]+set}" ]; then
                    fail "duplicate fault debug value $val: ${seen_values[$val]} and $id"
                fi
                seen_values[$val]=$id
                ;;
        esac
        case "$id" in
            UD-OVERFLOW) [ "$ex" -eq 3 ] || fail "UD-OVERFLOW exit != 3" ;;
            UD-UNEXPECTED) [ "$ex" -eq 255 ] && [ "$val" -eq 127 ] || fail "UD-UNEXPECTED mismatch" ;;
            PF-RSVD)
                case "$detection" in "RSVD=1"*) ;; *) fail "PF-RSVD detection lacks RSVD=1" ;; esac
                case "$probe" in *"bit 40"*) ;; *) fail "PF-RSVD probe lacks bit 40" ;; esac
                ;;
            GP)
                case "$probe" in *"out-of-limit"*) ;; *) fail "GP probe lacks out-of-limit" ;; esac
                case "$detection" in *"out-of-limit"*) ;; *) fail "GP detection lacks out-of-limit" ;; esac
                case "${probe,,}" in *null*) fail "GP probe unexpectedly mentions null" ;; esac
                ;;
            NP)
                case "$probe" in *absent*) ;; *) fail "NP probe lacks absent gate" ;; esac
                case "$probe" in *0x81*) ;; *) fail "NP probe lacks 0x81" ;; esac
                ;;
            DF)
                case "$probe" in *"IDT[11]"*"#NP"*"#DF"*) ;; *) fail "DF probe mismatch" ;; esac
                ;;
        esac
        if [ "$id" != "UD-OVERFLOW" ]; then
            case "$ex" in
                1|3|83|85|124) fail "fault $id exit $ex collides with reserved control exit" ;;
            esac
        fi
    done < <(jq -r '.faults[] | [.id, (.value|tostring), (.exit|tostring), .detection, .probe] | @tsv' "$FAULT")

    [ "${seen_values[64]:-}" = "PF-NOTPRESENT" ] || fail "PF debug value 0x40 mapping mismatch"
    [ "${seen_values[65]:-}" = "PF-WRITE" ] || fail "PF debug value 0x41 mapping mismatch"
    [ "${seen_values[66]:-}" = "PF-EXEC" ] || fail "PF debug value 0x42 mapping mismatch"
    [ "${seen_values[67]:-}" = "PF-GUARD-READ" ] || fail "PF debug value 0x43 mapping mismatch"
    [ "${seen_values[68]:-}" = "PF-RSVD" ] || fail "PF debug value 0x44 mapping mismatch"
    [ "${seen_values[69]:-}" = "PF-PROT-OTHER" ] || fail "PF debug value 0x45 mapping mismatch"
    [ "${seen_values[70]:-}" = "NP" ] || fail "NP debug value 0x46 mapping mismatch"
    [ "${seen_values[72]:-}" = "GP" ] || fail "GP debug value 0x48 mapping mismatch"
    [ "${seen_values[73]:-}" = "DF" ] || fail "DF debug value 0x49 mapping mismatch"

    while IFS=$'\t' read -r cid eid cexit action ecr2; do
        [ -n "$cid" ] || continue
        if [ -n "${control_ids[$cid]+set}" ]; then
            fail "duplicate qemu control id $cid"
        fi
        control_ids[$cid]=1
        if [ "$eid" = "success" ]; then
            [ "$cexit" -eq 97 ] || fail "qemu control $cid success exit != 97"
        else
            [ -n "${fault_exit[$eid]+set}" ] || fail "qemu control $cid unknown expected_id $eid"
            [ "$cexit" -eq "${fault_exit[$eid]}" ] || fail "qemu control $cid exit $cexit != fault $eid exit ${fault_exit[$eid]}"
        fi
        case "$cid" in
            FAULT-GP)
                case "$action" in *out-of-limit*) ;; *) fail "FAULT-GP action lacks out-of-limit" ;; esac
                case "$action" in *0x28*) ;; *) fail "FAULT-GP action lacks selector 0x28" ;; esac
                case "${action,,}" in *null*) fail "FAULT-GP action unexpectedly mentions null" ;; esac
                ;;
            FAULT-STACK-OVERFLOW)
                [ "$ecr2" = "0x2000fe8" ] || fail "FAULT-STACK-OVERFLOW expected_cr2 mismatch"
                case "$action" in *"0x2000fe8"*) ;; *) fail "FAULT-STACK-OVERFLOW action lacks CR2" ;; esac
                ;;
            FAULT-EXC-GUARD)
                [ "$ecr2" = "0x200f000" ] || fail "FAULT-EXC-GUARD expected_cr2 mismatch"
                ;;
            FAULT-RESERVED-PTE)
                [ "$ecr2" = "0x500000" ] || fail "FAULT-RESERVED-PTE expected_cr2 mismatch"
                case "$action" in *"bit 40"*) ;; *) fail "FAULT-RESERVED-PTE action lacks bit 40" ;; esac
                ;;
        esac
    done < <(jq -r '.qemu_controls[] | [.id, .expected_id, (.exit|tostring), .action, (.expected_cr2 // "")] | @tsv' "$FAULT")

    local required_ids=(
        WX-BOOT-WRITE WX-GDT-EXEC WX-IDT-WRITE WX-IDT-EXEC WX-PT-EXEC
        WX-LOW-WRITE WX-LOW-EXEC WX-RODATA-WRITE WX-RODATA-EXEC WX-TEXT-WRITE
        WX-STACK-WRITE WX-STACK-EXEC WX-HANDOFF-EXEC WX-BITMAP-EXEC
        WX-EXCSTACK-EXEC WX-HIGH-DATA-EXEC WX-PAYLOAD-HOLE-READ WX-GUARD-NORMAL-READ
        WX-GUARD-EXC-READ WX-ALLOWED-SMOKE FAULT-UD-OVERFLOW FAULT-PF-NOTPRESENT
        FAULT-PF-WRITE FAULT-PF-EXEC FAULT-STACK-OVERFLOW FAULT-EXC-GUARD
        FAULT-NP FAULT-GP FAULT-DF FAULT-RESERVED-PTE
    )
    for id in "${required_ids[@]}"; do
        [ -n "${control_ids[$id]+set}" ] || fail "missing required qemu control $id"
    done
}

u64_add_overflows() {
    local a b sum
    a="$(printf '%u' "$(( $1 ))")"
    b="$(printf '%u' "$(( $2 ))")"
    sum="$(printf '%s + %s\n' "$a" "$b" | bc 2>/dev/null)" || return 1
    [ "$(printf '%s > 18446744073709551615\n' "$sum" | bc 2>/dev/null)" = "1" ]
}

check_early() {
    local id exp_id exp_exit exp_accept flags info_addr cmdline bootloader mods_addr mods_count mmap_addr mmap_len
    local a b an bn p addr_hex bytes_hex hexlen i pages reserved_count sofar
    local -A present_pages=() strings_by_addr=() seen_ids=() values_seen=()
    local max_present_end

    jq_true "early values mismatch" "$EARLY" \
        '.values.SUCCESS.value == 48 and .values.SUCCESS.exit == 97'
    local reject_vals sorted_expected
    reject_vals="$(jq -r '.values | to_entries[] | select(.key != "SUCCESS") | .value.value' "$EARLY" | LC_ALL=C sort -n | tr '\n' ' ')"
    sorted_expected="$(seq 80 95 | tr '\n' ' ')"
    [ "$reject_vals" = "$sorted_expected" ] || fail "early reject value classes are not 0x50..0x5f"

    while IFS=$'\t' read -r id val ex; do
        [ -n "$id" ] || continue
        (( ex == (((val << 1) | 1) & 0xff) )) || fail "early value $id exit formula mismatch"
        if [ "$id" != "SUCCESS" ]; then
            case "$ex" in
                1|3|83|85|97|124|129|131|133|135|137|139|145|147|255)
                    fail "early value $id exit $ex collides with reserved exit" ;;
            esac
        fi
    done < <(jq -r '.values | to_entries[] | [.key, (.value.value|tostring), (.value.exit|tostring)] | @tsv' "$EARLY")

    jq_true "early cases count mismatch" "$EARLY" '.cases | length == 15'

    while IFS=$'\t' read -r id exp_id exp_exit exp_accept flags info_addr cmdline bootloader mods_addr mods_count mmap_addr mmap_len; do
        [ -n "$id" ] || continue
        if [ -n "${seen_ids[$id]+set}" ]; then fail "duplicate early case id $id"; fi
        seen_ids[$id]=1
        local ve
        ve="$(jq -r --arg k "$exp_id" '.values[$k].exit // empty' "$EARLY")"
        [ -n "$ve" ] || fail "early case $id expected id $exp_id not in values"
        [ "$ve" -eq "$exp_exit" ] || fail "early case $id expected exit $exp_exit != values[$exp_id] exit $ve"
        if [ "$exp_id" = "SUCCESS" ]; then
            [ "$exp_accept" = "true" ] && [ "$exp_exit" -eq 97 ] || fail "early case $id SUCCESS contract mismatch"
        else
            [ "$exp_accept" = "false" ] && [ "$exp_exit" -ge 161 ] || fail "early case $id reject contract mismatch"
        fi

        unset present_pages strings_by_addr
        declare -A present_pages=()
        declare -A strings_by_addr=()
        max_present_end=0
        while IFS=$'\t' read -r a b; do
            [ -n "$a" ] || continue
            an=$((a)); bn=$((b))
            (( an >= 0 && an < bn && bn <= 0x40000000 && an % 4096 == 0 && bn % 4096 == 0 )) \
                || fail "early case $id invalid present range $a..$b"
            for ((p = an; p < bn; p += 4096)); do
                [ -z "${present_pages[$p]+set}" ] || fail "early case $id overlapping present ranges at $(printf '0x%x' "$p")"
                present_pages[$p]=1
            done
            (( bn > max_present_end )) && max_present_end=$bn
        done < <(jq -r --arg k "$id" '.cases[] | select(.id == $k) | .present_ranges[] | @tsv' "$EARLY")

        while IFS=$'\t' read -r addr_hex bytes_hex; do
            [ -n "$addr_hex" ] || continue
            an=$((addr_hex)); hexlen=${#bytes_hex}
            (( hexlen % 2 == 0 )) || fail "early case $id invalid string bytes_hex"
            strings_by_addr[$an]=$bytes_hex
            for ((i = 0; i < hexlen / 2; i++)); do
                p=$(( (an + i) & ~4095 ))
                [ -n "${present_pages[$p]+set}" ] || fail "early case $id string byte at $(printf '0x%x' $((an + i))) page absent"
            done
        done < <(jq -r --arg k "$id" '.cases[] | select(.id == $k) | (.strings // [])[] | [.addr, .bytes_hex] | @tsv' "$EARLY")

        local flags_n info_n cmd_n bl_n map_n
        flags_n=$((flags)); info_n=$((info_addr)); cmd_n=$((cmdline)); bl_n=$((bootloader))
        map_n=$((mmap_addr))
        (( info_n > 0 && info_n < 0x40000000 )) || fail "early case $id info addr out of range"
        if [ "$id" != "missing_mmap_flag" ]; then
            (( (flags_n & 0x40) != 0 )) || fail "early case $id missing mmap flag"
        fi
        if (( (flags_n & 0x04) != 0 )); then
            [ "$cmd_n" -ne 0 ] || fail "early case $id cmdline zero despite flag"
            [ -n "${strings_by_addr[$cmd_n]+set}" ] || fail "early case $id cmdline string absent"
            if [ "$id" != "cstring_no_nul_unmapped" ]; then
                case "${strings_by_addr[$cmd_n]}" in *00) ;; *) fail "early case $id cmdline string not NUL-terminated" ;; esac
            fi
        else
            [ -z "${strings_by_addr[$cmd_n]+set}" ] || fail "early case $id cmdline string present without flag"
            [ "$cmd_n" -eq 0 ] || [ "$id" != "missing_mmap_flag" ] || fail "early case $id cmdline without flag"
        fi
        if (( (flags_n & 0x200) != 0 )); then
            [ "$bl_n" -ne 0 ] || fail "early case $id bootloader zero despite flag"
            [ -n "${strings_by_addr[$bl_n]+set}" ] || fail "early case $id bootloader string absent"
            case "${strings_by_addr[$bl_n]}" in *00) ;; *) fail "early case $id bootloader string not NUL-terminated" ;; esac
        else
            [ -z "${strings_by_addr[$bl_n]+set}" ] || fail "early case $id bootloader string present without flag"
        fi

        local mod_count
        mod_count="$(jq -r --arg k "$id" '.cases[] | select(.id == $k) | (.module_entries // []) | length' "$EARLY")"
        if (( (flags_n & 0x08) != 0 )); then
            [ "$mods_count" -eq "$mod_count" ] && [ "$mod_count" -gt 0 ] || fail "early case $id modules count/flag mismatch"
            while IFS=$'\t' read -r a b addr_hex bytes_hex; do
                [ -n "$bytes_hex" ] || continue
                an=$((addr_hex)); p=$((an & ~4095))
                [ -n "${present_pages[$p]+set}" ] || fail "early case $id module cmd page absent"
            done < <(jq -r --arg k "$id" '.cases[] | select(.id == $k) | (.module_entries // [])[] | [.start, .end, .cmd, (.cmd_bytes_hex // "")] | @tsv' "$EARLY")
        else
            [ "$mod_count" -eq 0 ] && [ "$mods_count" -eq 0 ] || fail "early case $id modules present without flag"
        fi

        reserved_count=0
        while IFS= read -r range; do
            [ -n "$range" ] || continue
            a="${range%..*}"; b="${range#*..}"
            an=$((a)); bn=$((b))
            (( an < bn && an % 4096 == 0 && bn % 4096 == 0 )) || fail "early case $id invalid reserved range $range"
            for ((p = an; p < bn; p += 4096)); do
                [ -n "${present_pages[$p]+set}" ] || fail "early case $id reserved page $(printf '0x%x' "$p") not present"
                reserved_count=$((reserved_count + 1))
            done
        done < <(jq -r --arg k "$id" '.cases[] | select(.id == $k) | (.expected.reserved_pages // [])[]' "$EARLY")

        while IFS= read -r range; do
            [ -n "$range" ] || continue
            a="${range%..*}"; b="${range#*..}"
            an=$((a)); bn=$((b))
            (( an < bn && an % 4096 == 0 && bn % 4096 == 0 )) || fail "early case $id invalid outside_window range $range"
            for ((p = an; p < bn; p += 4096)); do
                [ -n "${present_pages[$p]+set}" ] || fail "early case $id outside_window page $(printf '0x%x' "$p") not present"
                (( p >= 0x8000000 )) || fail "early case $id outside_window page $(printf '0x%x' "$p") inside window"
            done
        done < <(jq -r --arg k "$id" '.cases[] | select(.id == $k) | (.expected.outside_window_pages // [])[]' "$EARLY")

        case "$id" in
            valid_minimal)
                (( (flags_n & 0x04) != 0 && (flags_n & 0x200) != 0 )) || fail "valid_minimal flags mismatch"
                jq_true "valid_minimal reserved pages mismatch" "$EARLY" \
                    '.cases[] | select(.id == "valid_minimal") | .expected.reserved_pages == ["0x2100000..0x2101000","0x2101000..0x2102000","0x2102000..0x2103000"]'
                ;;
            info_crosses_absent)
                (( info_n + 116 > 0x2101000 )) && [ "$max_present_end" -eq $((0x2101000)) ] \
                    && [ "$exp_id" = "EARLY_INFO_UNMAPPED" ] || fail "info_crosses_absent contract mismatch"
                ;;
            mmap_crosses_absent)
                (( map_n + mmap_len > 0x2102000 )) && [ "$max_present_end" -eq $((0x2102000)) ] \
                    && [ "$exp_id" = "EARLY_MMAP_UNMAPPED" ] || fail "mmap_crosses_absent contract mismatch"
                ;;
            mmap_limit_end)
                (( map_n + mmap_len > 0x40000000 )) && [ "$exp_id" = "EARLY_MMAP_LIMIT" ] \
                    || fail "mmap_limit_end contract mismatch"
                ;;
            mmap_malformed_entry)
                local first_size
                first_size="$(jq -r '.cases[] | select(.id == "mmap_malformed_entry") | .mmap.entries[0].size' "$EARLY")"
                [ "$first_size" -lt 20 ] && [ "$exp_id" = "EARLY_MAP_MALFORMED" ] \
                    || fail "mmap_malformed_entry contract mismatch"
                ;;
            mmap_range_overflow)
                local obase olen
                obase="$(jq -r '.cases[] | select(.id == "mmap_range_overflow") | .mmap.entries[0].base' "$EARLY")"
                olen="$(jq -r '.cases[] | select(.id == "mmap_range_overflow") | .mmap.entries[0].length' "$EARLY")"
                u64_add_overflows "$obase" "$olen" && [ "$exp_id" = "EARLY_MAP_OVERFLOW" ] \
                    || fail "mmap_range_overflow contract mismatch"
                ;;
            zero_free_frames)
                jq_true "zero_free_frames contract mismatch" "$EARLY" \
                    '.cases[] | select(.id == "zero_free_frames") | ([.mmap.entries[].kind] | all(. != 1)) and .expected.id == "EARLY_NO_FREE_FRAMES"'
                ;;
            cstring_cross_page)
                jq_true "cstring_cross_page contract mismatch" "$EARLY" \
                    '.cases[] | select(.id == "cstring_cross_page") | .info.cmdline == "0x2102ff8" and .strings[0].addr == "0x2102ff8" and (.strings[0].bytes_hex | endswith("00")) and ((.strings[0].bytes_hex | length) > 16) and .expected.accept == true and (.expected.reserved_pages | length) == 4'
                [ -n "${present_pages[$((0x2102000))]+set}" ] && [ -n "${present_pages[$((0x2103000))]+set}" ] \
                    || fail "cstring_cross_page present pages mismatch"
                ;;
            cstring_no_nul_unmapped)
                jq_true "cstring_no_nul_unmapped contract mismatch" "$EARLY" \
                    '.cases[] | select(.id == "cstring_no_nul_unmapped") | .strings[0].addr == "0x2103ff0" and ((.strings[0].bytes_hex | contains("00")) | not) and ((.strings[0].bytes_hex | length) == 32) and .expected.id == "EARLY_STRING_UNMAPPED"'
                [ "$max_present_end" -eq $((0x2104000)) ] || fail "cstring_no_nul_unmapped present end mismatch"
                ;;
            modules_cross_page)
                (( (flags_n & 0x24c) == 0x24c )) && [ "$mods_count" -eq 2 ] && [ "$((mods_addr))" -eq $((0x2104ff0)) ] \
                    || fail "modules_cross_page flags/mods mismatch"
                (( 0x2104ff0 + 32 > 0x2105000 )) || fail "modules_cross_page descriptor span mismatch"
                jq_true "modules_cross_page reserved pages mismatch" "$EARLY" \
                    '.cases[] | select(.id == "modules_cross_page") | .expected.reserved_pages == ["0x2100000..0x2101000","0x2101000..0x2102000","0x2102000..0x2103000","0x2104000..0x2105000","0x2105000..0x2106000","0x2106000..0x2107000","0x2107000..0x2108000"]'
                for p in $((0x2104000)) $((0x2105000)) $((0x2106000)) $((0x2107000)); do
                    [ -n "${present_pages[$p]+set}" ] || fail "modules_cross_page present page $(printf '0x%x' "$p") absent"
                done
                ;;
            module_bad_range)
                local mstart mend
                (( (flags_n & 0x08) != 0 && mods_count == 1 )) || fail "module_bad_range flags/count mismatch"
                mstart="$(jq -r '.cases[] | select(.id == "module_bad_range") | .module_entries[0].start' "$EARLY")"
                mend="$(jq -r '.cases[] | select(.id == "module_bad_range") | .module_entries[0].end' "$EARLY")"
                (( mend < mstart )) && [ "$exp_id" = "EARLY_MODULE_RANGE" ] \
                    && [ -n "${present_pages[$((0x2106000))]+set}" ] && [ -n "${present_pages[$((0x2104000))]+set}" ] \
                    || fail "module_bad_range contract mismatch"
                ;;
            non_type1_hole)
                local free_hex gap_hex hole_hex ur_l ur_h
                jq_true "non_type1_hole map entries mismatch" "$EARLY" \
                    '.cases[] | select(.id == "non_type1_hole") | (.mmap.entries | any(.kind == 1 and .base == "0x100000" and .length == "0x400000")) and (.mmap.entries | any(.kind == 2 and .base == "0x180000" and .length == "0x100000")) and .expected.accept == true and .expected.expected_unavailable_range == ["0x180000","0x280000"]'
                free_hex="$(jq -r '.cases[] | select(.id == "non_type1_hole") | .expected.expected_free_frame' "$EARLY")"
                gap_hex="$(jq -r '.cases[] | select(.id == "non_type1_hole") | .expected.expected_gap_frame' "$EARLY")"
                hole_hex="$(jq -r '.cases[] | select(.id == "non_type1_hole") | .expected.expected_hole_frame' "$EARLY")"
                ur_l="$(jq -r '.cases[] | select(.id == "non_type1_hole") | .expected.expected_unavailable_range[0]' "$EARLY")"
                ur_h="$(jq -r '.cases[] | select(.id == "non_type1_hole") | .expected.expected_unavailable_range[1]' "$EARLY")"
                an=$((ur_l)); bn=$((ur_h)); p=$((free_hex)); a=$((hole_hex)); b=$((gap_hex))
                (( p < an || p >= bn )) && (( a >= an && a < bn )) && (( b < 0x100000 || b >= 0x500000 )) \
                    || fail "non_type1_hole frame semantics mismatch"
                ;;
            partial_edges)
                local pbase plen first_abs end_abs
                jq_true "partial_edges contract mismatch" "$EARLY" \
                    '.cases[] | select(.id == "partial_edges") | .expected.frame_states == {"0x3000000":"unavailable","0x3001000":"free","0x3002000":"unavailable"} and .expected.accept == true'
                pbase="$(jq -r '.cases[] | select(.id == "partial_edges") | .mmap.entries[0].base' "$EARLY")"
                plen="$(jq -r '.cases[] | select(.id == "partial_edges") | .mmap.entries[0].length' "$EARLY")"
                an=$((pbase)); bn=$((plen))
                first_abs=$(( an / 4096 + (an % 4096 ? 1 : 0) ))
                end_abs=$(( (an + bn) / 4096 ))
                [ $(( end_abs - first_abs )) -eq 1 ] && [ $(( first_abs * 4096 )) -eq $((0x3001000)) ] \
                    || fail "partial_edges free frame math mismatch"
                ;;
            info_above_window_but_mapped)
                jq_true "info_above_window_but_mapped contract mismatch" "$EARLY" \
                    '.cases[] | select(.id == "info_above_window_but_mapped") | .qemu_fixture == false and .expected.accept == true and .expected.reserved_pages == ["0x2101000..0x2102000"] and .expected.outside_window_pages == ["0x30000000..0x30001000"] and ((.strings // []) | length) == 0'
                [ "$cmd_n" -eq 0 ] && [ "$bl_n" -eq 0 ] \
                    && (( info_n >= 0x8000000 )) \
                    && [ -n "${present_pages[$((0x30000000))]+set}" ] \
                    && [ -n "${present_pages[$((0x2101000))]+set}" ] \
                    || fail "info_above_window_but_mapped pages mismatch"
                ;;
        esac
    done < <(jq -r '.cases[] | [.id, .expected.id, (.expected.exit|tostring), (.expected.accept|tostring), .info.flags, .info.addr, (.info.cmdline|tostring), (.info.bootloader|tostring), (.info.mods_addr|tostring), (.info.mods_count|tostring), .mmap.addr, (.mmap.length|tostring)] | @tsv' "$EARLY")

    [ "${#seen_ids[@]}" -eq 15 ] || fail "early unique case count != 15"
}

check_docs() {
    local docs
    if [ -d "$BR/specs" ]; then
        docs="$BR/specs"
    elif [ -d "$BR/../hardening-specs" ]; then
        docs="$BR/../hardening-specs"
    else
        fail "specs directory not found"
    fi
    local name s
    for name in 01-full-wx-page-permissions.md 02-exception-stack-safe-faults.md 03-early-map-validation.md 04-qemu-controls.md; do
        [ -r "$docs/$name" ] || fail "missing hardening spec $name"
        s="$(cat "$docs/$name")"
        [ "${#s}" -gt 1000 ] || fail "hardening spec $name too short"
        case "$s" in *fixture*) ;; *) fail "hardening spec $name lacks fixture prose" ;; esac
    done
    grep -q 'WX-BOOT-WRITE' "$docs/04-qemu-controls.md" || fail "spec 04 missing WX-BOOT-WRITE"
    grep -q '#NP' "$docs/02-exception-stack-safe-faults.md" || fail "spec 02 missing #NP"
    grep -q '0x2013ff0' "$docs/02-exception-stack-safe-faults.md" || fail "spec 02 missing 0x2013ff0"
    grep -q '0x2100000' "$docs/03-early-map-validation.md" || fail "spec 03 missing 0x2100000"
    grep -q 'out-of-limit' "$docs/02-exception-stack-safe-faults.md" || fail "spec 02 missing out-of-limit"
    grep -q 'out-of-limit' "$docs/04-qemu-controls.md" || fail "spec 04 missing out-of-limit"
    grep -q '0x2000fe8' "$docs/02-exception-stack-safe-faults.md" || fail "spec 02 missing 0x2000fe8"
    grep -q '0x2000fe8' "$docs/04-qemu-controls.md" || fail "spec 04 missing 0x2000fe8"
    grep -q 'P=0' "$docs/02-exception-stack-safe-faults.md" || fail "spec 02 missing P=0"
    grep -q '64-bit' "$docs/02-exception-stack-safe-faults.md" || fail "spec 02 missing 64-bit"
    grep -q '0x30000000' "$docs/03-early-map-validation.md" || fail "spec 03 missing 0x30000000"
    grep -q '0x3000800' "$docs/03-early-map-validation.md" || fail "spec 03 missing 0x3000800"
    if [ -r "$BR/../README.md" ]; then
        grep -q 'validate_fixtures.sh' "$BR/../README.md" || fail "boot/README.md does not reference validate_fixtures.sh"
    fi
}

check_synthetic_payload
check_wx
check_fault
check_early
check_docs

sha="$(jq -r '.fixture_sha256' "$WX")"
wx_entries="$(jq '[.selected_entries[] | length] | add' "$WX")"
fault_controls="$(jq '.qemu_controls | length' "$FAULT")"
early_cases="$(jq '.cases | length' "$EARLY")"
early_values="$(jq '.values | length' "$EARLY")"
echo "fixtures_static_ok: synthetic_payload_sha256=$sha"
echo "wx_entries=$wx_entries fault_controls=$fault_controls early_cases=$early_cases early_values=$early_values"
