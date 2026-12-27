#!/bin/bash
# Reproducible freestanding boot milestone verification (v3 candidate).
# v2 artifacts/pins/evidence remain preserved unchanged at boot/out and expected-sha256sums.
#
# Provisions the patched freestanding Blood compiler + matching sealed std-store from the
# pinned source tarball and toolchain/patches/blood-freestanding.patch, then builds the Blood
# payloads and host emitter, runs QEMU positive/memory/trap/negative controls, hardens emitter
# negative controls, compares pinned hashes, and publishes boot/out/v3/ artifacts.
set -u

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-script}"
bloodos_checkout_root() {
    local d best="" p
    d="$(CDPATH= cd -- "$1" && pwd -P)" || return 1
    p="$d"
    while [ -n "$p" ] && [ "$p" != "/" ]; do
        if [ -d "$p/.bloodos" ]; then best="$p"; fi
        p="$(dirname -- "$p")"
    done
    [ -n "$best" ] || return 1
    printf '%s\n' "$best"
}
BLOODOS_CHECKOUT_ROOT="$(bloodos_checkout_root "$(dirname -- "${BASH_SOURCE[0]:-$0}")")" || {
    echo "$BLOODOS_LABEL: cannot locate checkout .bloodos root" >&2
    exit 2
}
bloodos_validate_workspace_root() {
    local cand="$1" root="$2"
    case "$cand" in /*) ;; *) return 1;; esac
    case "/$cand/" in *"/../"*|*"/./"*) return 1;; esac
    [ -d "$cand" ] && [ ! -L "$cand" ] || return 1
    [ "$(realpath -e -- "$cand")" = "$cand" ] || return 1
    [ -n "$root" ] || return 1
    if [ "$cand" = "$root" ]; then return 0; fi
    case "$cand" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_workspace() {
    local cand="$1" root="$2"
    if ! bloodos_validate_workspace_root "$cand" "$root"; then
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT (must be checkout root or isolated checkout under .bloodos, not private/symlink/traversal): $cand" >&2
        exit 2
    fi
    printf '%s\n' "$cand"
}
bloodos_norm_path() {
    local val="$1" root="$2" path rp
    [ -n "$val" ] || return 1
    case "$val" in
        /*) path="$val" ;;
        *) case "/$val/" in *"/../"*|*"/./"*) return 1;; esac; path="$root/$val" ;;
    esac
    case "/$path/" in *"/../"*|*"/./"*) return 1;; esac
    rp="$(realpath -m -- "$path")" || return 1
    [ "$rp" = "$path" ] || return 1
    case "$rp" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) printf '%s\n' "$rp"; return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_path "$val" "$root")"; then
        echo "$BLOODOS_LABEL: invalid $name (must be inside checkout .bloodos tree, not private/symlink/traversal/external): $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "boot/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "boot/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "boot/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
QEMU="${QEMU:-qemu-system-x86_64}"
WORK="$(bloodos_resolve_override BLOODOS_BOOT_WORK "${BLOODOS_BOOT_WORK:-$TMP_BASE/boot-test-$$}" "$BLOODOS_CHECKOUT_ROOT")"
OUT="$ROOT/boot/out/v3"
EXPECTED_HASHES="$ROOT/boot/expected-sha256sums.v3"
MEMORY_COMPONENT="$ROOT/components/memory/memory.blood"
EXPECTED_MEMORY_SHA="8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125"
# Direct invocation must run under the user-wide heavy-job gate. When already inside the
# verified transient scope (runner set serial env and cgroup limits), continue without
# nesting a second gate call. The coordination heavy_job.py gate is external/Python-owned
# and is the sole Python entry invoked by this shell-native test script.
heavy_gate_verified() {
    [ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || return 1
    [ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || return 1
    local uid rel cg base
    uid="$(id -u)"
    rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
    [ -n "$rel" ] || return 1
    base="${rel##*/}"
    [ "$base" = "bloodos-heavy-${uid}.scope" ] || return 1
    cg="/sys/fs/cgroup/${rel#/}"
    [ -d "$cg" ] || return 1
    [ "$(cat "$cg/memory.max" 2>/dev/null)" = "4294967296" ] || return 1
    [ "$(cat "$cg/memory.high" 2>/dev/null)" = "3221225472" ] || return 1
    [ "$(cat "$cg/memory.swap.max" 2>/dev/null)" = "0" ] || return 1
    [ "$(cat "$cg/pids.max" 2>/dev/null)" = "256" ] || return 1
    return 0
}
if ! heavy_gate_verified; then
    HEAVY_GATE="$ROOT/coordination/scripts/heavy_job.py"
    if [ ! -f "$HEAVY_GATE" ]; then
        echo "boot/test: missing heavy-job gate at $HEAVY_GATE; refusing direct heavy run" >&2
        exit 2
    fi
    exec python3 -B "$HEAVY_GATE" run -- "$ROOT/boot/test.sh" "$@"
fi

S="$WORK/run-$$"
STAGE=""
mkdir -p "$S/cache" "$S/tmp" "$OUT"
chmod 700 "$S/cache" "$S/tmp"
[ "$(CDPATH= cd -- "$S" && pwd -P)" = "$S" ] || { echo "boot/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$S/tmp" TMP="$S/tmp" TEMP="$S/tmp"
cleanup() {
    if [ -n "${STAGE:-}" ]; then
        rm -rf "$STAGE"
    fi
    if [ "${BLOODOS_BOOT_KEEP_WORK:-0}" = "1" ]; then
        echo "boot/test: kept scratch at $S" >&2
    else
        rm -rf "$S"
        rmdir "$WORK" 2>/dev/null || true
    fi
}
trap cleanup EXIT
unset BLOOD_CACHE_DIR
export XDG_CACHE_HOME="$S/cache"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

expect_eq() {
    label="$1"; got="$2"; want="$3"
    if [ "$got" = "$want" ]; then ok "$label (exit $got)"; else bad "$label (got $got, want $want)"; fi
}

expect_status() {
    label="$1"; got="$2"; want="$3"
    if [ "$got" = "exit:$want" ]; then
        ok "$label (exit $want)"
    else
        bad "$label (status $got, want exit:$want)"
    fi
}

LE_VAL=0
read_le_file() {
    local file="$1" off="$2" n="$3" h rev="" j
    h="$(xxd -p -s "$off" -l "$n" "$file" | tr -d '\n')"
    if [ "${#h}" -ne $((n * 2)) ]; then
        echo "boot/test: short read $file@$off ($n bytes)" >&2
        return 1
    fi
    for ((j = n - 1; j >= 0; j--)); do
        rev+="${h:$((j * 2)):2}"
    done
    LE_VAL=$((0x$rev))
}

patch_file_hex() {
    local file="$1" off="$2" hex="$3"
    printf '%s' "$hex" | xxd -r -p | dd of="$file" bs=1 seek="$off" conv=notrunc 2>/dev/null
}

file_hex_has_seq() {
    local file="$1" off="$2" count="$3" seq="$4"
    xxd -p -s "$off" -l "$count" "$file" | tr -d '\n' | sed 's/../& /g; s/^/ /' \
        | grep -Fq " $seq "
}

check_guest_payload() {
    local path="$1" want_trap="$2" phoff phent phnum i base
    local p_type p_flags p_off p_fs
    [ "$(xxd -p -s 0 -l 6 "$path" | tr -d '\n')" = "7f454c460201" ] || {
        echo "guest payload $path is not ELF64 little-endian" >&2
        return 1
    }
    read_le_file "$path" 16 2 || return 1
    [ "$LE_VAL" -eq 2 ] || { echo "guest payload $path is not ET_EXEC" >&2; return 1; }
    read_le_file "$path" 32 8 || return 1; phoff=$LE_VAL
    read_le_file "$path" 54 2 || return 1; phent=$LE_VAL
    read_le_file "$path" 56 2 || return 1; phnum=$LE_VAL
    for ((i = 0; i < phnum; i++)); do
        base=$((phoff + i * phent))
        read_le_file "$path" "$base" 4 || return 1; p_type=$LE_VAL
        [ "$p_type" -eq 1 ] || continue
        read_le_file "$path" $((base + 4)) 4 || return 1; p_flags=$LE_VAL
        read_le_file "$path" $((base + 8)) 8 || return 1; p_off=$LE_VAL
        read_le_file "$path" $((base + 32)) 8 || return 1; p_fs=$LE_VAL
        if ((p_flags & 1)); then
            if file_hex_has_seq "$path" "$p_off" "$p_fs" "0f 05"; then
                echo "Linux syscall opcode in executable segment of $path" >&2
                return 1
            fi
        fi
    done
    if [ "$want_trap" = "1" ]; then
        if ! file_hex_has_seq "$path" 0 "$(stat -c %s "$path")" "bf 01 00 00 00 0f 0b"; then
            echo "missing freestanding integer_overflow trap stub in $path" >&2
            return 1
        fi
    fi
    return 0
}

run_qemu() {
    image="$1"; shift
    "$ROOT/boot/tests/hardening/qemu_status.sh" 8 - "$QEMU" "$@" \
        -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot
}

run_qemu_mem() {
    image="$1"; mem="$2"
    "$ROOT/boot/tests/hardening/qemu_status.sh" 8 - "$QEMU" -m "$mem" \
        -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot
}

# Host-process controls use raw statuses where a signal is reported as a negative
# status (never aliased to a QEMU/isa-debug-exit 0..255 exit code).
run_host_status() {
    local st
    st="$("$ROOT/boot/tests/hardening/qemu_status.sh" 8 - "$1")" || return 1
    case "$st" in
        timeout) printf '124\n' ;;
        signal:*) printf -- '-%s\n' "${st#signal:}" ;;
        exit:*) printf '%s\n' "${st#exit:}" ;;
        *) return 1 ;;
    esac
}

if [ ! -x "$QEMU" ] && ! command -v "$QEMU" >/dev/null 2>&1; then
    echo "boot/test: missing QEMU at $QEMU" >&2
    exit 2
fi

# 1. Pin the QEMU loader/emulator version used by the evidence.
qver="$("$QEMU" --version | head -n 1)"
case "$qver" in
    "QEMU emulator version 10.2.1"*) ok "QEMU version pinned ($qver)" ;;
    *) bad "QEMU version is not the pinned 10.2.1 (got: $qver)" ;;
esac

# 2. Provision the patched freestanding direct-x64 compiler and matching sealed std-store.
if ! PROV="$( "$ROOT/toolchain/scripts/provision_patched_toolchain.sh" 2>"$S/provision.err" )"; then
    bad "provision patched freestanding toolchain"
    cat "$S/provision.err" >&2
    printf 'boot/test: %d passed, %d failed\n' "$pass" "$fail"
    exit 2
fi
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
if [ -x "$PATCHED_BLOOD" ] && [ -r "$PATCHED_STD_STORE/sysroot.k2" ]; then
    ok "provisioned patched freestanding compiler and std-store"
else
    bad "provisioned compiler/std-store paths are invalid"
    printf 'boot/test: %d passed, %d failed\n' "$pass" "$fail"
    exit 2
fi
export BLOOD_STD_STORE="$PATCHED_STD_STORE"

# 2b. Validate independent-of-live-inputs hardening fixtures statically.
if "$ROOT/boot/hardening-fixtures/validate_fixtures.sh" >"$S/fixtures.log" 2>&1; then
    ok "hardening fixtures static validation (WX/fault/early-map fixture contract)"
else
    bad "hardening fixtures static validation"
    cat "$S/fixtures.log" >&2
fi
echo "NOTE boot/test: offline synthetic early-map reference model retired with Python removal; static early-map fixture contract checked above; guest QEMU early-map fixtures remain deferred"
if "$ROOT/boot/tests/hardening/qemu_status_regression.sh" >"$S/qemu-status-regression.log" 2>&1; then
    ok "QEMU subprocess status regression (exit/signal/timeout distinct)"
else
    bad "QEMU subprocess status regression"
    cat "$S/qemu-status-regression.log" >&2
fi

# 3. The guest memory copy must exist, match the pinned hash, and be byte-identical to
# the required components/memory source mirror.
if [ -r "$ROOT/boot/kernel/memory.blood" ]; then
    mem_sha="$(sha256sum "$ROOT/boot/kernel/memory.blood" | awk '{print $1}')"
else
    mem_sha="missing"
fi
expect_eq "guest memory.blood matches pinned component source" "$mem_sha" "$EXPECTED_MEMORY_SHA"
if [ ! -r "$MEMORY_COMPONENT" ]; then
    bad "components/memory/memory.blood is missing (required mirror source)"
elif cmp -s "$MEMORY_COMPONENT" "$ROOT/boot/kernel/memory.blood"; then
    ok "guest memory.blood is byte-identical to components/memory/memory.blood"
else
    bad "guest memory.blood differs from components/memory/memory.blood"
fi

# 4. Cheapest-first Blood checks.
if ( cd "$ROOT/boot/kernel" && "$PATCHED_BLOOD" check . >"$S/check-kernel.log" 2>&1 ); then ok "blood check boot/kernel"; else bad "blood check boot/kernel"; fi
if ( cd "$ROOT/boot/tests/negative" && "$PATCHED_BLOOD" check . >"$S/check-negative.log" 2>&1 ); then ok "blood check boot/tests/negative"; else bad "blood check boot/tests/negative"; fi
if ( cd "$ROOT/boot/tests/overflow" && "$PATCHED_BLOOD" check . >"$S/check-overflow.log" 2>&1 ); then ok "blood check boot/tests/overflow"; else bad "blood check boot/tests/overflow"; fi
if ( cd "$ROOT/toolchain/boot_emit" && "$PATCHED_BLOOD" check . >"$S/check-emit.log" 2>&1 ); then ok "blood check toolchain/boot_emit"; else bad "blood check toolchain/boot_emit"; fi

# 5. Build freestanding guest payloads and the host emitter.
if (
    cd "$ROOT/boot/kernel" &&
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
        "$PATCHED_BLOOD" build --dev boot.kernel.main -o "$S/kernel-payload.elf" >"$S/build-kernel.log" 2>&1
); then ok "build freestanding Blood kernel payload"; else bad "build freestanding Blood kernel payload"; fi
if (
    cd "$ROOT/boot/tests/negative" &&
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
        "$PATCHED_BLOOD" build --dev boot.negative.main -o "$S/negative-payload.elf" >"$S/build-negative.log" 2>&1
); then ok "build freestanding negative Blood payload"; else bad "build freestanding negative Blood payload"; fi
if (
    cd "$ROOT/boot/tests/overflow" &&
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
        "$PATCHED_BLOOD" build --dev boot.overflow.main -o "$S/overflow-payload.elf" >"$S/build-overflow.log" 2>&1
); then ok "build freestanding overflow Blood payload"; else bad "build freestanding overflow Blood payload"; fi
if (
    cd "$ROOT/toolchain/boot_emit" &&
    "$PATCHED_BLOOD" build --dev boot.emit.main -o "$S/boot-emit" >"$S/build-emit.log" 2>&1
); then ok "build Blood image emitter"; else bad "build Blood image emitter"; fi

# 6. Guest payload purity: ELF64 static, no Linux syscall opcodes, expected trap stub bytes.
if check_guest_payload "$S/kernel-payload.elf" 0 \
    && check_guest_payload "$S/negative-payload.elf" 0 \
    && check_guest_payload "$S/overflow-payload.elf" 1; then
    ok "guest payloads are ELF64 static with no syscall opcodes; overflow trap stub present"
else
    bad "guest payload purity/trap-stub check"
fi
if readelf -d "$S/kernel-payload.elf" 2>&1 | grep -qi 'no dynamic section'; then ok "guest payload has no dynamic section"; else bad "guest payload has dynamic section"; fi
if ! strings -a "$S/kernel-payload.elf" | grep -Eiq 'libc\.so|ld-linux|glibc'; then ok "guest payload has no foreign libc strings"; else bad "guest payload contains foreign libc strings"; fi

# 7. Host-process control (Linux standalone mode only, never published): compiled logic returns 41.
if (
    cd "$ROOT/boot/tests/negative" &&
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
        "$PATCHED_BLOOD" build --dev boot.negative.main -o "$S/negative-host.elf" >"$S/build-negative-host.log" 2>&1
); then
    got="$(run_host_status "$S/negative-host.elf")"
    expect_eq "host Linux standalone negative control return" "$got" 41
else
    bad "build host Linux standalone negative control"
fi

# 8. Emit the multiboot images deterministically.
emit_ok() { "$S/boot-emit" "$1" "$2" $3 >"$S/emit.stdout" 2>"$S/emit.stderr"; }
for spec in \
    "kernel-payload.elf boot-image.elf" \
    "negative-payload.elf negative-image.elf" \
    "overflow-payload.elf overflow-image.elf" \
    "kernel-payload.elf skip-image.elf --skip-call" \
    "kernel-payload.elf hang-image.elf --hang"; do
    set -- $spec
    if emit_ok "$S/$1" "$S/$2" "${3:-}"; then :; else bad "emit $2"; fi
done
if [ -f "$S/boot-image.elf" ] && [ -f "$S/negative-image.elf" ] && [ -f "$S/overflow-image.elf" ] \
    && [ -f "$S/skip-image.elf" ] && [ -f "$S/hang-image.elf" ]; then
    ok "emitted positive, negative, overflow, skip-call and hang images"
else
    bad "one or more emitted images are missing"
fi
rm -f "$S/boot-image-2.elf"
if "$S/boot-emit" "$S/kernel-payload.elf" "$S/boot-image-2.elf" >/dev/null 2>&1 \
    && cmp -s "$S/boot-image.elf" "$S/boot-image-2.elf"; then
    ok "image emitter is deterministic"
else
    bad "image emitter determinism"
fi

# 8b. Fixed synthetic payload static W^X/page-table/GDT-TSS-IDT/handoff check.
if "$S/boot-emit" "$ROOT/boot/hardening-fixtures/synthetic_payload.elf" "$S/wx-fixture-image.elf" >"$S/wx-fixture-emit.log" 2>&1 \
    && "$ROOT/boot/tests/hardening/check_emitted_wx.sh" "$S/wx-fixture-image.elf" --fixture-payload >"$S/wx-fixture-check.log" 2>&1; then
    ok "static full-W^X/page-table/GDT-TSS-IDT/handoff fixture check"
else
    bad "static full-W^X/table/handoff fixture check"
    cat "$S/wx-fixture-emit.log" "$S/wx-fixture-check.log" >&2 2>/dev/null || true
fi

# 9. Emitter refusals, atomicity and input/output hardening.
printf 'not an elf\n' > "$S/bad-short.bin"
rm -f "$S/bad-short.elf"
"$S/boot-emit" "$S/bad-short.bin" "$S/bad-short.elf" >"$S/bad-short.out" 2>&1
rc=$?
expect_eq "emitter rejects short non-ELF input" "$rc" 1
if [ ! -e "$S/bad-short.elf" ]; then ok "short rejected input creates no image"; else bad "short rejected input left an image"; fi

head -c 128 /dev/zero | tr '\0' 'X' > "$S/bad-long.bin"
rm -f "$S/bad-long.elf"
"$S/boot-emit" "$S/bad-long.bin" "$S/bad-long.elf" >"$S/bad-long.out" 2>&1
rc=$?
expect_eq "emitter rejects >64-byte non-ELF input" "$rc" 1
if [ ! -e "$S/bad-long.elf" ]; then ok "long rejected input creates no image"; else bad "long rejected input left an image"; fi
if grep -q "payload is not ELF" "$S/bad-long.out"; then ok "long non-ELF rejection names ELF magic"; else bad "long non-ELF rejection diagnostic"; fi

printf 'keep-me\n' > "$S/preserve.elf"
before="$(sha256sum "$S/preserve.elf" | awk '{print $1}')"
"$S/boot-emit" "$S/bad-long.bin" "$S/preserve.elf" >"$S/preserve.out" 2>&1
rc=$?
after="$(sha256sum "$S/preserve.elf" | awk '{print $1}')"
expect_eq "emitter rejects invalid input over existing output" "$rc" 1
expect_eq "rejected emission preserves pre-existing output" "$after" "$before"

cp "$S/kernel-payload.elf" "$S/same.elf"
before="$(sha256sum "$S/same.elf" | awk '{print $1}')"
"$S/boot-emit" "$S/same.elf" "$S/same.elf" >"$S/same.out" 2>&1
rc=$?
after="$(sha256sum "$S/same.elf" | awk '{print $1}')"
expect_eq "emitter rejects input path == output path" "$rc" 1
expect_eq "same-path rejection leaves input unchanged" "$after" "$before"

"$S/boot-emit" "$S/kernel-payload.elf" "$S/unknown.elf" --not-a-mode >"$S/unknown.out" 2>&1
rc=$?
expect_eq "emitter rejects unknown option" "$rc" 2

# Crafted malformed ELF64 payloads that pass length/magic but fail targeted validation.
cp "$S/kernel-payload.elf" "$S/bad-dyn.elf"
patch_file_hex "$S/bad-dyn.elf" 16 "0300"
cp "$S/kernel-payload.elf" "$S/bad-writable.elf"
cp "$S/kernel-payload.elf" "$S/bad-syscall.elf"
cp "$S/kernel-payload.elf" "$S/bad-tail.elf"
read_le_file "$S/kernel-payload.elf" 32 8; m_phoff=$LE_VAL
read_le_file "$S/kernel-payload.elf" 54 2; m_phent=$LE_VAL
read_le_file "$S/kernel-payload.elf" 56 2; m_phnum=$LE_VAL
read_le_file "$S/kernel-payload.elf" 24 8; m_entry=$LE_VAL
m_first_load=""
m_exec_off=""
m_exec_fs=""
m_tail_stub=""
for ((i = 0; i < m_phnum; i++)); do
    base=$((m_phoff + i * m_phent))
    read_le_file "$S/kernel-payload.elf" "$base" 4; m_type=$LE_VAL
    [ "$m_type" -eq 1 ] || continue
    read_le_file "$S/kernel-payload.elf" $((base + 4)) 4; m_flags=$LE_VAL
    read_le_file "$S/kernel-payload.elf" $((base + 8)) 8; m_off=$LE_VAL
    read_le_file "$S/kernel-payload.elf" $((base + 16)) 8; m_va=$LE_VAL
    read_le_file "$S/kernel-payload.elf" $((base + 32)) 8; m_fs=$LE_VAL
    if [ -z "$m_first_load" ]; then m_first_load=$base; fi
    if [ -z "$m_exec_off" ] && ((m_flags & 1)); then
        m_exec_off=$m_off
        m_exec_fs=$m_fs
    fi
    if ((m_va <= m_entry && m_entry < m_va + m_fs)); then
        m_tail_stub=$((m_off + m_entry - m_va))
    fi
done
if [ -z "$m_first_load" ] || [ -z "$m_exec_off" ] || [ -z "$m_tail_stub" ]; then
    bad "locate crafted malformed ELF64 patch offsets"
else
    patch_file_hex "$S/bad-writable.elf" $((m_first_load + 4)) "06000000"
    patch_file_hex "$S/bad-syscall.elf" $((m_exec_off + m_exec_fs - 2)) "0f05"
    patch_file_hex "$S/bad-tail.elf" $((m_tail_stub + 11)) "90"
fi
for m in dyn writable syscall tail; do
    rm -f "$S/bad-$m-out.elf"
    "$S/boot-emit" "$S/bad-$m.elf" "$S/bad-$m-out.elf" >"$S/bad-$m.out" 2>&1
    rc=$?
    expect_eq "emitter rejects crafted malformed ELF ($m)" "$rc" 1
    if [ ! -e "$S/bad-$m-out.elf" ]; then ok "crafted malformed ELF ($m) creates no image"; else bad "crafted malformed ELF ($m) left an image"; fi
done
if grep -q "payload executable segment contains a Linux syscall opcode" "$S/bad-syscall.out"; then ok "emitter rejects syscall opcode with explicit diagnostic"; else bad "syscall rejection diagnostic"; fi
if grep -q "startup tail" "$S/bad-tail.out"; then ok "emitter rejects non-freestanding startup tail"; else bad "startup tail rejection diagnostic"; fi

# 10. QEMU boot controls. Positive kernel validates the real multiboot map via components/memory
# and returns 42 -> isa-debug-exit 85; test the same image at varying RAM sizes.
for mem in 64M 96M 128M; do
    got="$(run_qemu_mem "$S/boot-image.elf" "$mem")"
    expect_status "positive memory-handoff QEMU boot (-m $mem)" "$got" 85
done
got="$(run_qemu "$S/negative-image.elf")"
expect_status "negative Blood payload QEMU boot" "$got" 83
got="$(run_qemu "$S/overflow-image.elf")"
expect_status "overflow trap IDT handler QEMU boot (integer_overflow=1 -> exit 3)" "$got" 3
got="$(run_qemu "$S/skip-image.elf")"
expect_status "skip-call control QEMU boot" "$got" 1

# 10b. Fixed synthetic W^X and safe-fault controls (independent of compiler/live inputs).
PROBES="$S/probes"
mkdir -p "$PROBES"
if "$ROOT/boot/tests/hardening/make_probe_fixtures.sh" "$ROOT/boot/hardening-fixtures" "$PROBES" >"$S/probes.log" 2>&1; then
    ok "generated fixed hardening probe payloads"
    while IFS=$'\t' read -r probe_id expected_exit probe_opt; do
        [ -n "$probe_id" ] || continue
        probe_image="$PROBES/$probe_id-image.elf"
        if [ "$probe_opt" = "-" ]; then
            "$S/boot-emit" "$PROBES/$probe_id.elf" "$probe_image" >"$PROBES/$probe_id.emit.log" 2>&1
        else
            "$S/boot-emit" "$PROBES/$probe_id.elf" "$probe_image" "$probe_opt" >"$PROBES/$probe_id.emit.log" 2>&1
        fi
        if [ ! -f "$probe_image" ]; then
            bad "emit hardening control $probe_id"
        else
            got="$(run_qemu_mem "$probe_image" 64M)"
            expect_status "synthetic guest hardening control $probe_id" "$got" "$expected_exit"
        fi
    done < "$PROBES/manifest.tsv"
else
    bad "generate fixed hardening probe payloads"
    cat "$S/probes.log" >&2
fi
hang_status="$("$ROOT/boot/tests/hardening/qemu_status.sh" 2 - "$QEMU" \
    -kernel "$S/hang-image.elf" -display none -serial none \
    -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
if [ "$hang_status" = "timeout" ]; then
    ok "emitter --hang control bounded timeout (timeout)"
else
    bad "emitter --hang control bounded timeout (status $hang_status, want timeout)"
fi

# 11. QEMU rejects raw ELF64 payload with exact status 1 and diagnostic.
raw_status="$("$ROOT/boot/tests/hardening/qemu_status.sh" 8 "$S/raw-qemu.err" \
    "$QEMU" -kernel "$S/kernel-payload.elf" -display none -serial none \
    -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
expect_status "QEMU rejects raw ELF64 payload" "$raw_status" 1
if grep -q "Error loading uncompressed kernel without PVH ELF Note" "$S/raw-qemu.err"; then
    ok "raw ELF64 rejection diagnostic matches QEMU loader"
else
    bad "raw ELF64 rejection diagnostic"
fi

# 12. Image structure/purity and payload byte-copy assertions.
check_image_payload_layout() {
    local image="$1" payload="$2"
    local i base p_type p_off p_va p_pa p_fs p_ms p_fl p_al
    local phoff phent phnum boot_off magic flags checksum
    local p_phoff p_phent p_phnum count j found
    local -a seg_off=() seg_va=() seg_fs=() seg_fl=()
    [ "$(xxd -p -s 0 -l 6 "$image" | tr -d '\n')" = "7f454c460101" ] || {
        echo "image is not ELF32 little-endian" >&2
        return 1
    }
    read_le_file "$image" 28 4 || return 1; phoff=$LE_VAL
    read_le_file "$image" 42 2 || return 1; phent=$LE_VAL
    read_le_file "$image" 44 2 || return 1; phnum=$LE_VAL
    for ((i = 0; i < phnum; i++)); do
        base=$((phoff + i * phent))
        read_le_file "$image" "$base" 4 || return 1; p_type=$LE_VAL
        read_le_file "$image" $((base + 4)) 4 || return 1; p_off=$LE_VAL
        read_le_file "$image" $((base + 8)) 4 || return 1; p_va=$LE_VAL
        read_le_file "$image" $((base + 12)) 4 || return 1; p_pa=$LE_VAL
        read_le_file "$image" $((base + 16)) 4 || return 1; p_fs=$LE_VAL
        read_le_file "$image" $((base + 20)) 4 || return 1; p_ms=$LE_VAL
        read_le_file "$image" $((base + 24)) 4 || return 1; p_fl=$LE_VAL
        if [ "$p_type" -ne 1 ] || [ $((p_off % 4096)) -ne 0 ] \
            || [ "$p_fs" -ne "$p_ms" ] || [ "$p_va" -ne "$p_pa" ]; then
            echo "image PT_LOAD $i contract mismatch" >&2
            return 1
        fi
        seg_off+=("$p_off")
        seg_va+=("$p_va")
        seg_fs+=("$p_fs")
        seg_fl+=("$p_fl")
    done
    [ "${#seg_off[@]}" -ge 2 ] || { echo "image has fewer than two PT_LOADs" >&2; return 1; }
    boot_off=${seg_off[0]}
    [ "$boot_off" -eq $((0x1000)) ] || { echo "image first segment offset != 0x1000" >&2; return 1; }
    read_le_file "$image" "$boot_off" 4 || return 1; magic=$LE_VAL
    read_le_file "$image" $((boot_off + 4)) 4 || return 1; flags=$LE_VAL
    read_le_file "$image" $((boot_off + 8)) 4 || return 1; checksum=$LE_VAL
    if [ "$magic" -ne $((0x1badb002)) ] || [ "$flags" -ne 2 ] \
        || [ $(((magic + flags + checksum) & 0xffffffff)) -ne 0 ]; then
        echo "image multiboot header/checksum mismatch" >&2
        return 1
    fi
    [ "${seg_fl[0]}" -eq 5 ] || { echo "image first segment flags != RX" >&2; return 1; }

    [ "$(xxd -p -s 0 -l 6 "$payload" | tr -d '\n')" = "7f454c460201" ] || {
        echo "payload is not ELF64 little-endian" >&2
        return 1
    }
    read_le_file "$payload" 32 8 || return 1; p_phoff=$LE_VAL
    read_le_file "$payload" 54 2 || return 1; p_phent=$LE_VAL
    read_le_file "$payload" 56 2 || return 1; p_phnum=$LE_VAL
    count=0
    for ((i = 0; i < p_phnum; i++)); do
        base=$((p_phoff + i * p_phent))
        read_le_file "$payload" "$base" 4 || return 1; p_type=$LE_VAL
        [ "$p_type" -eq 1 ] || continue
        read_le_file "$payload" $((base + 4)) 4 || return 1; p_fl=$LE_VAL
        read_le_file "$payload" $((base + 8)) 8 || return 1; p_off=$LE_VAL
        read_le_file "$payload" $((base + 16)) 8 || return 1; p_va=$LE_VAL
        read_le_file "$payload" $((base + 24)) 8 || return 1; p_pa=$LE_VAL
        read_le_file "$payload" $((base + 32)) 8 || return 1; p_fs=$LE_VAL
        read_le_file "$payload" $((base + 40)) 8 || return 1; p_ms=$LE_VAL
        read_le_file "$payload" $((base + 48)) 8 || return 1; p_al=$LE_VAL
        if [ "$p_va" -ne "$p_pa" ] || [ "$p_fs" -ne "$p_ms" ] || [ "$p_al" -ne 4096 ]; then
            echo "payload PT_LOAD $i alignment/address mismatch" >&2
            return 1
        fi
        found=-1
        for ((j = 0; j < ${#seg_va[@]}; j++)); do
            if [ "${seg_va[$j]}" -eq "$p_va" ]; then
                found=$j
                break
            fi
        done
        [ "$found" -ge 0 ] || {
            echo "payload segment vaddr $(printf '0x%x' "$p_va") missing from image" >&2
            return 1
        }
        if [ "${seg_fs[$found]}" -ne "$p_fs" ] || [ "${seg_fl[$found]}" -ne "$p_fl" ]; then
            echo "payload segment size/flags mismatch at $(printf '0x%x' "$p_va")" >&2
            return 1
        fi
        if ! cmp -s <(dd if="$image" bs=1 skip="${seg_off[$found]}" count="$p_fs" 2>/dev/null) \
                    <(dd if="$payload" bs=1 skip="$p_off" count="$p_fs" 2>/dev/null); then
            echo "payload segment bytes not copied verbatim at $(printf '0x%x' "$p_va")" >&2
            return 1
        fi
        count=$((count + 1))
    done
    [ "$count" -ge 2 ] || { echo "payload has fewer than two PT_LOAD segments" >&2; return 1; }
    return 0
}
if check_image_payload_layout "$S/boot-image.elf" "$S/kernel-payload.elf"; then
    ok "image multiboot header/checksum, PT_LOAD alignment and payload byte-copy verified"
else
    bad "image structure/payload byte-copy check"
fi
if readelf -h "$S/boot-image.elf" 2>/dev/null | grep -q 'Class:.*ELF32'; then ok "image is ELF32"; else bad "image is not ELF32"; fi
if readelf -d "$S/boot-image.elf" 2>&1 | grep -qi 'no dynamic section'; then ok "image has no dynamic section"; else bad "image has unexpected dynamic section"; fi
if ! strings -a "$S/boot-image.elf" 2>/dev/null | grep -Eiq 'libc\.so|ld-linux|glibc'; then ok "image has no foreign libc strings"; else bad "image contains foreign libc strings"; fi

# 13. Pinned artifact hashes (drift must not pass just because QEMU exits 85).
if [ -r "$EXPECTED_HASHES" ]; then
    if ( cd "$S" && sha256sum -c "$EXPECTED_HASHES" >"$S/hash-check.log" 2>&1 ); then
        ok "artifact hashes match pinned boot/expected-sha256sums.v3"
    else
        bad "artifact hashes differ from pinned boot/expected-sha256sums.v3"
        cat "$S/hash-check.log" >&2
    fi
else
    bad "missing pinned hash file boot/expected-sha256sums.v3"
fi

# 14. Checked, staged publication: stage into boot/out/v3, verify pinned hashes and manifest,
# then move into place only if every publication step succeeds. Never claim success on a
# copy/chmod/hash/move failure.
if [ "$fail" -eq 0 ]; then
    STAGE="$OUT/.publish-$$"
    publish_ok=1
    if ! mkdir -p "$STAGE"; then
        bad "create publication staging directory"
        publish_ok=0
    fi
    if [ "$publish_ok" -eq 1 ] && (! cp "$S/boot-image.elf" "$STAGE/boot-image.elf" || ! cp "$S/kernel-payload.elf" "$STAGE/kernel-payload.elf"); then
        bad "stage published artifacts"
        publish_ok=0
    fi
    if [ "$publish_ok" -eq 1 ] && (! chmod 644 "$STAGE/boot-image.elf" || ! chmod 755 "$STAGE/kernel-payload.elf"); then
        bad "set staged artifact permissions"
        publish_ok=0
    fi
    if [ "$publish_ok" -eq 1 ] && ! ( cd "$STAGE" && sha256sum boot-image.elf kernel-payload.elf > SHA256SUMS ); then
        bad "generate staged SHA256SUMS"
        publish_ok=0
    fi
    if [ "$publish_ok" -eq 1 ] && [ ! -r "$EXPECTED_HASHES" ]; then
        bad "pinned hash file missing before publication"
        publish_ok=0
    fi
    if [ "$publish_ok" -eq 1 ]; then
        if ! ( cd "$STAGE" && sha256sum -c "$EXPECTED_HASHES" >/dev/null 2>&1 ) || ! cmp -s "$STAGE/SHA256SUMS" "$EXPECTED_HASHES"; then
            bad "verify staged artifacts against pinned hashes"
            publish_ok=0
        fi
    fi
    if [ "$publish_ok" -eq 1 ]; then
        if ! mv -f "$STAGE/boot-image.elf" "$OUT/boot-image.elf" \
            || ! mv -f "$STAGE/kernel-payload.elf" "$OUT/kernel-payload.elf" \
            || ! mv -f "$STAGE/SHA256SUMS" "$OUT/SHA256SUMS"; then
            bad "commit staged publication into boot/out/v3"
            publish_ok=0
        fi
    fi
    rm -rf "$STAGE"
    STAGE=""
    if [ "$publish_ok" -eq 1 ]; then
        ok "published boot/out/v3/boot-image.elf, kernel-payload.elf and SHA256SUMS"
    fi
fi

printf 'boot/test: %d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then exit 1; fi
