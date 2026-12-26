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
ARTIFACT_VERSION="${BLOODOS_BOOT_ARTIFACT_VERSION:-v3}"
case "$ARTIFACT_VERSION" in
    v3) ARTIFACT_OUT_DIR="v3"; ARTIFACT_PIN="expected-sha256sums.v3" ;;
    serial-guest-v1) ARTIFACT_OUT_DIR="serial-guest-v1"; ARTIFACT_PIN="expected-sha256sums.serial-guest-v1" ;;
    *) echo "boot/test: invalid BLOODOS_BOOT_ARTIFACT_VERSION=$ARTIFACT_VERSION" >&2; exit 2 ;;
esac
OUT="$ROOT/boot/out/$ARTIFACT_OUT_DIR"
EXPECTED_HASHES="$ROOT/boot/$ARTIFACT_PIN"
MEMORY_COMPONENT="$ROOT/components/memory/memory.blood"
SERIAL_COMPONENT="$ROOT/components/serial/serial.blood"
EXPECTED_MEMORY_SHA="8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125"
# Direct invocation must run under the user-wide heavy-job gate. When already inside the
# verified transient scope (runner set serial env and cgroup limits), continue without
# nesting a second gate call.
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

run_qemu() {
    image="$1"; shift
    python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 8 - "$QEMU" "$@" \
        -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot
}

run_qemu_mem() {
    image="$1"; mem="$2"
    python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 8 - "$QEMU" -m "$mem" \
        -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot
}

# Host-process controls use subprocess return codes where a signal is reported as a
# negative status (never aliased to a QEMU/isa-debug-exit 0..255 exit code).
run_host_status() {
    python3 - "$1" <<'HOSTPY'
import subprocess, sys
try:
    result = subprocess.run([sys.argv[1]], timeout=8)
except subprocess.TimeoutExpired:
    print(124)
else:
    print(result.returncode)
HOSTPY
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
if python3 -B "$ROOT/boot/hardening-fixtures/validate_fixtures.py" >"$S/fixtures.log" 2>&1; then
    ok "hardening fixtures static validation"
else
    bad "hardening fixtures static validation"
    cat "$S/fixtures.log" >&2
fi
if python3 -B "$ROOT/boot/tests/hardening/early_map_fixture_tests.py" "$ROOT/boot/hardening-fixtures" >"$S/early-fixtures.log" 2>&1; then
    ok "early-map offline synthetic reference cases (fixed maps/bytes; not booted guest)"
else
    bad "early-map offline synthetic reference cases"
    cat "$S/early-fixtures.log" >&2
fi
if ( cd "$S/tmp" && python3 -B "$ROOT/boot/tests/hardening/qemu_status_regression.py" >"$S/qemu-status-regression.log" 2>&1 ); then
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
if [ -r "$ROOT/boot/kernel/serial.blood" ] && [ -r "$SERIAL_COMPONENT" ] && cmp -s "$SERIAL_COMPONENT" "$ROOT/boot/kernel/serial.blood"; then
    ok "guest serial.blood is byte-identical to components/serial/serial.blood"
else
    bad "guest serial.blood missing or differs from components/serial/serial.blood"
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
if python3 - "$S/kernel-payload.elf" "$S/negative-payload.elf" "$S/overflow-payload.elf" <<'PY'
import struct, sys
def check(path, want_trap):
    b = open(path, 'rb').read()
    assert b[:4] == b'\x7fELF' and b[4] == 2 and b[5] == 1
    assert struct.unpack_from('<H', b, 16)[0] == 2
    phoff = struct.unpack_from('<Q', b, 32)[0]
    phent, phnum = struct.unpack_from('<HH', b, 54)
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_flags, p_off, _, _, p_filesz = struct.unpack_from('<IIQQQQ', b, off)
        if p_type == 1 and (p_flags & 1):
            seg = b[p_off:p_off + p_filesz]
            assert b'\x0f\x05' not in seg, f'Linux syscall opcode in executable segment of {path}'
    if want_trap:
        assert b'\xbf\x01\x00\x00\x00\x0f\x0b' in b, 'missing freestanding integer_overflow trap stub'
for arg in sys.argv[1:]:
    check(arg, 'overflow' in arg)
PY
then ok "guest payloads are ELF64 static with no syscall opcodes; overflow trap stub present"; else bad "guest payload purity/trap-stub check"; fi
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
    && python3 -B "$ROOT/boot/tests/hardening/check_emitted_wx.py" "$S/wx-fixture-image.elf" --fixture-payload >"$S/wx-fixture-check.log" 2>&1; then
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

python3 -c "open('$S/bad-long.bin','wb').write(b'X'*128)"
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
python3 - "$S/kernel-payload.elf" "$S" <<'PY'
import struct, sys, pathlib
src = pathlib.Path(sys.argv[1]).read_bytes()
out = pathlib.Path(sys.argv[2])
phoff = struct.unpack_from('<Q', src, 32)[0]
phent, phnum = struct.unpack_from('<HH', src, 54)
entry = struct.unpack_from('<Q', src, 24)[0]
loads = []
for i in range(phnum):
    off = phoff + i * phent
    vals = struct.unpack_from('<IIQQQQQQ', src, off)
    p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = vals
    if p_type == 1:
        loads.append((off, p_flags, p_off, p_vaddr, p_filesz))
# ET_DYN
b = bytearray(src); struct.pack_into('<H', b, 16, 3); (out / 'bad-dyn.elf').write_bytes(b)
# Writable PT_LOAD flags
b = bytearray(src); struct.pack_into('<I', b, loads[0][0] + 4, 6); (out / 'bad-writable.elf').write_bytes(b)
# Linux syscall opcode inside executable segment
exec_seg = next(x for x in loads if x[1] & 1)
b = bytearray(src)
at = exec_seg[2] + exec_seg[4] - 2
b[at:at+2] = b'\x0f\x05'
(out / 'bad-syscall.elf').write_bytes(b)
# Non-freestanding startup tail byte
stub_off = None
for _, _, p_off, p_vaddr, p_filesz in loads:
    if p_vaddr <= entry < p_vaddr + p_filesz:
        stub_off = p_off + (entry - p_vaddr)
        break
assert stub_off is not None
b = bytearray(src); b[stub_off + 11] = 0x90
(out / 'bad-tail.elf').write_bytes(b)
PY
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
# 10a. Serial readiness QEMU capture controls: COM1 file capture emits the exact structured line
# at 64/96/128 MiB; -serial none still exits 85 within bound. Optional fatal images can be passed
# to the same harness as negative controls when generated in a later gated slot.
if python3 -B "$ROOT/boot/tests/qemu_serial_readiness.py" --qemu "$QEMU" --image "$S/boot-image.elf" --scratch "$S/serial-qemu" >"$S/serial-qemu.log" 2>&1; then
    ok "serial-readiness QEMU capture controls (COM1 file capture and no-serial boot)"
else
    bad "serial-readiness QEMU capture controls (COM1 file capture and no-serial boot)"
    cat "$S/serial-qemu.log" >&2
fi
got="$(run_qemu "$S/negative-image.elf")"
expect_status "negative Blood payload QEMU boot" "$got" 83
got="$(run_qemu "$S/overflow-image.elf")"
expect_status "overflow trap IDT handler QEMU boot (integer_overflow=1 -> exit 3)" "$got" 3
got="$(run_qemu "$S/skip-image.elf")"
expect_status "skip-call control QEMU boot" "$got" 1

# 10b. Fixed synthetic W^X and safe-fault controls (independent of compiler/live inputs).
PROBES="$S/probes"
mkdir -p "$PROBES"
if python3 -B "$ROOT/boot/tests/hardening/make_probe_fixtures.py" "$ROOT/boot/hardening-fixtures" "$PROBES" >"$S/probes.log" 2>&1; then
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
hang_status="$(python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 2 - "$QEMU" \
    -kernel "$S/hang-image.elf" -display none -serial none \
    -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
if [ "$hang_status" = "timeout" ]; then
    ok "emitter --hang control bounded timeout (timeout)"
else
    bad "emitter --hang control bounded timeout (status $hang_status, want timeout)"
fi

# 11. QEMU rejects raw ELF64 payload with exact status 1 and diagnostic.
raw_status="$(python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 8 "$S/raw-qemu.err" \
    "$QEMU" -kernel "$S/kernel-payload.elf" -display none -serial none \
    -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
expect_status "QEMU rejects raw ELF64 payload" "$raw_status" 1
if grep -q "Error loading uncompressed kernel without PVH ELF Note" "$S/raw-qemu.err"; then
    ok "raw ELF64 rejection diagnostic matches QEMU loader"
else
    bad "raw ELF64 rejection diagnostic"
fi

# 12. Image structure/purity and payload byte-copy assertions.
if python3 - "$S/boot-image.elf" "$S/kernel-payload.elf" <<'PY'
import struct, sys
img = open(sys.argv[1], 'rb').read()
pay = open(sys.argv[2], 'rb').read()
# ELF32 multiboot image header
assert img[:4] == b'\x7fELF' and img[4] == 1 and img[5] == 1
e_phoff, = struct.unpack_from('<I', img, 28)
e_phent, e_phnum = struct.unpack_from('<HH', img, 42)
segments = []
for i in range(e_phnum):
    off = e_phoff + i * e_phent
    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from('<IIIIIIII', img, off)
    assert p_type == 1 and p_offset % 4096 == 0 and p_filesz == p_memsz and p_vaddr == p_paddr
    segments.append((p_offset, p_vaddr, p_filesz, p_flags))
# multiboot1 header lives at first segment start (file offset 0x1000) with memory-info flag.
boot_off = segments[0][0]
assert boot_off == 0x1000
magic, flags, checksum = struct.unpack_from('<III', img, boot_off)
assert magic == 0x1badb002 and flags == 2 and ((magic + flags + checksum) & 0xffffffff) == 0
assert segments[0][3] == 5
# Payload PT_LOAD bytes must be copied verbatim into the image at the same vaddr/flags.
p_phoff = struct.unpack_from('<Q', pay, 32)[0]
p_phent, p_phnum = struct.unpack_from('<HH', pay, 54)
by_va = {va: (off, size, flags) for (off, va, size, flags) in segments}
count = 0
for i in range(p_phnum):
    off = p_phoff + i * p_phent
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from('<IIQQQQQQ', pay, off)
    if p_type != 1:
        continue
    assert p_vaddr == p_paddr and p_filesz == p_memsz and p_align == 4096
    assert p_vaddr in by_va
    img_off, img_size, img_flags = by_va[p_vaddr]
    assert img_size == p_filesz and img_flags == p_flags
    assert img[img_off:img_off + img_size] == pay[p_offset:p_offset + p_filesz]
    count += 1
assert count >= 2
PY
then ok "image multiboot header/checksum, PT_LOAD alignment and payload byte-copy verified"; else bad "image structure/payload byte-copy check"; fi
if readelf -h "$S/boot-image.elf" 2>/dev/null | grep -q 'Class:.*ELF32'; then ok "image is ELF32"; else bad "image is not ELF32"; fi
if readelf -d "$S/boot-image.elf" 2>&1 | grep -qi 'no dynamic section'; then ok "image has no dynamic section"; else bad "image has unexpected dynamic section"; fi
if ! strings -a "$S/boot-image.elf" 2>/dev/null | grep -Eiq 'libc\.so|ld-linux|glibc'; then ok "image has no foreign libc strings"; else bad "image contains foreign libc strings"; fi

# 12b. Versioned artifact namespace/pin separation and cross-version substitution guard.
if python3 -B "$ROOT/boot/tests/hardening/check_serial_v1_artifact.py" \
    --root "$ROOT" --version "$ARTIFACT_VERSION" \
    --pin "$EXPECTED_HASHES" --out "$OUT" \
    --boot "$S/boot-image.elf" --payload "$S/kernel-payload.elf" \
    >"$S/namespace-check.log" 2>&1; then
    ok "artifact namespace/pin separation ($ARTIFACT_VERSION)"
else
    bad "artifact namespace/pin separation ($ARTIFACT_VERSION)"
    cat "$S/namespace-check.log" >&2
fi

# 13. Pinned artifact hashes (drift must not pass just because QEMU exits 85).
if [ -r "$EXPECTED_HASHES" ]; then
    if ( cd "$S" && sha256sum -c "$EXPECTED_HASHES" >"$S/hash-check.log" 2>&1 ); then
        ok "artifact hashes match pinned boot/$ARTIFACT_PIN"
    else
        bad "artifact hashes differ from pinned boot/$ARTIFACT_PIN"
        cat "$S/hash-check.log" >&2
    fi
else
    bad "missing pinned hash file boot/$ARTIFACT_PIN"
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
        ok "published boot/out/$ARTIFACT_VERSION/boot-image.elf, kernel-payload.elf and SHA256SUMS"
    fi
fi

printf 'boot/test: %d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then exit 1; fi
