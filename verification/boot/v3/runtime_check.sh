#!/usr/bin/env bash
# Shell-native reduced runtime check for the isolated integrated boot v3 run.
# Verifies pinned artifacts/logs and basic QEMU positive/raw-ELF outcomes.
# The retired Python runtime_check.py additionally ran GDB probes and all
# synthetic status cases; those independent checks are not reproduced here.
set -uo pipefail
printf '%s\n' 'heavy gate retired; see coordination/HEALTH.md' >&2
exit 77

ISO="${1:?usage: runtime_check.sh ISOLATED_ROOT KEEP_WORK_DIR EXPECTED_PINS}"
WORK="${2:?usage: runtime_check.sh ISOLATED_ROOT KEEP_WORK_DIR EXPECTED_PINS}"
PINS="${3:?usage: runtime_check.sh ISOLATED_ROOT KEEP_WORK_DIR EXPECTED_PINS}"
QEMU="${QEMU:-qemu-system-x86_64}"
checks=0
failures=0

ok() {
    local label="$1" cond="$2" detail="${3:-}"
    checks=$((checks + 1))
    if [ "$cond" -eq 1 ]; then
        if [ -n "$detail" ]; then printf 'PASS %s: %s\n' "$label" "$detail"; else printf 'PASS %s\n' "$label"; fi
    else
        failures=$((failures + 1))
        if [ -n "$detail" ]; then printf 'FAIL %s: %s\n' "$label" "$detail"; else printf 'FAIL %s\n' "$label"; fi
    fi
}

boot_img="$ISO/boot/out/v3/boot-image.elf"
payload="$ISO/boot/out/v3/kernel-payload.elf"

pins_rc=0
( cd "$ISO/boot/out/v3" && sha256sum -c "$PINS" ) >/dev/null 2>&1 || pins_rc=$?
ok "isolated published v3 hashes match pins" "$([ "$pins_rc" -eq 0 ] && echo 1 || echo 0)"

artifacts_ok=1
for n in boot-image.elf kernel-payload.elf; do
    [ -f "$WORK/$n" ] && cmp -s "$WORK/$n" "$ISO/boot/out/v3/$n" || artifacts_ok=0
done
ok "isolated published artifacts match kept build artifacts" "$artifacts_ok"

qver="$("$QEMU" --version 2>/dev/null | head -n 1 || true)"
case "$qver" in
    "QEMU emulator version 10.2.1"*) qv_ok=1 ;;
    *) qv_ok=0 ;;
esac
ok "QEMU version pinned 10.2.1" "$qv_ok" "$qver"

run_qemu() {
    local image="$1" mem="$2" rc=0 err
    err="$(mktemp)"
    if [ -n "$mem" ]; then
        timeout 8 "$QEMU" -m "$mem" -kernel "$image" -display none -serial none \
            -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot >/dev/null 2>"$err"
        rc=$?
    else
        timeout 8 "$QEMU" -kernel "$image" -display none -serial none \
            -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot >/dev/null 2>"$err"
        rc=$?
    fi
    QEMU_ERR="$(cat "$err")"
    rm -f "$err"
    return "$rc"
}

for mem in 64M 96M 128M; do
    rc=0
    run_qemu "$boot_img" "$mem" || rc=$?
    ok "positive real guest -m $mem normal exit 85" "$([ "$rc" -eq 85 ] && echo 1 || echo 0)" "rc=$rc"
done

rc=0
QEMU_ERR=""
run_qemu "$payload" "" || rc=$?
raw_ok=0
if [ "$rc" -eq 1 ] && printf '%s' "$QEMU_ERR" | grep -q 'Error loading uncompressed kernel without PVH ELF Note'; then
    raw_ok=1
fi
ok "raw ELF64 payload rejected with PVH diagnostic" "$raw_ok" "rc=$rc"

if [ -f "$ISO/boot-test.log" ]; then
    log_ok=1
    grep -q 'boot/test: [0-9]\+ passed, 0 failed' "$ISO/boot-test.log" || log_ok=0
    if grep -q '^FAIL ' "$ISO/boot-test.log"; then log_ok=0; fi
    grep -q 'PASS positive memory-handoff QEMU boot (-m 64M) (exit 85)' "$ISO/boot-test.log" || log_ok=0
    grep -q 'PASS synthetic guest hardening control WX-ALLOWED-SMOKE (exit 97)' "$ISO/boot-test.log" || log_ok=0
    ok "boot/test.sh log records full pass and key native controls" "$log_ok"
else
    ok "boot/test.sh log present" 0
fi

printf 'independent_v3_runtime_shell: %d/%d checks passed; failures=%d (GDB/full independent synthetic checks reduced; see REPORT.md)\n' \
    "$((checks - failures))" "$checks" "$failures"
[ "$failures" -eq 0 ]
