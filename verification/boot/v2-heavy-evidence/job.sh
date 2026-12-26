#!/bin/bash
set -u
R=/home/<user>/.cache/tmp/opencode/verify-boot-v2-heavy-20261226
SNAP="$R/snapshot"
LOG="$R/logs"
WORK="$R/work"
mkdir -p "$WORK"
exec >"$LOG/job.log" 2>&1

fail=0
check() {
    label="$1"; got="$2"; want="$3"
    if [ "$got" = "$want" ]; then
        echo "CHECK PASS $label (got $got want $want)"
    else
        echo "CHECK FAIL $label (got $got want $want)"
        fail=$((fail + 1))
    fi
}
qemu_bg=""
cleanup() {
    if [ -n "$qemu_bg" ]; then kill "$qemu_bg" 2>/dev/null || true; wait "$qemu_bg" 2>/dev/null || true; fi
}
trap cleanup EXIT

echo "== heavy job context =="
date -u +%Y-%m-%dT%H:%M:%SZ
echo "cgroup=$(cat /proc/self/cgroup)"
echo "memory.max=$(cat /sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup | head -1)/memory.max 2>/dev/null || echo unknown)"
echo "memory.high=$(cat /sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup | head -1)/memory.high 2>/dev/null || echo unknown)"
echo "memory.swap.max=$(cat /sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup | head -1)/memory.swap.max 2>/dev/null || echo unknown)"
echo "pids.max=$(cat /sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup | head -1)/pids.max 2>/dev/null || echo unknown)"
for v in MAKEFLAGS MFLAGS CMAKE_BUILD_PARALLEL_LEVEL CARGO_BUILD_JOBS GOMAXPROCS BLOODOS_BUILD_JOBS BLOODOS_HEAVY_SERIAL; do
    eval "printf '%s=%s\\n' \"$v\" \"\${$v:-}\""
done
echo "PATH=$PATH"

# Warm toolchain baseline state before any child work
T=$HOME/.cache/tmp/opencode/bloodos-toolchain
F=$T/freestanding-toolchain/c2db3cd77746466d-18d244b5a0ae0c4c
{
  echo "warm_dir=$F"
  stat -c 'mtime_ns=%Y size=%s path=%n' "$F" "$F/blood" "$F/std-store/sysroot.k2" "$F/stamp"
  sha256sum "$F/blood" "$F/std-store/sysroot.k2" "$F/stamp"
} > "$LOG/warm-before.log"

# Full acceptance entry point under this already-verified heavy scope.
echo "== full boot/test.sh =="
test_start=$(date +%s)
BLOODOS_BOOT_KEEP_WORK=1 timeout 600 "$SNAP/boot/test.sh" > "$LOG/boot-test.log" 2>&1
test_rc=$?
test_end=$(date +%s)
echo "boot/test.sh rc=$test_rc elapsed_s=$((test_end - test_start))"
if [ "$test_rc" -ne 0 ]; then
    tail -150 "$LOG/boot-test.log"
    echo "ABORT: boot/test.sh failed"
    exit "$test_rc"
fi
grep -E '^(PASS|FAIL|boot/test:)' "$LOG/boot-test.log"
pass_count=$(grep -c '^PASS ' "$LOG/boot-test.log" || true)
fail_count=$(grep -c '^FAIL ' "$LOG/boot-test.log" || true)
echo "boot/test.sh PASS=$pass_count FAIL=$fail_count"
check "boot/test.sh has zero FAIL lines" "$fail_count" "0"
if ! grep -q '^boot/test: .* 0 failed$' "$LOG/boot-test.log"; then
    echo "CHECK FAIL boot/test.sh summary not zero-failed"
    fail=$((fail + 1))
fi

# Locate kept scratch produced by boot/test.sh
S="$(sed -n 's/^boot\/test: kept scratch at //p' "$LOG/boot-test.log" | tail -n 1)"
echo "kept_work=$S"
printf '%s\n' "$S" > "$LOG/kept-work.txt"
if [ -z "$S" ] || [ ! -d "$S" ]; then
    echo "CHECK FAIL kept work directory missing"
    fail=$((fail + 1))
else
    ls -l "$S" > "$LOG/kept-work-list.txt"
fi

# Source/input drift and published artifact comparison
( cd "$SNAP" && find . -type f -not -path './boot/out/*' -print0 | sort -z | xargs -0 sha256sum ) > "$LOG/inputs-after.sha256"
if diff -u "$LOG/inputs-before.sha256" "$LOG/inputs-after.sha256" > "$LOG/input-drift.diff"; then
    echo "CHECK PASS snapshot source files unchanged during build"
else
    echo "CHECK FAIL snapshot source files changed during build"
    cat "$LOG/input-drift.diff"
    fail=$((fail + 1))
fi
{
  echo "== published artifact hashes (snapshot/out vs repo/out vs pins) =="
  sha256sum "$SNAP/boot/out/boot-image.elf" "$SNAP/boot/out/kernel-payload.elf" "$SNAP/boot/out/SHA256SUMS"
  ( cd "$SNAP/boot/out" && sha256sum -c "$SNAP/boot/expected-sha256sums" )
  cmp -s "$SNAP/boot/out/boot-image.elf" /home/<user>/development/bloodos/boot/out/boot-image.elf && echo "snapshot boot-image == repo boot-image"
  cmp -s "$SNAP/boot/out/kernel-payload.elf" /home/<user>/development/bloodos/boot/out/kernel-payload.elf && echo "snapshot kernel-payload == repo kernel-payload"
  cmp -s "$SNAP/boot/out/SHA256SUMS" "$SNAP/boot/expected-sha256sums" && echo "SHA256SUMS == expected-sha256sums"
} > "$LOG/artifact-compare.log" 2>&1
cat "$LOG/artifact-compare.log"
if ! ( cd "$SNAP/boot/out" && sha256sum -c "$SNAP/boot/expected-sha256sums" >/dev/null 2>&1 ) \
   || ! cmp -s "$SNAP/boot/out/boot-image.elf" /home/<user>/development/bloodos/boot/out/boot-image.elf \
   || ! cmp -s "$SNAP/boot/out/kernel-payload.elf" /home/<user>/development/bloodos/boot/out/kernel-payload.elf; then
    echo "CHECK FAIL published artifact hash/pin/repo match"
    fail=$((fail + 1))
else
    echo "CHECK PASS published artifacts match pins and repo"
fi

# Independent QEMU exit/diagnostic checks (not relying on boot/test.sh assertions)
echo "== independent QEMU exit checks =="
QEMU="${QEMU:-qemu-system-x86_64}"
echo "qemu=$(command -v "$QEMU") $("$QEMU" --version | head -1)"
run_q() {
    label="$1"; image="$2"; mem="$3"; tmo="$4"
    out="$LOG/qemu-$label.out"; err="$LOG/qemu-$label.err"
    set +e
    if [ -n "$mem" ]; then
        timeout "$tmo" "$QEMU" -m "$mem" -kernel "$image" -display none -serial none \
            -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot >"$out" 2>"$err"
    else
        timeout "$tmo" "$QEMU" -kernel "$image" -display none -serial none \
            -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot >"$out" 2>"$err"
    fi
    rc=$?
    set -e
    echo "QEMU $label exit=$rc stderr=$(tr '\n' ' ' <"$err")"
    LAST_RC=$rc
}
set -e
for mem in 64M 96M 128M; do
    run_q "positive-$mem" "$S/boot-image.elf" "$mem" 8
    check "positive -m $mem" "$LAST_RC" "85"
done
run_q negative "$S/negative-image.elf" "" 8
check "negative 41 payload" "$LAST_RC" "83"
run_q overflow "$S/overflow-image.elf" "" 8
check "overflow trap payload" "$LAST_RC" "3"
run_q skip-call "$S/skip-image.elf" "" 8
check "skip-call" "$LAST_RC" "1"
run_q hang "$S/hang-image.elf" "" 2
check "hang bounded timeout" "$LAST_RC" "124"
run_q raw-elf64 "$S/kernel-payload.elf" "" 8
check "raw ELF64 rejected exact" "$LAST_RC" "1"
if grep -q 'Error loading uncompressed kernel without PVH ELF Note' "$LOG/qemu-raw-elf64.err"; then
    echo "CHECK PASS raw ELF64 QEMU diagnostic"
else
    echo "CHECK FAIL raw ELF64 QEMU diagnostic"
    fail=$((fail + 1))
fi

# Independent gdb-stub guest state checks
run_gdb() {
    label="$1"; image="$2"; port="$3"; cmd="$4"
    gdb_out="$LOG/gdb-$label.log"; qerr="$LOG/qemu-gdb-$label.err"
    set +e
    timeout 15 "$QEMU" -m 64M -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot -S -gdb tcp:127.0.0.1:$port \
        >/dev/null 2>"$qerr" &
    qpid=$!
    qemu_bg=$qpid
    sleep 0.5
    timeout 12 gdb -q -batch -x "$cmd" >"$gdb_out" 2>&1
    grc=$?
    kill "$qpid" 2>/dev/null || true
    wait "$qpid" 2>/dev/null || true
    qemu_bg=""
    set -e
    echo "GDB $label rc=$grc"
    cat "$gdb_out"
    LAST_GDB_RC=$grc
}
set -e
run_gdb positive "$S/boot-image.elf" 45531 "$R/gdb-positive.cmd"
check "gdb positive rc" "$LAST_GDB_RC" "0"
if grep -q '^AT_OUT$' "$LOG/gdb-positive.log"; then
    echo "CHECK PASS gdb hit positive out breakpoint"
else
    echo "CHECK FAIL gdb positive breakpoint not hit"
    fail=$((fail + 1))
fi
if grep -q '0x2badb002' "$LOG/gdb-positive.log" && grep -q '0x444f4c42' "$LOG/gdb-positive.log"; then
    echo "CHECK PASS gdb observed runtime handoff magic/version"
else
    echo "CHECK FAIL gdb handoff magic/version not observed"
    fail=$((fail + 1))
fi
run_gdb overflow "$S/overflow-image.elf" 45532 "$R/gdb-overflow.cmd"
check "gdb overflow rc" "$LAST_GDB_RC" "0"
if grep -q '^AT_TRAP_OUT$' "$LOG/gdb-overflow.log"; then
    echo "CHECK PASS gdb hit overflow trap out breakpoint"
else
    echo "CHECK FAIL gdb overflow breakpoint not hit"
    fail=$((fail + 1))
fi

# Warm toolchain after-state / no cold rebuild evidence
{
  echo "warm_dir=$F"
  stat -c 'mtime_ns=%Y size=%s path=%n' "$F" "$F/blood" "$F/std-store/sysroot.k2" "$F/stamp"
  sha256sum "$F/blood" "$F/std-store/sysroot.k2" "$F/stamp"
  echo "freestanding-toolchain entries:"
  ls -la "$T/freestanding-toolchain"
} > "$LOG/warm-after.log"
if diff -u "$LOG/warm-before.log" "$LOG/warm-after.log" > "$LOG/warm-drift.diff"; then
    echo "CHECK PASS warm toolchain unchanged (no cold rebuild)"
else
    echo "CHECK FAIL warm toolchain changed during job"
    cat "$LOG/warm-drift.diff"
    fail=$((fail + 1))
fi

echo "== job summary =="
echo "fail=$fail"
if [ "$fail" -ne 0 ]; then exit 1; fi
exit 0
