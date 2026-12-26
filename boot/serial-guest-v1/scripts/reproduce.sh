#!/usr/bin/env bash
# Heavy-gated warm-toolchain reproduction/acceptance for tracked serial-guest-v1 overlay.
# Self-gates through coordination/scripts/heavy_job.py with fresh preflight. Requires QEMU
# 10.2.1 and the exact pinned warm compiler/std-store cache; never cold-provisions and never
# modifies tracked artifacts, pins, v3/v2 files or profiles. All outputs go to the scratch
# directory argument (must be inside checkout .bloodos, default .bloodos/tmp/serial-guest-v1-repro).
set -uo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
BASE="$(CDPATH= cd -- "$HERE/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$BASE/../.." && pwd -P)"

OUT_ARG="${1:-$ROOT/.bloodos/tmp/serial-guest-v1-repro}"
case "$OUT_ARG" in
  /*) _out="$OUT_ARG" ;;
  *) case "/$OUT_ARG/" in *"/../"*|*"/./"*) echo "invalid output path" >&2; exit 2;; esac
     _out="$ROOT/$OUT_ARG" ;;
esac
case "/$_out/" in *"/../"*|*"/./"*) echo "invalid output path" >&2; exit 2;; esac
OUT="$(realpath -m -- "$_out")" || { echo "cannot resolve output path" >&2; exit 2; }
case "$OUT" in
  "$ROOT/.bloodos"|"$ROOT/.bloodos/"|"$ROOT/.bloodos/private"|"$ROOT/.bloodos/private/"*)
    echo "output must be a scratch subdirectory inside checkout .bloodos" >&2; exit 2;;
  "$ROOT/.bloodos/"*) ;;
  *) echo "output must stay inside checkout .bloodos" >&2; exit 2;;
esac

if [ "${BLOODOS_HEAVY_SERIAL:-}" != "1" ]; then
  mkdir -p "$OUT"
  python3 -B "$ROOT/coordination/scripts/heavy_job.py" preflight > "$OUT/preflight.log" 2>&1 || {
    cat "$OUT/preflight.log"; exit 79;
  }
  exec python3 -B "$ROOT/coordination/scripts/heavy_job.py" run -- "$0" "$OUT"
fi

set -u
EVD="$OUT"
WORK="$OUT/work"
ART="$BASE/artifacts"
PIN="$BASE/expected-sha256sums.serial-guest-v1"
INPUT_MAN="$BASE/provenance/inputs.sha256"
TOOL="$ROOT/.bloodos/toolchains/bloodos-toolchain"
WARM="$TOOL/freestanding-toolchain/c2db3cd77746466d-18d244b5a0ae0c4c"
BLOOD="$WARM/blood"
STORE="$WARM/std-store-tmp"
if [ -d "$WARM/std-store" ]; then STORE="$WARM/std-store"; fi

mkdir -p "$EVD" "$WORK"
rm -rf "$WORK"
mkdir -p "$WORK"

echo "== warm toolchain provenance ==" | tee "$EVD/toolchain-provenance.log"
[ -x "$BLOOD" ] && [ -r "$STORE/sysroot.k2" ] && [ -r "$WARM/stamp" ] || {
  echo "missing warm toolchain cache; cold rebuild deferred" | tee -a "$EVD/toolchain-provenance.log"; exit 2;
}
for spec in "patch_sha256=c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0" \
            "source_tarball_sha256=18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178" \
            "seed_compiler_sha256=94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654" \
            "compiler_sha256=5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"; do
  grep -qx "$spec" "$WARM/stamp" || { echo "stamp mismatch: $spec" | tee -a "$EVD/toolchain-provenance.log"; exit 2; }
done
[ "$(sha256sum "$BLOOD" | awk '{print $1}')" = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749" ] || {
  echo "warm compiler hash mismatch" | tee -a "$EVD/toolchain-provenance.log"; exit 2;
}
[ "$(sha256sum "$STORE/sysroot.k2" | awk '{print $1}')" = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc" ] || {
  echo "warm std-store hash mismatch" | tee -a "$EVD/toolchain-provenance.log"; exit 2;
}
echo "PASS warm cache stamp/compiler/std-store exact; no cold build" | tee -a "$EVD/toolchain-provenance.log"

( cd "$ART" && sha256sum -c "$PIN" ) > "$EVD/input-provenance-before-build.log" 2>&1
prov_rc=$?
echo "artifact_pin_before_build_rc=$prov_rc"
[ "$prov_rc" -eq 0 ] || { echo "published artifact pin mismatch" >&2; exit 2; }
( cd "$ROOT" && sha256sum -c "$INPUT_MAN" ) >> "$EVD/input-provenance-before-build.log" 2>&1
prov_rc=$?
[ "$prov_rc" -eq 0 ] || { echo "input provenance mismatch" >&2; exit 2; }

stage_fresh() {
  local dir="$1"
  python3 -B "$BASE/scripts/stage_isolated.py" --stage-dir "$dir" --quiet || return 1
}

run_build() {
  local stage="$1" version="$2" log="$3"
  local bw="$stage/.bloodos/tmp/boot-keep"
  rm -rf "$bw"
  BLOODOS_WORKSPACE_ROOT="$stage" \
  BLOODOS_TOOLCHAIN="$TOOL" \
  BLOODOS_BOOT_WORK="$bw" \
  BLOODOS_BOOT_KEEP_WORK=1 \
  BLOODOS_BOOT_ARTIFACT_VERSION="$version" \
    "$stage/boot/test.sh" > "$log" 2>&1
  return $?
}

copy_build_outputs() {
  local stage="$1" dest="$2" logname="$3"
  local S
  S="$(find "$stage/.bloodos/tmp/boot-keep" -maxdepth 1 -type d -name 'run-*' | head -n 1)"
  [ -n "$S" ] || { echo "missing build scratch for $dest"; return 1; }
  rm -rf "$dest"; mkdir -p "$dest"
  cp "$S/boot-image.elf" "$S/kernel-payload.elf" "$dest/"
  cp "$S/boot-emit" "$dest/" 2>/dev/null || true
  mkdir -p "$dest/logs"
  find "$S" -maxdepth 2 -type f \( -name '*.log' -o -name '*.out' -o -name '*.stderr' -o -name '*.err' \) -print0 | while IFS= read -r -d '' f; do
    rel="${f#$S/}"
    mkdir -p "$dest/logs/$(dirname "$rel")"
    cp "$f" "$dest/logs/$rel"
  done
  echo "$S" > "$dest/scratch-path.txt"
  echo "$stage" > "$dest/stage-path.txt"
  cp "$logname" "$dest/boot-test.log"
}

check_v3_expected_failures() {
  local log="$1"
  local unexpected
  unexpected="$(grep '^FAIL' "$log" | grep -Ev \
    '^FAIL artifact namespace/pin separation \(v3\)$|^FAIL candidate (boot-image|kernel-payload)\.elf does not match v3 pin$|^FAIL artifact hashes differ from pinned boot/expected-sha256sums\.v3$' || true)"
  [ -z "$unexpected" ]
}

stage_fresh "$WORK/repro-a" > "$EVD/stage-a.log" 2>&1 || { echo "stage A failed"; cat "$EVD/stage-a.log"; exit 1; }
run_build "$WORK/repro-a" v3 "$EVD/build-a.log"
rc_a=$?
echo "build_a_rc=$rc_a (expected preserved v3 pin refusal with new serial candidate)"
if [ "$rc_a" -ne 1 ] || ! grep -q "artifact hashes differ from pinned boot/expected-sha256sums.v3" "$EVD/build-a.log" \
   || ! check_v3_expected_failures "$EVD/build-a.log"; then
  echo "build A did not fail only on preserved v3 namespace/pin mismatch"; exit 1
fi
copy_build_outputs "$WORK/repro-a" "$EVD/build-a" "$EVD/build-a.log" || exit 1
rm -rf "$WORK/repro-a"
( cd "$EVD/build-a" && sha256sum boot-image.elf kernel-payload.elf > SHA256SUMS && sha256sum -c "$PIN" ) || {
  echo "build A differs from published serial-guest-v1 artifacts"; exit 1;
}

stage_fresh "$WORK/repro-b" > "$EVD/stage-b.log" 2>&1 || { echo "stage B failed"; cat "$EVD/stage-b.log"; exit 1; }
run_build "$WORK/repro-b" v3 "$EVD/build-b.log"
rc_b=$?
echo "build_b_rc=$rc_b (expected preserved v3 pin refusal with new serial candidate)"
if [ "$rc_b" -ne 1 ] || ! grep -q "artifact hashes differ from pinned boot/expected-sha256sums.v3" "$EVD/build-b.log" \
   || ! check_v3_expected_failures "$EVD/build-b.log"; then
  echo "build B did not fail only on preserved v3 namespace/pin mismatch"; exit 1
fi
copy_build_outputs "$WORK/repro-b" "$EVD/build-b" "$EVD/build-b.log" || exit 1
rm -rf "$WORK/repro-b"
( cd "$EVD/build-b" && sha256sum boot-image.elf kernel-payload.elf > SHA256SUMS && sha256sum -c "$PIN" ) || {
  echo "build B differs from published serial-guest-v1 artifacts"; exit 1;
}
if ! cmp -s "$EVD/build-a/boot-image.elf" "$EVD/build-b/boot-image.elf" \
   || ! cmp -s "$EVD/build-a/kernel-payload.elf" "$EVD/build-b/kernel-payload.elf"; then
  echo "independent fresh-staging builds differ"; exit 1
fi
echo "PASS independent fresh-staging A/B builds match byte-for-byte and match published artifacts" > "$EVD/repro-result.txt"

stage_fresh "$WORK/repro-c" > "$EVD/stage-c.log" 2>&1 || { echo "stage C failed"; cat "$EVD/stage-c.log"; exit 1; }
run_build "$WORK/repro-c" serial-guest-v1 "$EVD/build-c.log"
rc_c=$?
echo "build_c_rc=$rc_c (expected 0: strict serial-guest-v1 acceptance/publication)"
copy_build_outputs "$WORK/repro-c" "$EVD/build-c" "$EVD/build-c.log" || exit 1
mkdir -p "$EVD/build-c/published-serial-guest-v1"
cp "$WORK/repro-c/boot/out/serial-guest-v1/boot-image.elf" \
   "$WORK/repro-c/boot/out/serial-guest-v1/kernel-payload.elf" \
   "$WORK/repro-c/boot/out/serial-guest-v1/SHA256SUMS" \
   "$EVD/build-c/published-serial-guest-v1/"
if [ "$rc_c" -ne 0 ] || ! grep -q "boot/test: 91 passed, 0 failed" "$EVD/build-c.log"; then
  echo "serial-guest-v1 strict acceptance failed"; exit 1
fi
cmp -s "$ART/boot-image.elf" "$EVD/build-c/published-serial-guest-v1/boot-image.elf" || { echo "published boot-image mismatch"; exit 1; }
cmp -s "$ART/kernel-payload.elf" "$EVD/build-c/published-serial-guest-v1/kernel-payload.elf" || { echo "published payload mismatch"; exit 1; }
cmp -s "$ART/SHA256SUMS" "$EVD/build-c/published-serial-guest-v1/SHA256SUMS" || { echo "published manifest mismatch"; exit 1; }
cmp -s "$ROOT/boot/expected-sha256sums.v3" "$WORK/repro-c/boot/expected-sha256sums.v3" || { echo "v3 pin changed in stage!"; exit 1; }
cmp -s "$ROOT/boot/out/v3/SHA256SUMS" "$WORK/repro-c/boot/out/v3/SHA256SUMS" || { echo "v3 out manifest changed in stage!"; exit 1; }
echo "PASS strict serial-guest-v1 acceptance/publication; v3 pins/artifacts untouched" > "$EVD/acceptance-result.txt"

SC="$EVD/build-c"
timeout 8 qemu-system-x86_64 -m 64M -kernel "$SC/boot-image.elf" -display none \
  -serial "file:$EVD/com1-capture.log" \
  -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot \
  > "$EVD/com1-capture.stdout.log" 2> "$EVD/com1-capture.stderr.log"
cap_rc=$?
echo "com1_capture_qemu_rc=$cap_rc bytes=$(wc -c < "$EVD/com1-capture.log")" > "$EVD/com1-capture-result.txt"
if [ "$cap_rc" -ne 85 ] || [ "$(wc -c < "$EVD/com1-capture.log")" -ne 146 ]; then
  echo "COM1 capture check failed"; exit 1
fi
objdump -d "$SC/kernel-payload.elf" > "$EVD/kernel-payload.disasm" 2>/dev/null || true
python3 -B "$BASE/scripts/extract_mailbox_arms.py" "$EVD/kernel-payload.disasm" \
  "$EVD/mailbox-read-arm-disasm.txt" "$EVD/mailbox-write-arm-disasm.txt" > "$EVD/arm-extract.log" 2>&1 || {
  echo "arm extraction failed"; cat "$EVD/arm-extract.log"; exit 1;
}
bash "$BASE/scripts/run_controls.sh" "$EVD" "$WORK/repro-c" "$SC" "$BLOOD" "$STORE" > "$EVD/run-controls.log" 2>&1
ctl_rc=$?
echo "controls_rc=$ctl_rc"
if [ "$ctl_rc" -ne 0 ]; then echo "controls failed"; cat "$EVD/run-controls.log"; fi

python3 -B "$BASE/scripts/check_source.py" > "$EVD/check-source.log" 2>&1
cs_rc=$?
python3 -B "$BASE/scripts/verify_serial_v1_evidence.py" \
  --artifact-dir "$ART" --pin "$PIN" \
  --capture "$EVD/com1-capture.log" \
  --read-disasm "$EVD/mailbox-read-arm-disasm.txt" \
  --write-disasm "$EVD/mailbox-write-arm-disasm.txt" \
  --serial-source "$ROOT/components/serial/serial.blood" \
  --root "$ROOT" \
  --input-manifest "$INPUT_MAN" > "$EVD/verify-serial-v1-evidence.log" 2>&1
ver_rc=$?
mkdir -p "$EVD/cross"
python3 -B "$BASE/scripts/cross_version_controls.py" "$WORK/repro-c" \
  "$WORK/repro-c/boot/out/serial-guest-v1" "$EVD/cross" > "$EVD/cross-version-controls.log" 2>&1
cross_rc=$?
( cd "$ROOT" && sha256sum -c "$INPUT_MAN" ) > "$EVD/input-provenance-final.log" 2>&1
prov_final_rc=$?
( cd "$ART" && sha256sum -c "$PIN" ) >> "$EVD/input-provenance-final.log" 2>&1
art_final_rc=$?
{
  echo "# serial-guest-v1 tracked overlay inputs"
  cat "$INPUT_MAN"
  echo "# accepted artifacts"
  ( cd "$ART" && sha256sum boot-image.elf kernel-payload.elf SHA256SUMS )
  sha256sum "$PIN" "$BASE/evidence/com1-capture.log"
  echo "# warm toolchain"
  echo "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749  warm/blood"
  echo "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc  warm/std-store/sysroot.k2"
} > "$EVD/source-and-artifact-hashes.txt"
rm -rf "$WORK/repro-c"

final_ok=1
[ "$rc_c" -eq 0 ] || final_ok=0
[ "$ctl_rc" -eq 0 ] || final_ok=0
[ "$cs_rc" -eq 0 ] || final_ok=0
[ "$ver_rc" -eq 0 ] || final_ok=0
[ "$cross_rc" -eq 0 ] || final_ok=0
[ "$prov_final_rc" -eq 0 ] || final_ok=0
[ "$art_final_rc" -eq 0 ] || final_ok=0
echo "final_ok=$final_ok"
exit $((final_ok == 1 ? 0 : 1))
