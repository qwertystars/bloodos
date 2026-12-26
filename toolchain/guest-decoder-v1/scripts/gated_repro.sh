#!/bin/bash
# Fail-closed deferred gated reproduction of the self-contained decoder overlay.
# Exact serial invocation (not run in the lightweight pass):
#   python3 -B coordination/scripts/heavy_job.py run -- \
#     ./toolchain/guest-decoder-v1/scripts/gated_repro.sh
# Refuses direct non-gated invocation before any write. Builds a FRESH emitter
# from the pinned overlay (never reuses a stale binary), runs Blood check,
# real compiler test discovery (--list), test --engine vm with exact 13/13
# receipt, and all 82 frozen regression fixtures + 3 real payloads. Writes
# evidence only under <package>/evidence/gated-runs/.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then ROOT="$d"; break; fi
    d="$(dirname -- "$d")"
done
fail() { printf 'gated_repro: %s\n' "$*" >&2; exit 2; }
[ -n "$ROOT" ] || fail "cannot locate checkout root"
[ "$(CDPATH= cd -- "$LANE" && pwd -P)" = "$LANE" ] || fail "lane path not canonical"
[ -d "$LANE/scripts" ] && [ -f "$LANE/manifest.json" ] || fail "package layout missing"
case "$LANE" in
    "$ROOT/.bloodos/private"|"$ROOT/.bloodos/private/"*) fail "private lane forbidden";;
    "$ROOT/.bloodos/"*) ;;
    "$ROOT/toolchain/guest-decoder-v1") ;;
    *) fail "package must remain at tracked toolchain/guest-decoder-v1 or checkout .bloodos";;
esac

# Fail closed unless running inside the verified heavy-job serial scope.
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || fail "must run through coordination/scripts/heavy_job.py"
[ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || fail "serial BLOODOS_BUILD_JOBS=1 missing"
uid="$(id -u)"
cg_rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
[ -n "$cg_rel" ] || fail "cannot observe cgroup v2 membership"
[ "${cg_rel##*/}" = "bloodos-heavy-${uid}.scope" ] || fail "not inside bloodos-heavy-${uid}.scope"
cg="/sys/fs/cgroup/${cg_rel#/}"
[ -d "$cg" ] || fail "owned cgroup path missing: $cg"
[ "$(cat "$cg/memory.max" 2>/dev/null || true)" = "4294967296" ] || fail "cgroup memory.max is not 4 GiB"
[ "$(cat "$cg/memory.high" 2>/dev/null || true)" = "3221225472" ] || fail "cgroup memory.high is not 3 GiB"
[ "$(cat "$cg/memory.swap.max" 2>/dev/null || true)" = "0" ] || fail "cgroup memory.swap.max is not 0"
[ "$(cat "$cg/pids.max" 2>/dev/null || true)" = "256" ] || fail "cgroup pids.max is not 256"

# Validate repo-local toolchain override fail closed.
TOOL="${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}"
case "$TOOL" in /*) ;; *) fail "BLOODOS_TOOLCHAIN must be absolute";; esac
TOOL_REAL="$(realpath -m -- "$TOOL")" || fail "cannot resolve toolchain"
[ "$TOOL_REAL" = "$TOOL" ] || fail "toolchain path is not canonical"
[ ! -L "$TOOL" ] || fail "toolchain must not be a symlink"
case "$TOOL" in
    "$ROOT/.bloodos"|"$ROOT/.bloodos/"|"$ROOT/.bloodos/private"|"$ROOT/.bloodos/private/"*) fail "forbidden toolchain path";;
    "$ROOT/.bloodos/"*) ;;
    *) fail "toolchain must stay inside checkout .bloodos";;
esac

# Preflight pin/strictness checks before creating scratch or evidence.
python3 -B - "$LANE" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / "scripts"))
import package_lib as pl
problems = pl.verify_package_pins()
if problems:
    print("gated_repro: package pin refusal: " + "; ".join(problems[:4]), file=sys.stderr)
    raise SystemExit(2)
print("gated_repro: package pins verified")
PY
python3 -B "$LANE/scripts/strict_check.py" --root "$ROOT" --require-clean \
    || fail "strict contract/version/pin preflight failed"

SCR="$ROOT/.bloodos/tmp/guest-decoder-v1/gated-run"
case "$SCR" in
    "$ROOT/.bloodos/private"|"$ROOT/.bloodos/private/"*) fail "private scratch forbidden";;
esac
[ ! -L "$ROOT/.bloodos" ] && [ ! -L "$ROOT/.bloodos/tmp" ] && [ ! -L "$ROOT/.bloodos/tmp/guest-decoder-v1" ] \
    || fail "scratch path must not traverse symlinks"
if [ -e "$SCR" ] || [ -L "$SCR" ]; then rm -rf "$SCR"; fi
mkdir -p -m 0700 "$SCR/boot_emit" "$SCR/tmp" "$SCR/cache" \
    "$SCR/db-check" "$SCR/db-test" "$SCR/db-build" "$SCR/db-list" "$SCR/regress-out"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || fail "scratch path escaped checkout .bloodos"
[ ! -e "$SCR/boot-emit" ] || fail "stale emitter output present before build"
trap 'rm -rf "$SCR"' EXIT

cp "$LANE/overlay/toolchain/boot_emit/main.blood" "$SCR/boot_emit/main.blood"
cp "$LANE/overlay/toolchain/boot_emit/x86.blood" "$SCR/boot_emit/x86.blood"
cp "$LANE/overlay/toolchain/boot_emit/x86_decode_tests.blood" "$SCR/boot_emit/x86_decode_tests.blood"
cp "$ROOT/toolchain/boot_emit/package.blood" "$SCR/boot_emit/package.blood"
[ ! -L "$SCR/boot_emit/x86.blood" ] || fail "staged decoder symlinked"
grep -q 'modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8' "$SCR/boot_emit/x86.blood" \
    || fail "staged Blood decoder lacks legacy-prefix GOT guard"

python3 -B - "$LANE" "$SCR/boot_emit" <<'PY'
import hashlib, sys
from pathlib import Path
lane = Path(sys.argv[1]); stage = Path(sys.argv[2])
sys.path.insert(0, str(lane / "scripts"))
import package_lib as pl
m = pl.load_manifest()
want = {
    "main.blood": m["overlay_files"]["toolchain/boot_emit/main.blood"]["sha256"],
    "x86.blood": m["overlay_files"]["toolchain/boot_emit/x86.blood"]["sha256"],
    "x86_decode_tests.blood": m["overlay_files"]["toolchain/boot_emit/x86_decode_tests.blood"]["sha256"],
    "package.blood": m["support_files"]["toolchain/boot_emit/package.blood"]["sha256"],
}
for name, sha in want.items():
    p = stage / name
    if p.is_symlink() or not p.is_file() or pl.sha_path(p) != sha:
        print(f"gated_repro: staged source pin mismatch: {name}", file=sys.stderr)
        raise SystemExit(2)
print("gated_repro: staged boot_emit pins verified")
PY

python3 -B "$LANE/scripts/discovery_check.py" --root "$ROOT" --stage "$SCR/boot_emit" \
    || fail "Blood compiler test discovery preflight failed"

# Reuse only the hash-verified patched freestanding compiler/std-store.
PROV="$( "$ROOT/toolchain/scripts/provision_patched_toolchain.sh" )"
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
[ -x "$PATCHED_BLOOD" ] || fail "provisioned compiler missing"
[ -r "$PATCHED_STD_STORE/sysroot.k2" ] || fail "provisioned std-store missing"
[ "$(sha256sum "$PATCHED_BLOOD" | awk '{print $1}')" = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749" ] \
    || fail "compiler hash mismatch"
[ "$(sha256sum "$PATCHED_STD_STORE/sysroot.k2" | awk '{print $1}')" = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc" ] \
    || fail "std-store hash mismatch"

export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
export XDG_CACHE_HOME="$SCR/cache"
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE || true
export BLOOD_STD_STORE="$PATCHED_STD_STORE"
export BLOOD_JOBS=1 BLOOD_THREADS=1
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"

RUN_ID="${BLOODOS_GATED_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
case "$RUN_ID" in */*|*..*) fail "invalid BLOODOS_GATED_RUN_ID";; esac
EV="$LANE/evidence/gated-runs/$RUN_ID"
[ ! -e "$EV" ] || fail "gated evidence directory already exists"
mkdir -p -m 0700 "$EV"
printf 'run_id=%s\nbase_commit=%s\n' "$RUN_ID" "$(python3 -B -c 'import json,sys;print(json.load(open(sys.argv[1]))["base_git_head"])' "$LANE/manifest.json")" > "$EV/run.txt"
sha256sum "$SCR/boot_emit/main.blood" "$SCR/boot_emit/x86.blood" \
    "$SCR/boot_emit/x86_decode_tests.blood" "$SCR/boot_emit/package.blood" > "$EV/staged-sources.sha256"

cd "$SCR/boot_emit"
printf 'RUN %s --db %s check .\n' "$PATCHED_BLOOD" "$SCR/db-check"
"$PATCHED_BLOOD" --db "$SCR/db-check" check . > "$EV/check.log" 2>&1 \
    || { cat "$EV/check.log" >&2; fail "Blood check failed"; }

# Real compiler discovery: --list must surface the canonical on-disk tests file.
"$PATCHED_BLOOD" --db "$SCR/db-list" test --list . > "$EV/test-list.log" 2>&1 \
    || { cat "$EV/test-list.log" >&2; fail "Blood test --list failed"; }
grep -Fq 'legacy-prefixed FF15 indirect calls reject as noncanonical' "$EV/test-list.log" \
    || { cat "$EV/test-list.log" >&2; fail "Blood --list did not discover x86_decode_tests.blood"; }
grep -Eq '(^|[[:space:]])listed=13([[:space:]]|$)' "$EV/test-list.log" \
    || { cat "$EV/test-list.log" >&2; fail "Blood --list listed != 13"; }
grep -Eq '(^|[[:space:]])picked=13([[:space:]]|$)' "$EV/test-list.log" \
    || { cat "$EV/test-list.log" >&2; fail "Blood --list picked != 13"; }

# Real compiler test execution must discover/run exactly the 13 Blood tests.
"$PATCHED_BLOOD" --db "$SCR/db-test" test --engine vm . > "$EV/test-vm.log" 2>&1 \
    || { cat "$EV/test-vm.log" >&2; fail "Blood test --engine vm failed"; }
grep -Eq 'picked=13[[:space:]]+executed=13[[:space:]]+passed=13[[:space:]]+failed=0[[:space:]]+skipped=0[[:space:]]+refused=0' "$EV/test-vm.log" \
    || { cat "$EV/test-vm.log" >&2; fail "Blood test receipt is not exact 13/13"; }

# Strict stale-emitter refusal: require a freshly created non-symlink binary.
[ ! -e "$SCR/boot-emit" ] && [ ! -L "$SCR/boot-emit" ] \
    || fail "stale emitter exists before fresh build"
"$PATCHED_BLOOD" --db "$SCR/db-build" build --dev boot.emit.main -o "$SCR/boot-emit" \
    > "$EV/build-emit.log" 2>&1 \
    || { cat "$EV/build-emit.log" >&2; fail "fresh boot-emit build failed"; }
[ -f "$SCR/boot-emit" ] && [ ! -L "$SCR/boot-emit" ] && [ -x "$SCR/boot-emit" ] \
    || fail "fresh boot-emit missing/symlinked/non-executable"
sha256sum "$SCR/boot-emit" > "$EV/emitter.sha256"
# Re-verify staged sources unchanged by build (rejects stale/mutated emitter source).
python3 -B - "$LANE" "$SCR/boot_emit" <<'PY'
import sys
from pathlib import Path
lane = Path(sys.argv[1]); stage = Path(sys.argv[2])
sys.path.insert(0, str(lane / "scripts"))
import package_lib as pl
m = pl.load_manifest()
for rel, name in (
    ("toolchain/boot_emit/main.blood", "main.blood"),
    ("toolchain/boot_emit/x86.blood", "x86.blood"),
    ("toolchain/boot_emit/x86_decode_tests.blood", "x86_decode_tests.blood"),
):
    p = stage / name
    if p.is_symlink() or not p.is_file() or pl.sha_path(p) != m["overlay_files"][rel]["sha256"]:
        print(f"gated_repro: staged source changed during build: {name}", file=sys.stderr)
        raise SystemExit(2)
PY

# Strict fixture harness: 82 frozen cases + 3 real/published payloads; a stale emitter
# without the GOT legacy-prefix guard fails the 15 negative prefix fixtures.
python3 -B "$LANE/scripts/run_regressions.py" "$SCR/boot-emit" "$SCR/regress-out" \
    --root "$ROOT" --log "$EV/regressions.log" > "$EV/regressions.stdout" 2>&1 \
    || { cat "$EV/regressions.stdout" >&2; fail "built-emitter regression harness failed"; }
grep -Eq '^released_decoder_regressions: 85/85$' "$EV/regressions.log" \
    || { cat "$EV/regressions.log" >&2; fail "regression receipt is not exact 85/85"; }

printf 'PASS gated_repro run_id=%s emitter_sha256=%s evidence=%s\n' \
    "$RUN_ID" "$(awk '{print $1}' "$EV/emitter.sha256")" "${EV#$ROOT/}"
printf 'gated_repro: PASS\n'
