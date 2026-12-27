#!/bin/bash
# Deferred authorized serial heavy-gate handoff for the init_vfs public package.
# NOT run in this lightweight pass. Run only after preflight:
#   python3 -B coordination/scripts/heavy_job.py preflight
#   python3 -B coordination/scripts/heavy_job.py run -- <public-path>/scripts/run_gated.sh
# Uses checkout-local .bloodos scratch/cache only, private 0700 dirs, and cleans them on exit.
set -euo pipefail
umask 077

LANE="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/.." && pwd -P)"
CHECKOUT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then CHECKOUT="$d"; break; fi
    d="$(dirname -- "$d")"
done
[ -n "$CHECKOUT" ] || { echo "init-vfs: cannot locate checkout root" >&2; exit 2; }
LABEL="init-vfs"

# Fail closed unless already inside the verified heavy-job serial scope.
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || {
    echo "$LABEL: must run through coordination/scripts/heavy_job.py" >&2; exit 2;
}
[ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || {
    echo "$LABEL: serial BLOODOS_BUILD_JOBS=1 missing" >&2; exit 2;
}
uid="$(id -u)"
cg_rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
[ -n "$cg_rel" ] || { echo "$LABEL: cannot observe cgroup v2 membership" >&2; exit 2; }
[ "${cg_rel##*/}" = "bloodos-heavy-${uid}.scope" ] || {
    echo "$LABEL: not inside bloodos-heavy-${uid}.scope" >&2; exit 2;
}
cg="/sys/fs/cgroup/${cg_rel#/}"
[ -d "$cg" ] || { echo "$LABEL: owned cgroup path missing" >&2; exit 2; }
[ "$(cat "$cg/memory.max" 2>/dev/null || true)" = "4294967296" ] || {
    echo "$LABEL: cgroup memory.max is not 4 GiB" >&2; exit 2;
}
[ "$(cat "$cg/memory.high" 2>/dev/null || true)" = "3221225472" ] || {
    echo "$LABEL: cgroup memory.high is not 3 GiB" >&2; exit 2;
}
[ "$(cat "$cg/memory.swap.max" 2>/dev/null || true)" = "0" ] || {
    echo "$LABEL: cgroup memory.swap.max is not 0" >&2; exit 2;
}
[ "$(cat "$cg/pids.max" 2>/dev/null || true)" = "256" ] || {
    echo "$LABEL: cgroup pids.max is not 256" >&2; exit 2;
}

norm_under_bloodos() {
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

TOOL="$(norm_under_bloodos "${BLOODOS_TOOLCHAIN:-$CHECKOUT/.bloodos/toolchains/bloodos-toolchain}" "$CHECKOUT")" || {
    echo "$LABEL: invalid BLOODOS_TOOLCHAIN" >&2; exit 2;
}
WORK="$(norm_under_bloodos "${BLOODOS_INIT_VFS_WORK:-$CHECKOUT/.bloodos/tmp/init-vfs-$$}" "$CHECKOUT")" || {
    echo "$LABEL: invalid work override" >&2; exit 2;
}
CACHE="$(norm_under_bloodos "${BLOODOS_INIT_VFS_CACHE:-$CHECKOUT/.bloodos/cache/init-vfs-$$}" "$CHECKOUT")" || {
    echo "$LABEL: invalid cache override" >&2; exit 2;
}
rm -rf "$WORK" "$CACHE"
mkdir -p "$WORK/tmp" "$WORK/db" "$WORK/home" "$WORK/logs" "$WORK/art" \
    "$WORK/package" "$CACHE/pkgcache" "$CACHE/xdg"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT
chmod 700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/home" "$WORK/logs" \
    "$WORK/art" "$CACHE" "$CACHE/pkgcache" "$CACHE/xdg"
for d in "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/home" "$WORK/logs" \
    "$WORK/art" "$CACHE" "$CACHE/pkgcache" "$CACHE/xdg"; do
    [ "$(stat -c %a "$d")" = "700" ] || { echo "$LABEL: scratch dir not 0700: $d" >&2; exit 2; }
done

# Bind private checkout-local scratch/cache before sourcing env.sh.
export BLOODOS_TOOLCHAIN="$TOOL"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOODOS_TMPDIR="$WORK/tmp"
export HOME="$WORK/home"
export XDG_CACHE_HOME="$CACHE/xdg"
export BLOOD_JOBS=1 BLOOD_THREADS=1 PYTHONDONTWRITEBYTECODE=1
export BLOODOS_SANITIZE_ROOT="$CHECKOUT" BLOODOS_SANITIZE_LANE="$LANE"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
[ -x "$BLOOD" ] || { echo "$LABEL: missing Blood compiler at $BLOOD" >&2; exit 2; }
[ "$BLOOD_CACHE_DIR" = "$CACHE" ] && [ "$BLOOD_PKG_CACHE" = "$CACHE/pkgcache" ] || {
    echo "$LABEL: cache binding escaped private scratch" >&2; exit 2;
}
[ "$TMPDIR" = "$WORK/tmp" ] && [ "$HOME" = "$WORK/home" ] && [ "$XDG_CACHE_HOME" = "$CACHE/xdg" ] || {
    echo "$LABEL: temp/home binding escaped private scratch" >&2; exit 2;
}

sanitize() { python3 -B "$LANE/scripts/sanitize_stream.py"; }
run_log() {
    local name="$1"; shift
    local rc=0
    set +e
    ( cd "$WORK/package" && "$@" ) 2>&1 | sanitize > "$WORK/logs/$name.log"
    rc=${PIPESTATUS[0]}
    set -e
    if grep -q "ignoring cache directory" "$WORK/logs/$name.log"; then
        echo "$LABEL: cache-isolation failure in $name" >&2; exit 2;
    fi
    if [ "$rc" -ne 0 ]; then
        echo "$LABEL: step=$name rc=$rc" >&2; exit "$rc";
    fi
}

bash "$LANE/scripts/check.sh"
test -f "$LANE/stage/.team-init-vfs-public-stage"
( cd "$LANE/stage" && sha256sum -c MANIFEST.sha256 >/dev/null )
python3 -B "$LANE/scripts/privacy_scan.py" --stage-dir "$LANE/stage"
cp -a "$LANE/stage/package/." "$WORK/package/"

run_log version "$BLOOD" --version
run_log check "$BLOOD" --db "$WORK/db" check .
run_log lint "$BLOOD" --db "$WORK/db" lint .
run_log test-list "$BLOOD" --db "$WORK/db" test --list .
python3 -B "$LANE/scripts/check_gate_output.py" list \
    "$WORK/logs/test-list.log" "$LANE/pins.json" | sanitize > "$WORK/logs/identity-check.log"
run_log test-vm timeout 180 "$BLOOD" --db "$WORK/db" test --engine vm .
python3 -B "$LANE/scripts/check_gate_output.py" vm \
    "$WORK/logs/test-vm.log" "$LANE/pins.json" | sanitize > "$WORK/logs/vm-summary-check.log"

DEMO="$WORK/art/init-vfs-demo"
set +e
( cd "$WORK/package" && PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 \
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev init_vfs.demo.main -o "$DEMO" ) \
    2>&1 | sanitize > "$WORK/logs/build.log"
build_rc=${PIPESTATUS[0]}
set -e
[ "$build_rc" -eq 0 ] || { echo "$LABEL: build failed rc=$build_rc" >&2; exit "$build_rc"; }
[ -x "$DEMO" ] || { echo "$LABEL: missing demo binary" >&2; exit 2; }
file "$DEMO" | grep -q "statically linked"
readelf -d "$DEMO" | grep -qi "no dynamic section"
if readelf -l "$DEMO" | grep -q "LOAD.*RW"; then
    echo "$LABEL: standalone binary has writable load segment" >&2; exit 1;
fi
if strings -a "$DEMO" | grep -Eiq 'libc\.so|ld-linux|glibc'; then
    echo "$LABEL: standalone binary contains foreign libc strings" >&2; exit 1;
fi
set +e
( cd "$WORK/art" && PATH="/usr/bin:/bin" ./init-vfs-demo )
run_rc=$?
set -e
[ "$run_rc" -eq 0 ] || { echo "$LABEL: standalone exit $run_rc" >&2; exit 1; }
sha256sum "$DEMO" | sanitize > "$WORK/logs/demo-sha256.txt"
echo "$LABEL gated handoff PASS (host check/lint/VM tests + standalone demo; no booted-OS claim)"
