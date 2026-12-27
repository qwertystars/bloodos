#!/bin/bash
# Deferred authorized serial heavy-gate handoff for team-init-vfs-final-review.
# NOT run in this lightweight pass. Run only after preflight:
#   python3 -B coordination/scripts/heavy_job.py preflight
#   python3 -B coordination/scripts/heavy_job.py run -- \
#     ./.bloodos/work/team-init-vfs-final-review/scripts/run_gated.sh
# Uses checkout-local .bloodos scratch/cache only and cleans them on exit.
set -euo pipefail

LANE="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/.." && pwd -P)"
CHECKOUT="$(CDPATH= cd -- "$LANE/../../.." && pwd -P)"
LABEL="init-vfs-final-review"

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
    echo "$LABEL: invalid BLOODOS_TOOLCHAIN" >&2
    exit 2
}
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
[ -x "$BLOOD" ] || { echo "$LABEL: missing Blood compiler at $BLOOD" >&2; exit 2; }

WORK="$(norm_under_bloodos "${BLOODOS_INIT_VFS_FINAL_REVIEW_WORK:-$CHECKOUT/.bloodos/tmp/team-init-vfs-final-review-$$}" "$CHECKOUT")" || {
    echo "$LABEL: invalid work override" >&2
    exit 2
}
CACHE="$(norm_under_bloodos "${BLOODOS_INIT_VFS_FINAL_REVIEW_CACHE:-$CHECKOUT/.bloodos/cache/team-init-vfs-final-review-$$}" "$CHECKOUT")" || {
    echo "$LABEL: invalid cache override" >&2
    exit 2
}
rm -rf "$WORK" "$CACHE"
mkdir -p -m 0700 "$WORK/tmp" "$WORK/db" "$CACHE/pkgcache"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
export PYTHONDONTWRITEBYTECODE=1

bash "$LANE/scripts/check.sh"
test -f "$LANE/stage/.team-init-vfs-final-review-stage"
( cd "$LANE/stage" && sha256sum -c MANIFEST.sha256 >/dev/null )
if grep -R -n -E '/home/|/<user>|'"$CHECKOUT" "$LANE/stage" >/dev/null 2>&1; then
    echo "$LABEL: portable stage contains host path" >&2
    exit 2
fi
if grep -R -n -E '\.bloodos/' "$LANE/stage/package" >/dev/null 2>&1; then
    echo "$LABEL: portable stage package contains .bloodos path" >&2
    exit 2
fi
cp -a "$LANE/stage/package" "$WORK/package"
cd "$WORK/package"

"$BLOOD" --version
"$BLOOD" --db "$WORK/db" check .
"$BLOOD" --db "$WORK/db" lint .
"$BLOOD" --db "$WORK/db" test --engine vm .

DEMO="$WORK/init-vfs-demo"
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev init_vfs.demo.main -o "$DEMO"
test -x "$DEMO"
file "$DEMO" | grep -q "statically linked"
readelf -d "$DEMO" | grep -qi "no dynamic section"
if readelf -l "$DEMO" | grep -q "LOAD.*RW"; then
    echo "$LABEL: standalone binary has writable load segment" >&2
    exit 1
fi
if strings -a "$DEMO" | grep -Eiq 'libc\.so|ld-linux|glibc'; then
    echo "$LABEL: standalone binary contains foreign libc strings" >&2
    exit 1
fi
PATH="/usr/bin:/bin" "$DEMO"
sha256sum "$DEMO"
echo "$LABEL gated handoff PASS (host check/lint/VM tests + standalone demo; no booted-OS claim)"
