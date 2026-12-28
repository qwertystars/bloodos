#!/bin/bash
# Independent verification harness for components/serial/.
#
# Uses only verification/serial/ inputs plus the pinned cached Blood v0.0.23
# compiler. All compiler cache and staged workspace live in private scratch under
# checkout .bloodos/{tmp,cache}/bloodos-serial-verify-*/ and are removed on exit.
# No component source, serial-port hardware, verification evidence, or shared
# toolchain cache is accessed or modified.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any scratch write or
# external tool invocation. There is no environment-variable or marker bypass; the
# underlying verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'verification/serial/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
exit 77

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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "$BLOODOS_LABEL: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "$BLOODOS_LABEL: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "$BLOODOS_LABEL: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_SERIAL_VERIFY_WORK "${BLOODOS_SERIAL_VERIFY_WORK:-$TMP_BASE/bloodos-serial-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_SERIAL_VERIFY_CACHE "${BLOODOS_SERIAL_VERIFY_CACHE:-$CACHE_BASE/bloodos-serial-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
STAGE="$WORK/workspace"
if [ ! -x "$BLOOD" ]; then
    echo "$BLOODOS_LABEL: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi
for _f in \
    "$REPO/components/serial/serial.blood" \
    "$REPO/components/serial/test_transport.blood" \
    "$REPO/components/serial/package.blood" \
    "$REPO/components/serial/demo.blood" \
    "$REPO/components/serial/blood-lint.json" \
    "$REPO/verification/serial/tests/independent_tests.blood"; do
    [ -f "$_f" ] || { echo "$BLOODOS_LABEL: missing input $_f" >&2; exit 2; }
done

cleanup() { rm -rf -- "$WORK" "$CACHE"; }
trap cleanup EXIT
rm -rf -- "$WORK" "$CACHE"
mkdir -p -m 0700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$STAGE" "$CACHE" "$CACHE/pkgcache"
chmod go-w "$CACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "$BLOODOS_LABEL: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
# The pinned compiler rejects an explicit cache path inside the enclosing checkout; keep the
# private per-job cache under .bloodos via XDG_CACHE_HOME and clear inherited cache overrides.
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
export XDG_CACHE_HOME="$CACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

echo "== pinned compiler =="
"$BLOOD" --version

echo "== component and independent-test hashes =="
(
    cd "$REPO"
    sha256sum \
        components/serial/AGENTS.md \
        components/serial/README.md \
        components/serial/REFERENCES.md \
        components/serial/serial.blood \
        components/serial/test_transport.blood \
        components/serial/package.blood \
        components/serial/demo.blood \
        components/serial/blood-lint.json \
        verification/serial/tests/independent_tests.blood
)

echo "== static boundary scan =="
if ! python3 -B - \
    "$REPO/components/serial/serial.blood" \
    "$REPO/components/serial/test_transport.blood" \
    "$REPO/components/serial/demo.blood" \
    "$REPO/components/serial/package.blood" \
    "$REPO/verification/serial/tests/independent_tests.blood" <<'PY'
import re
import sys
from pathlib import Path

pattern = re.compile(r"std\.os\.Libc|\bextern\b|\bffi\b|\basm\b|\bVec\b|\bBox\b|\bString\b")
hits = []
for raw in sys.argv[1:]:
    path = Path(raw)
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split("//", 1)[0]
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
        if pattern.search(code):
            hits.append(f"{raw}:{line_no}:{code}")
if hits:
    print("\n".join(hits), file=sys.stderr)
    raise SystemExit(1)
PY
then
    echo "$BLOODOS_LABEL: forbidden foreign/libc/asm/heap pattern" >&2
    exit 1
fi
grep -n 'caps: \[\]' "$REPO/components/serial/package.blood"

cp "$REPO/components/serial/serial.blood" \
    "$REPO/components/serial/test_transport.blood" \
    "$REPO/components/serial/package.blood" \
    "$REPO/components/serial/demo.blood" \
    "$REPO/components/serial/blood-lint.json" "$STAGE/"
cp "$REPO/verification/serial/tests/independent_tests.blood" "$STAGE/"

echo "== blood check staged serial plus independent tests =="
(
    cd "$STAGE"
    "$BLOOD" --db "$WORK/db" check .
)
echo "== blood test --list independent tests =="
(
    cd "$STAGE"
    "$BLOOD" --db "$WORK/db" test --list .
)
echo "== blood test --engine vm independent tests =="
(
    cd "$STAGE"
    "$BLOOD" --db "$WORK/db" test --engine vm .
)

echo "== recorded evidence =="
echo "scope: deterministic host Blood VM model tests against published components/serial; not port I/O, timing, QEMU, real-hardware, kernel, booted-OS, or baud-accuracy evidence"
echo "covered: exact 12-access init order, DLAB latches and clear routing, MCR 0x0b bits, scratch-mismatch stop, bounded timeout/error/degraded edges, THRE-only partial TX acceptance, TEMT flush, RX byte/error/timeout, exact readiness schema lines and atomic short-buffer refusal"
echo "private_work=<private-work> (removed on exit)"
echo "private_cache=<private-cache> (removed on exit)"
