#!/bin/bash
# Independent verification harness for components/ipc/.
#
# Uses only verification/ipc/ inputs plus the preserved cached Blood v0.0.23
# compiler. All compiler cache and staged workspace live in private scratch under
# checkout .bloodos/{tmp,cache}/bloodos-ipc-verify-*/ and are removed on exit.
# No component, verification evidence, or shared toolchain cache is modified.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any scratch write or
# external tool invocation. There is no environment-variable or marker bypass; the
# underlying verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'verification/ipc/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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
    [ ! -L "$_d" ] || { echo "verification/ipc: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/ipc: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/ipc: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_IPC_VERIFY_WORK "${BLOODOS_IPC_VERIFY_WORK:-$TMP_BASE/bloodos-ipc-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_IPC_VERIFY_CACHE "${BLOODOS_IPC_VERIFY_CACHE:-$CACHE_BASE/bloodos-ipc-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
STAGE="$WORK/workspace"
if [ ! -x "$BLOOD" ]; then
    echo "verification/ipc: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi
for _f in \
    "$REPO/components/ipc/ipc.blood" \
    "$REPO/components/ipc/package.blood" \
    "$REPO/components/ipc/demo.blood" \
    "$REPO/components/ipc/blood-lint.json" \
    "$REPO/verification/ipc/tests/independent_tests.blood"; do
    [ -f "$_f" ] || { echo "verification/ipc: missing input $_f" >&2; exit 2; }
done

cleanup() { rm -rf -- "$WORK" "$CACHE"; }
trap cleanup EXIT
rm -rf -- "$WORK" "$CACHE"
mkdir -p -m 0700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE" "$CACHE/pkgcache"
chmod go-w "$CACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/ipc: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

echo "== pinned compiler =="
"$BLOOD" --version

echo "== shell-native lightweight static check =="
grep -Fq 'namespace ipc;' "$REPO/components/ipc/ipc.blood" \
    || { echo "verification/ipc: ipc.blood missing namespace ipc;" >&2; exit 1; }
grep -Fq 'entry: "ipc.demo.main"' "$REPO/components/ipc/package.blood" \
    || { echo "verification/ipc: package.blood missing demo entry" >&2; exit 1; }
grep -Fq 'caps: []' "$REPO/components/ipc/package.blood" \
    || { echo "verification/ipc: package.blood must keep caps: []" >&2; exit 1; }
grep -Eq 'pub fn main\(\)[[:space:]]*->[[:space:]]*u8' "$REPO/components/ipc/demo.blood" \
    || { echo "verification/ipc: demo.blood missing standalone main" >&2; exit 1; }
[ "$(grep -cE '^test "' "$REPO/components/ipc/ipc_tests.blood")" -ge 9 ] \
    || { echo "verification/ipc: ipc_tests.blood expected at least 9 tests" >&2; exit 1; }
# Reduced coverage note: the retired components/ipc/scripts/static_check.py
# additionally checked delimiter balance, unique public operations, and test
# wiring. Those Python checks are not invoked by this lane.

echo "== source and independent-test hashes =="
sha256sum \
    "$REPO/components/ipc/AGENTS.md" \
    "$REPO/components/ipc/README.md" \
    "$REPO/components/ipc/ipc.blood" \
    "$REPO/components/ipc/ipc_tests.blood" \
    "$REPO/components/ipc/package.blood" \
    "$REPO/components/ipc/demo.blood" \
    "$REPO/components/ipc/blood-lint.json" \
    "$REPO/verification/ipc/tests/independent_tests.blood"

echo "== static boundary scan =="
if ! awk '
function clean(line,    i, n, c, nxt, out, instr, esc) {
    out = ""; instr = 0; esc = 0; n = length(line); i = 1
    while (i <= n) {
        c = substr(line, i, 1)
        if (instr) {
            if (esc) { esc = 0 }
            else if (c == "\\") { esc = 1 }
            else if (c == "\"") { instr = 0 }
            out = out " "
            i++
            continue
        }
        nxt = (i < n) ? substr(line, i + 1, 1) : ""
        if (c == "/" && nxt == "/") break
        if (c == "\"") { instr = 1; out = out " "; i++; continue }
        out = out c
        i++
    }
    return out
}
{
    code = clean($0)
    if (code ~ /(^|[^A-Za-z0-9_])(std\.|Vec|Box|String|extern|ffi|asm|libc|unsafe|syscall|include_str|include_bytes)([^A-Za-z0-9_]|$)/) {
        printf "%s:%d:%s\n", FILENAME, FNR, code
        bad = 1
    }
}
END { exit bad ? 1 : 0 }
' \
    "$REPO/components/ipc/ipc.blood" \
    "$REPO/components/ipc/demo.blood" \
    "$REPO/components/ipc/package.blood" \
    "$REPO/verification/ipc/tests/independent_tests.blood"; then
    echo "verification/ipc: forbidden foreign/libc/asm/heap pattern" >&2
    exit 1
fi
grep -n 'caps: \[\]' "$REPO/components/ipc/package.blood"

cp "$REPO/components/ipc/ipc.blood" "$REPO/components/ipc/package.blood" \
    "$REPO/components/ipc/demo.blood" "$REPO/components/ipc/blood-lint.json" "$STAGE/"
cp "$REPO/verification/ipc/tests/independent_tests.blood" "$STAGE/"

echo "== blood check staged component plus independent tests =="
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
echo "scope: deterministic host Blood VM model tests against published components/ipc; not kernel, syscall ABI, concurrency, booted-OS, or security-enforcement evidence"
echo "covered: attenuated/stale handles, cross-endpoint slot reuse, bounded quotas/table limits, revoked blocked waits, cancel interleavings, teardown-fault atomicity"
echo "private_work=$WORK (removed on exit)"
echo "private_cache=$CACHE (removed on exit)"
