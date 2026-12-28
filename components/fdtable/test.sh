#!/bin/bash
# Verification for the portable fdtable candidate. Shell-only static/pin
# checks run first (no compiler); compiler check/lint, VM tests, and the
# standalone direct-x64 build/run follow only through the mandatory heavy gate.
set -eu

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-fdtable}"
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

ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
_bloodos_default="$BLOODOS_CHECKOUT_ROOT"
WORKSPACE_ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$WORKSPACE_ROOT/.bloodos" "$WORKSPACE_ROOT/.bloodos/tmp" "$WORKSPACE_ROOT/.bloodos/cache" "$WORKSPACE_ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "fdtable/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$WORKSPACE_ROOT/.bloodos/tmp"
CACHE_BASE="$WORKSPACE_ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "fdtable/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "fdtable/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$WORKSPACE_ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_FDTABLE_WORK "${BLOODOS_FDTABLE_WORK:-$TMP_BASE/bloodos-fdtable-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_FDTABLE_CACHE "${BLOODOS_FDTABLE_CACHE:-$CACHE_BASE/bloodos-fdtable-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
rm -rf "$WORK" "$CACHE"
mkdir -p "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE/pkgcache"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE" "$CACHE/pkgcache"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "fdtable/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT
run_captured() {
    local log="$1"; shift
    set +e
    "$@" > "$log" 2>&1
    local rc=$?
    set -e
    cat "$log"
    return "$rc"
}
require_file() {
    local path="$1"
    [ -f "$path" ] || { echo "fdtable/test: missing required file $path" >&2; exit 1; }
}
check_sha256() {
    local path="$1" expected="$2" got
    require_file "$path"
    got="$(sha256sum "$path" | cut -d' ' -f1)"
    if [ "$got" != "$expected" ]; then
        echo "fdtable/test: pin mismatch $path: $got != $expected" >&2
        exit 1
    fi
}
normalize_lines() {
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' "$1"
}
check_exact_line() {
    local label="$1" log="$2" expected="$3" got
    got="$(normalize_lines "$log")"
    if [ "$got" != "$expected" ]; then
        echo "fdtable/test: $label output must be exactly [$expected], got [$got]" >&2
        exit 1
    fi
    echo "PASS $label summary exact"
}
fdtable_list_identities() {
    cat <<'EOF'
fdtable.tests.FD_CLOEXEC masks unknown bits and stays per descriptor (depth 0, Direct) native
fdtable.tests.F_DUPFD searches minimum and validates source range and capacity (depth 0, Direct) native
fdtable.tests.attach rejects duplicate VFS handle and independent OFDs do not share offset (depth 0, Direct) native
fdtable.tests.backing VFS revocation is reported by audit and fails closed (depth 0, Direct) native
fdtable.tests.config bounds open close least descriptor and backing handle release (depth 0, Direct) native
fdtable.tests.dup chooses lowest free and close releases only the last reference (depth 0, Direct) native
fdtable.tests.dup shares offset and refs while close-on-exec stays per descriptor (depth 0, Direct) native
fdtable.tests.dup2 and dup3 over the same OFD preserve refs and apply per-fd cloexec (depth 0, Direct) native
fdtable.tests.dup2 overwrites target atomically and invalid source preserves target (depth 0, Direct) native
fdtable.tests.dup2 revoked target fails closed before table or VFS mutation (depth 0, Direct) native
fdtable.tests.dup3 validates flags same descriptor and target generation (depth 0, Direct) native
fdtable.tests.exec closes only cloexec and releases orphaned OFD handles (depth 0, Direct) native
fdtable.tests.exec preflights revoked backing before any teardown mutation (depth 0, Direct) native
fdtable.tests.exec releases shared all-cloexec OFD once and keeps noncloexec (depth 0, Direct) native
fdtable.tests.failed open and attach preserve live VFS handle ownership (depth 0, Direct) native
fdtable.tests.generation reuse stale tokens refcounts and audit stay consistent (depth 0, Direct) native
EOF
}
check_list_log() {
    local log="$1"
    normalize_lines "$log" > "$WORK/test-list.norm"
    [ -s "$WORK/test-list.norm" ] || { echo "fdtable/test: empty test-list output" >&2; exit 1; }
    local want_summary="ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0"
    local got_summary
    got_summary="$(tail -n 1 "$WORK/test-list.norm")"
    if [ "$got_summary" != "$want_summary" ]; then
        echo "fdtable/test: list summary mismatch: last=[$got_summary] expected=[$want_summary]" >&2
        exit 1
    fi
    sed '$d' "$WORK/test-list.norm" > "$WORK/test-list.body"
    if [ "$(sed -n '1p' "$WORK/test-list.body")" = "query-v2 test scope=reaching" ]; then
        sed '1d' "$WORK/test-list.body" > "$WORK/test-list.body.trim"
        mv "$WORK/test-list.body.trim" "$WORK/test-list.body"
    fi
    fdtable_list_identities > "$WORK/test-list.expected"
    if ! cmp -s "$WORK/test-list.body" "$WORK/test-list.expected"; then
        echo "fdtable/test: test-list identity mismatch" >&2
        diff -u "$WORK/test-list.expected" "$WORK/test-list.body" >&2 || true
        exit 1
    fi
    echo "PASS test-list identities=16 summary=$want_summary"
}
check_demo_log() {
    local log="$1" binary="$2" marker
    for marker in \
        "fdtable-demo-x64: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped" \
        "There is no dynamic section in this file." \
        "not a dynamic executable" \
        "ldd_exit=1" \
        "standalone_run_exit=0"; do
        if ! grep -Fq -- "$marker" "$log"; then
            echo "fdtable/test: demo output missing marker '$marker'" >&2
            exit 1
        fi
    done
    local count digest actual
    count="$(grep -Ec '^[0-9a-f]{64}  fdtable-demo-x64$' "$log" || true)"
    if [ "$count" != "1" ]; then
        echo "fdtable/test: demo binary hash lines must be exactly one, found $count" >&2
        exit 1
    fi
    digest="$(grep -E '^[0-9a-f]{64}  fdtable-demo-x64$' "$log" | cut -d' ' -f1)"
    if [ -L "$binary" ] || [ ! -f "$binary" ]; then
        echo "fdtable/test: demo binary missing or symlink: $binary" >&2
        exit 1
    fi
    actual="$(sha256sum "$binary" | cut -d' ' -f1)"
    if [ "$digest" != "$actual" ]; then
        echo "fdtable/test: demo log hash $digest != built binary hash $actual" >&2
        exit 1
    fi
    echo "PASS demo binary hash=$digest markers=ok"
}

cd "$ROOT"

echo "== Shell static/pin checks (no compiler, cheapest first) =="
REQUIRED_FILES="
package.blood
fdtable.blood
fdtable_tests.blood
demo.blood
blood-lint.json
README.md
AGENTS.md
INVARIANTS.md
PROVENANCE.md
REFERENCES.md
PRIMARY-SOURCE.md
FAILURES.md
STATUS.md
HANDOFF.md
UNREACHABLE.md
test.sh
pins.json
references/propagation_grammar.json
references/standalone_glue.json
fixtures/regressions.json
fixtures/ownership_regressions.json
stage/blood-lint.json
stage/demo.blood
stage/fdtable.blood
stage/fdtable_tests.blood
stage/package.blood
stage/vfs.blood
stage/MANIFEST.sha256
stage/stage.json
"
for _required in $REQUIRED_FILES; do
    require_file "$ROOT/$_required"
done
check_sha256 "$ROOT/blood-lint.json" 03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f
check_sha256 "$ROOT/demo.blood" cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a
check_sha256 "$ROOT/fdtable.blood" d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86
check_sha256 "$ROOT/fdtable_tests.blood" 3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada
check_sha256 "$ROOT/package.blood" 5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43
check_sha256 "$ROOT/stage/MANIFEST.sha256" 48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6
check_sha256 "$ROOT/stage/stage.json" 3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895
check_sha256 "$ROOT/stage/vfs.blood" 5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184
check_sha256 "$ROOT/references/propagation_grammar.json" 953d2593c69669fbfeaa06e7e93cd842cdfbbdb73dcaab5f9b52556895a96b03
check_sha256 "$ROOT/references/standalone_glue.json" 8336a8256ffe8aacb837146af218bb7cf396909605a071903b9c4bfb6d7f72c7
check_sha256 "$ROOT/fixtures/regressions.json" b5441fb0a36e3c8156bdfc7c64c0756b818121df13b0f6d302baa7c93ea42475
check_sha256 "$ROOT/fixtures/ownership_regressions.json" e7fd1161045c09652a294e67b7e74435d4391eecdcfdb73cdbbaf60d283c408a
for _f in blood-lint.json demo.blood fdtable.blood fdtable_tests.blood package.blood; do
    if ! cmp -s "$ROOT/$_f" "$ROOT/stage/$_f"; then
        echo "fdtable/test: stage/$_f differs from $_f" >&2
        exit 1
    fi
done
(cd "$ROOT/stage" && sha256sum -c MANIFEST.sha256 >/dev/null) || {
    echo "fdtable/test: stage manifest verification failed" >&2
    exit 1
}
if [ -f "$BLOODOS_CHECKOUT_ROOT/components/vfs/vfs.blood" ]; then
    check_sha256 "$BLOODOS_CHECKOUT_ROOT/components/vfs/vfs.blood" 5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184
    if ! cmp -s "$ROOT/stage/vfs.blood" "$BLOODOS_CHECKOUT_ROOT/components/vfs/vfs.blood"; then
        echo "fdtable/test: stage/vfs.blood differs from published components/vfs/vfs.blood" >&2
        exit 1
    fi
fi
if find "$ROOT" -type f -name '*.py' -print | grep -q .; then
    echo "fdtable/test: .py files remain in this retired Python lane (retired 2026-12-27; preserved under .bloodos/work/python-retired/frozen/):" >&2
    find "$ROOT" -type f -name '*.py' -print >&2
    exit 1
fi
echo "PASS shell static/pin checks"

if [ "${BLOODOS_FDTABLE_STATIC_ONLY:-0}" = "1" ]; then
    echo "fdtable/test: static-only requested; compiler checks skipped"
    exit 0
fi

# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any compiler/toolchain
# or heavy execution. There is no environment-variable or marker bypass; the lightweight
# static-only branch above and the underlying compiler/heavy suite below are preserved.
printf '%s\n' 'fdtable/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
exit 77

if [ ! -x "$BLOOD" ]; then
    echo "fdtable/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

# The pinned compiler refuses a cache inside its detected checkout. Stage lane
# sources in private .bloodos/tmp scratch with an empty scratch .git boundary
# marker; the cache remains under checkout .bloodos/cache, outside the staged
# checkout. Nothing is written to the real repository Git metadata.
STAGE="$WORK/workspace"
cp "$ROOT/stage/fdtable.blood" "$ROOT/stage/fdtable_tests.blood" \
    "$ROOT/stage/demo.blood" "$ROOT/stage/package.blood" \
    "$ROOT/stage/blood-lint.json" "$ROOT/stage/vfs.blood" "$STAGE/"
cd "$STAGE"

echo "== Blood check and lint (pinned $( "$BLOOD" --version 2>/dev/null || echo unknown )) =="
run_captured "$WORK/check.log" "$BLOOD" --db "$WORK/db" check .
check_exact_line "check" "$WORK/check.log" "ok: check"
run_captured "$WORK/lint.log" "$BLOOD" --db "$WORK/db" lint .
check_exact_line "lint" "$WORK/lint.log" "ok: 0 lint findings"
echo "PASS blood check/lint"

echo "== Blood test identities (--list) =="
run_captured "$WORK/test-list.log" "$BLOOD" --db "$WORK/db" test --list .
check_list_log "$WORK/test-list.log"

echo "== Blood tests (VM engine, pure package caps: []) =="
run_captured "$WORK/vm.log" "$BLOOD" --db "$WORK/db" test --engine vm .
check_exact_line "VM" "$WORK/vm.log" "ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0"
echo "PASS blood tests"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "fdtable/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev fdtable.demo.main -o "$WORK/fdtable-demo-x64"
test -x "$WORK/fdtable-demo-x64"
echo "PASS standalone build"

echo "== Standalone direct-x64 deterministic rebuild hash check =="
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev fdtable.demo.main \
    -o "$WORK/fdtable-demo-x64-rebuild"
test -x "$WORK/fdtable-demo-x64-rebuild"
demo_hash="$(sha256sum "$WORK/fdtable-demo-x64" | cut -d" " -f1)"
rebuild_hash="$(sha256sum "$WORK/fdtable-demo-x64-rebuild" | cut -d" " -f1)"
test "$demo_hash" = "$rebuild_hash"
echo "PASS standalone rebuild binary hash matched: $demo_hash"

echo "== Standalone binary properties and run =="
set +e
(
    cd "$WORK"
    file fdtable-demo-x64
    readelf -d fdtable-demo-x64
    readelf -l fdtable-demo-x64
    set +e
    ldd fdtable-demo-x64 2>&1
    ldd_rc=$?
    ./fdtable-demo-x64
    run_rc=$?
    set -e
    echo "ldd_exit=$ldd_rc"
    echo "standalone_run_exit=$run_rc"
    test "$run_rc" -eq 0
    if ! file fdtable-demo-x64 | grep -q "statically linked"; then
        echo "fdtable/test: standalone binary is not static" >&2
        exit 1
    fi
    if ! readelf -d fdtable-demo-x64 | grep -qi "no dynamic section"; then
        echo "fdtable/test: standalone binary has a dynamic section" >&2
        exit 1
    fi
    if readelf -l fdtable-demo-x64 | grep -q "LOAD.*RW"; then
        echo "fdtable/test: standalone binary has a writable load segment" >&2
        exit 1
    fi
    if strings -a fdtable-demo-x64 | grep -Eiq 'libc\.so|ld-linux|glibc'; then
        echo "fdtable/test: standalone binary contains foreign libc strings" >&2
        exit 1
    fi
    sha256sum fdtable-demo-x64
) > "$WORK/demo.log" 2>&1
demo_rc=$?
set -e
cat "$WORK/demo.log"
if [ "$demo_rc" -ne 0 ]; then
    exit "$demo_rc"
fi
check_demo_log "$WORK/demo.log" "$WORK/fdtable-demo-x64"
echo "PASS standalone run and guest-core binary checks"
echo "scope: host VM/static descriptor-table model tests and host-run standalone demo; no kernel/syscall/ABI, concurrency, filesystem, or guest boot"
echo "fdtable/test: all checks passed"
