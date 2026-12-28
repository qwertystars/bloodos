#!/bin/bash
# Verification for the components/pipe public candidate. Shell static/pin checks run first;
# Blood check/lint, VM tests, and the standalone direct-x64 build/run follow through the heavy gate.
# No Python invocation remains in this lane.
set -eu

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-pipe}"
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
    [ ! -L "$_d" ] || { echo "pipe/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$WORKSPACE_ROOT/.bloodos/tmp"
CACHE_BASE="$WORKSPACE_ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "pipe/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "pipe/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$WORKSPACE_ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_PIPE_WORK "${BLOODOS_PIPE_WORK:-$TMP_BASE/bloodos-pipe-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_PIPE_CACHE "${BLOODOS_PIPE_CACHE:-$CACHE_BASE/bloodos-pipe-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
rm -rf "$WORK" "$CACHE"
mkdir -p "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE/pkgcache"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE" "$CACHE/pkgcache"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "pipe/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT

cd "$ROOT"

static_fail() {
    echo "pipe/static: FAIL $*" >&2
    exit 1
}

require_file() {
    local rel="$1"
    [ -f "$rel" ] && [ ! -L "$rel" ] || static_fail "missing/symlinked required file: $rel"
}

echo "== Shell static source and pin checks (no compiler) =="

for f in \
    README.md INVARIANTS.md REFERENCES.md PROVENANCE.md STATUS.md HANDOFF.md AGENTS.md UNREACHABLE.md \
    pipe.blood pipe_tests.blood demo.blood package.blood blood-lint.json pins.json test.sh \
    stage/ipc.blood stage/MANIFEST.sha256 stage/stage.json \
    fixture/input.json fixture/expected-current.json fixture/expected-intended.json fixture/README.md \
    references/compiler_language_reconciliation.json \
    provenance/manifests/AUDIT-LANE.sha256 provenance/manifests/COMPILE-FIX.sha256 \
    provenance/manifests/FAILED-CANDIDATE.sha256 provenance/manifests/REVIEWED-INPUTS.sha256 \
    provenance/manifests/REVIEWED-LANE.sha256 provenance/manifests/RUNTIME.sha256 \
    provenance/failed-evidence/README.md provenance/failed-evidence/compile-fix-STATUS.md \
    provenance/failed-evidence/compile-fix-heavy-run.log \
    provenance/failed-evidence/compile-fix-next-fix-demo.patch \
    provenance/failed-evidence/compile-fix-next-fix-regression.txt \
    provenance/failed-evidence/failed-candidate-STATUS.md \
    provenance/failed-evidence/runtime-HANDOFF.md provenance/failed-evidence/runtime-fix.patch \
    provenance/failed-evidence/runtime-heavy-run.log \
    evidence/warm-only/README.md evidence/warm-only/heavy_run.txt \
    evidence/independent-repro/README.md evidence/independent-repro/heavy_run.txt \
    evidence/independent-repro/log_comparison.json evidence/independent-repro/log_comparison.txt \
    evidence/independent-repro/post_run_check.txt evidence/independent-repro/precheck.json \
    evidence/independent-repro/precheck.txt evidence/independent-repro/repro_result.json \
    evidence/independent-repro/repro_result.txt evidence/independent-repro/vm_identities.json \
    evidence/independent-repro/vm_identities.txt; do
    require_file "$f"
done

# No Python files remain in the public lane (frozen model retired 2026-12-27).
active_py="$(find . -type f -name '*.py' | sort | tr '\n' ' ' | sed 's/ $//')"
[ -z "$active_py" ] || static_fail "unexpected .py files in retired lane: $active_py"

command -v jq >/dev/null 2>&1 || static_fail "jq is required for shell JSON/pin checks"
jq -e '.schema == 2' pins.json >/dev/null 2>&1 || static_fail "pins.json schema mismatch"
jq -e 'has("model_sources") | not' pins.json >/dev/null 2>&1 || static_fail "pins.json contains retired model_sources"
jq -e 'has("test_sources") | not' pins.json >/dev/null 2>&1 || static_fail "pins.json contains retired test_sources"

check_pin_object() {
    local key="$1" rel want got
    jq -e --arg k "$key" '.[$k] | type == "object"' pins.json >/dev/null 2>&1 || \
        static_fail "pins.json missing object: $key"
    while IFS=$'\t' read -r rel want; do
        [ -n "$rel" ] || continue
        [ -f "$rel" ] && [ ! -L "$rel" ] || static_fail "pinned file missing/symlinked ($key): $rel"
        got="$(sha256sum -- "$rel" | awk '{print $1}')"
        [ "$got" = "$want" ] || static_fail "pin hash mismatch ($key): $rel"
    done < <(jq -r --arg k "$key" '.[$k] | to_entries[] | [.key, .value] | @tsv' pins.json)
}

check_pin_set() {
    local key="$1" expected="$2" actual want
    want="$(printf '%s\n' $expected | sort | tr '\n' ' ' | sed 's/ $//')"
    actual="$(jq -r --arg k "$key" '.[$k] | keys[]' pins.json | sort | tr '\n' ' ' | sed 's/ $//')"
    [ "$actual" = "$want" ] || static_fail "pins $key set mismatch: $actual != $want"
}

check_pin_set lane_sources "blood-lint.json demo.blood package.blood pipe.blood pipe_tests.blood"
check_pin_object lane_sources
check_pin_set fixture_sources "fixture/README.md fixture/expected-current.json fixture/expected-intended.json fixture/input.json"
check_pin_object fixture_sources
check_pin_set reference_sources "references/compiler_language_reconciliation.json"
check_pin_object reference_sources
jq -e 'has("frozen_model") | not' pins.json >/dev/null 2>&1 || static_fail "pins.json contains retired frozen_model"
check_pin_set provenance_manifests "$(find provenance/manifests -maxdepth 1 -type f -printf '%p\n' | sort)"
check_pin_object provenance_manifests
check_pin_set provenance_failed_evidence "$(find provenance/failed-evidence -maxdepth 1 -type f -printf '%p\n' | sort)"
check_pin_object provenance_failed_evidence
check_pin_set warm_evidence "$(find evidence/warm-only -maxdepth 1 -type f -printf '%p\n' | sort)"
check_pin_object warm_evidence
check_pin_set independent_repro_evidence "$(find evidence/independent-repro -maxdepth 1 -type f -printf '%p\n' | sort)"
check_pin_object independent_repro_evidence

[ "$(jq -r '.stage_dependencies | keys | join(" ")' pins.json)" = "ipc.blood" ] || \
    static_fail "pins stage dependency set mismatch"
[ "$(jq -r '.stage_dependencies["ipc.blood"].source' pins.json)" = "components/ipc/ipc.blood" ] || \
    static_fail "pins stage dependency source mismatch"
dep_file="$BLOODOS_CHECKOUT_ROOT/components/ipc/ipc.blood"
[ -f "$dep_file" ] && [ ! -L "$dep_file" ] || static_fail "published IPC dependency missing/symlinked"
dep_want="$(jq -r '.stage_dependencies["ipc.blood"].sha256' pins.json)"
dep_got="$(sha256sum -- "$dep_file" | awk '{print $1}')"
[ "$dep_got" = "$dep_want" ] || static_fail "published IPC dependency drift"
[ -f stage/ipc.blood ] && [ ! -L stage/ipc.blood ] || static_fail "stage/ipc.blood missing/symlinked"
cmp -s "$dep_file" stage/ipc.blood || static_fail "stage/ipc.blood differs from published dependency"

[ "$(jq -r '.allow | sort | join(" ")' blood-lint.json)" = "large_copy_struct unwired_export" ] || \
    static_fail "blood-lint.json allow set mismatch"

# Stage must be the exact clean portable set and byte-identical to lane sources.
[ -d stage ] && [ ! -L stage ] || static_fail "stage missing or symlinked"
stage_entries="$(find stage -maxdepth 1 -mindepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')"
[ "$stage_entries" = "MANIFEST.sha256 blood-lint.json demo.blood ipc.blood package.blood pipe.blood pipe_tests.blood stage.json" ] || \
    static_fail "stage entries mismatch: $stage_entries"
for name in pipe.blood pipe_tests.blood demo.blood package.blood blood-lint.json; do
    cmp -s "$name" "stage/$name" || static_fail "stage lane source mismatch: $name"
done
jq -e '.schema == 1' stage/stage.json >/dev/null 2>&1 || static_fail "stage.json schema mismatch"
jq -e '.read_only_sources == {"ipc.blood":"components/ipc/ipc.blood"}' stage/stage.json >/dev/null 2>&1 || \
    static_fail "stage.json read_only_sources mismatch"
while IFS=$'\t' read -r rel want; do
    [ -n "$rel" ] || continue
    got="$(sha256sum -- "stage/$rel" | awk '{print $1}')"
    [ "$got" = "$want" ] || static_fail "stage.json file hash mismatch: $rel"
done < <(jq -r '.files | to_entries[] | [.key, .value] | @tsv' stage/stage.json)
[ "$(jq -r '.files | keys | join(" ")' stage/stage.json)" = "blood-lint.json demo.blood ipc.blood package.blood pipe.blood pipe_tests.blood" ] || \
    static_fail "stage.json file set mismatch"
(cd stage && sha256sum -c MANIFEST.sha256 >/dev/null) || static_fail "stage MANIFEST.sha256 mismatch"
manifest_names="$(awk '{print $2}' stage/MANIFEST.sha256 | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')"
[ "$manifest_names" = "blood-lint.json demo.blood ipc.blood package.blood pipe.blood pipe_tests.blood" ] || \
    static_fail "stage MANIFEST.sha256 entry set mismatch"
[ "$(jq -r '.manifest_sha256' stage/stage.json)" = "$(sha256sum stage/MANIFEST.sha256 | awk '{print $1}')" ] || \
    static_fail "stage.json manifest_sha256 mismatch"
[ -z "$(find stage -maxdepth 1 -name '*.py' -print -quit)" ] || static_fail "stage includes .py artifact"

# Strip comments/strings and check delimiter balance without a compiler.
cat > "$WORK/strip_blood.awk" <<'AWK'
function fail(msg) { print "FAIL " msg > "/dev/stderr"; bad = 1 }
{ raw = raw $0 "\n" }
END {
    n = length(raw); out = ""; i = 1
    in_str = 0; in_block = 0; esc = 0
    while (i <= n) {
        c = substr(raw, i, 1)
        d = (i < n) ? substr(raw, i + 1, 1) : ""
        if (in_block) {
            if (c == "*" && d == "/") { in_block = 0; out = out "  "; i += 2; continue }
            if (c == "\n") out = out "\n"
            i++; continue
        }
        if (in_str) {
            if (esc) { esc = 0; if (c == "\n") out = out "\n"; i++; continue }
            if (c == "\\") { esc = 1; i++; continue }
            if (c == "\"") { in_str = 0; out = out "\""; i++; continue }
            if (c == "\n") out = out "\n"
            i++; continue
        }
        if (c == "/" && d == "/") {
            while (i <= n && substr(raw, i, 1) != "\n") i++
            continue
        }
        if (c == "/" && d == "*") { in_block = 1; i += 2; continue }
        if (c == "\"") { in_str = 1; out = out "\""; i++; continue }
        out = out c; i++
    }
    if (in_block) fail("unclosed block comment")
    if (in_str) fail("unclosed string")
    sp = 0; line = 1
    for (i = 1; i <= length(out); i++) {
        c = substr(out, i, 1)
        if (c == "\n") { line++; continue }
        if (c == "(" || c == "[" || c == "{") { sp++; st[sp] = c; continue }
        if (c == ")" || c == "]" || c == "}") {
            if (sp == 0) { fail("unmatched closing delimiter at line " line); break }
            top = st[sp]
            if ((c == ")" && top != "(") || (c == "]" && top != "[") || (c == "}" && top != "{")) {
                fail("mismatched closing delimiter at line " line); break
            }
            sp--
        }
    }
    if (!bad && sp != 0) fail("unclosed delimiters")
    printf "%s", out
    if (bad) exit 1
}
AWK

for name in pipe.blood pipe_tests.blood demo.blood package.blood stage/ipc.blood; do
    [ -f "$name" ] && [ ! -L "$name" ] || static_fail "missing/symlinked Blood source: $name"
    if grep -qn $'\t' "$name" || grep -qn $'\r' "$name"; then
        static_fail "$name: tab or CR character"
    fi
    LC_ALL=C awk -f "$WORK/strip_blood.awk" "$name" > "$WORK/$(basename "$name").code" || \
        static_fail "$name: comment/string/delimiter balance failed"
    if grep -Eq '\b(std|Vec|Box|String|use|extern|syscall|libc|unsafe|asm|static|alloc)\b|#\[' "$WORK/$(basename "$name").code"; then
        static_fail "$name: forbidden std/heap/FFI/attribute token"
    fi
    if grep -Eq '\blet[[:space:]]+mut\b' "$WORK/$(basename "$name").code"; then
        static_fail "$name: let mut outside lane style"
    fi
done

for name in pipe.blood demo.blood; do
    if grep -Eq '\b(scheduler|clock|journal|vfs|memory|elf|vm|sessions|recovery|serial|introspection|block|waitset|waitset_deadlines)\.' "$WORK/$name.code"; then
        static_fail "$name: forbidden external namespace reference"
    fi
done
if grep -Eq '\b(std|Vec|Box|String)\b' "$WORK/ipc.blood.code"; then
    static_fail "staged ipc.blood forbidden heap/std token"
fi

check_namespace() {
    local file="$1" expected="$2" ns
    ns="$(sed -n 's/^[[:space:]]*namespace[[:space:]]\{1,\}\([A-Za-z0-9_.]*\)[[:space:]]*;.*/\1/p' "$WORK/$file.code" | tr '\n' ' ' | sed 's/ $//')"
    [ "$ns" = "$expected" ] || static_fail "$file: namespaces '$ns' != '$expected'"
}
check_namespace pipe.blood "pipe"
check_namespace pipe_tests.blood "pipe.tests"
check_namespace demo.blood "pipe.demo"
check_namespace package.blood ""
check_namespace ipc.blood "ipc"

for name in pipe.blood demo.blood package.blood stage/ipc.blood; do
    if grep -Eq '^[[:space:]]*test[[:space:]]+"' "$WORK/$(basename "$name").code"; then
        static_fail "$name: contains test declarations"
    fi
done

for token in \
    'namespace pipe;' \
    'pub const MAX_PIPE_BYTES: u64 = 512u64;' \
    'pub const PIPE_BUF: u64 = 512u64;' \
    'pub const MAX_HANDLES: u64 = 16u64;' \
    'pub fn Pipe.new(' 'pub fn Pipe.open(' 'pub fn Pipe.init(' \
    'pub fn Pipe.grant(' 'pub fn Pipe.revoke(' 'pub fn Pipe.close(' \
    'pub fn Pipe.write(' 'pub fn Pipe.read(' 'pub fn Pipe.audit(' \
    'ipc.TaskId' 'ipc.HandleId' 'ipc.EndpointRef' 'ipc.Rights' 'ipc.Right' \
    'BrokenPipe' 'Backpressure' 'WouldBlock' 'Closed' 'StaleHandle' \
    'RevokedHandle' 'WrongHolder' 'RightMissing' 'RightsEscalation' \
    'InvalidRights' 'GenerationExhausted' 'HandleLimit' 'Busy' 'InvalidActor' \
    'InvalidCapacity' 'find_lineage_handle(' 'handle_referenced_by_live('; do
    grep -Fq -- "$token" "$WORK/pipe.blood.code" || \
        static_fail "pipe.blood missing required API/token: $token"
done

extract_body() {
    local file="$1" vis="$2" name="$3"
    awk -v start="$vis fn $name(" '
        substr($0, 1, length(start)) == start { show = 1 }
        show { print }
        show && $0 == "}" { exit }
    ' "$file"
}

check_body_tokens() {
    local vis="$1" name="$2" file="$WORK/body.txt"
    shift 2
    extract_body "$WORK/pipe.blood.code" "$vis" "$name" > "$file"
    [ -s "$file" ] || static_fail "pipe.blood missing function body: $name"
    for token in "$@"; do
        grep -Fq -- "$token" "$file" || static_fail "$name missing required token: $token"
    done
}
check_body_tokens pub "Pipe.write" 'require_handle(' 'PIPE_BUF' 'Backpressure' 'BrokenPipe'
check_body_tokens pub "Pipe.read" 'require_handle(' 'WouldBlock' 'write_closed('
check_body_tokens pub "Pipe.grant" 'require_handle(' 'RightsEscalation' 'InvalidRights'
check_body_tokens pub "Pipe.revoke" 'handle_index(' 'drop_buffer_if_closed('
check_body_tokens pub "Pipe.close" 'handle_index(' 'drop_buffer_if_closed(' 'closed = true'
check_body_tokens pub "Pipe.audit" 'AuditReport' 'note_audit('
check_body_tokens pub "Pipe.init" 'Busy' 'next_generation('
check_body_tokens pub "Pipe.open" 'grant(' 'close('
check_body_tokens pub "Pipe.new" 'init('
extract_body "$WORK/pipe.blood.code" pub "Pipe.close" > "$WORK/body.txt"
if grep -Fq -- 'parent = Option.None' "$WORK/body.txt"; then
    static_fail "Pipe.close clears lineage parent links (close-detach regression)"
fi
check_body_tokens priv "handle_referenced_by_live" 'find_any_handle(' 'same_handle('
check_body_tokens priv "find_lineage_handle" '.Live' '.Revoked' 'rec.closed'
check_body_tokens priv "find_reusable_handle" 'HandleState.Free' 'handle_referenced_by_live('

for token in \
    'caps: []' \
    'entry: "pipe.demo.main"' \
    'ffi: Ffi { symbols: [] }' \
    'name: "pipe"'; do
    grep -Fq -- "$token" package.blood || static_fail "package.blood missing: $token"
done
grep -Fq -- 'pub fn main() -> u8 {' demo.blood || static_fail "demo.blood missing standalone pub fn main() -> u8"
grep -Fq -- 'pub fn main() -> u8 {' "$WORK/demo.blood.code" || static_fail "demo.blood missing standalone demo main in code"

expected_tests="$(cat <<'EOF'
pipe creation grants explicit endpoint authority and attenuates handles
pipe preserves FIFO byte stream across partial reads and zero-length operations
atomic small writes fail without mutation under backpressure
closing the last write handle drains buffered bytes then reports EOF
closing the last read handle makes writes fail with broken pipe
multiple read and write handles keep ends open until the last closes
pipe operations preserve deterministic earliest failure ordering
revocation cascades and handle slot reuse advances generation
pipe init reuse invalidates old handles and open returns separate ends
close preserves transitive lineage for live Manage ancestor revocation
closed lineage tombstones exhaust and reclaim slots without stale reuse
deep and branching closed tombstones reclaim deterministically
nested closed ancestors preserve lineage and revocation authority
send-only close lineage survives and ancestor revokes it
zero-length broken-pipe write follows authority and ordering rules
feasible generation boundaries stay monotonic and fail stale
EOF
)"
actual_tests="$(sed -n 's/^[[:space:]]*test[[:space:]]*"\([^"]*\)"[[:space:]]*{.*/\1/p' pipe_tests.blood)"
[ "$actual_tests" = "$expected_tests" ] || static_fail "pipe_tests.blood test discovery/order mismatch"
[ "$(printf '%s\n' "$actual_tests" | grep -c .)" -eq 16 ] || static_fail "pipe_tests.blood test count != 16"
[ "$(printf '%s\n' "$actual_tests" | sort -u | wc -l)" -eq 16 ] || static_fail "duplicate native test names"
for fragment in \
    '.handles[' '.endpoint =' '.length =' '.state =' '.closed =' \
    '.generation =' '.buffer[' 'read_pos' 'write_pos'; do
    if grep -Fq -- "$fragment" "$WORK/pipe_tests.blood.code"; then
        static_fail "tests private-state backdoor forbidden: $fragment"
    fi
done
for token in \
    'Pipe.new' 'Pipe.open' 'grant(' 'Backpressure' 'BrokenPipe' 'WouldBlock' \
    'InvalidActor' 'StaleHandle' 'WrongHolder' 'RightMissing' 'RightsEscalation' \
    'InvalidRights' 'HandleLimit' 'MAX_HANDLES' 'NotAuthorized' 'RevokedHandle' \
    'audit().count == 0u64'; do
    grep -Fq -- "$token" "$WORK/pipe_tests.blood.code" || \
        static_fail "pipe_tests.blood missing required test token: $token"
done

# Compile-convention checks: expected-type Option annotation, read signature, 38 call-site mut markers,
# local mutable-let callers, and no caller array/mut parameters in demo/tests.
grep -Fq -- 'let next: Option<ipc.HandleId> = match find_any_handle(p, cur) {' "$WORK/pipe.blood.code" || \
    static_fail "missing Option<ipc.HandleId> expected-type annotation in handle_referenced_by_live"
if grep -Fq -- 'let next = match find_any_handle(p, cur) {' "$WORK/pipe.blood.code"; then
    static_fail "bare ambiguous Option.None binding present"
fi
extract_body "$WORK/pipe.blood.code" priv "handle_referenced_by_live" > "$WORK/body.txt"
grep -Fq -- 'let next: Option<ipc.HandleId> = match find_any_handle(p, cur) {' "$WORK/body.txt" || \
    static_fail "Option annotation not in handle_referenced_by_live"
grep -Fq -- '.None => Option.None,' "$WORK/body.txt" || \
    static_fail "handle_referenced_by_live missing Option.None arm"
extract_body "$WORK/pipe.blood.code" pub "Pipe.read" > "$WORK/body.txt"
grep -Fq -- 'mut p: Pipe,' "$WORK/body.txt" || static_fail "Pipe.read lost mut p receiver convention"
grep -Fq -- 'mut out: [u8],' "$WORK/body.txt" || static_fail "Pipe.read lost mut out convention"

check_read_calls() {
    local file="$1" expected="$2" count line out_ident
    count=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        count=$((count + 1))
        printf '%s\n' "$line" | grep -Eq '\.read\([^,()]+,[^,()]+,[[:space:]]*mut[[:space:]]+[A-Za-z_][A-Za-z0-9_]*\)' || \
            static_fail "$file: missing/non-local call-site mut Pipe.read output arg: $line"
        out_ident="$(printf '%s\n' "$line" | sed -n 's/.*\.read([^,()]*,[^,()]*,[[:space:]]*mut[[:space:]]\{1,\}\([A-Za-z_][A-Za-z0-9_]*\)).*/\1/p')"
        [ -n "$out_ident" ] || static_fail "$file: cannot parse out arg: $line"
        grep -Eq "\\blet[[:space:]]+$out_ident([[:space:]]|:)" "$file" || \
            static_fail "$file: read out arg '$out_ident' is not a local let binding"
    done < <(grep -E '(^|[^A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\.read\(' "$file" || true)
    [ "$count" -eq "$expected" ] || static_fail "$file: read call count $count != $expected"
}
check_read_calls demo.blood 7
check_read_calls pipe_tests.blood 31
if grep -Eq '^[[:space:]]*(pub|priv)?[[:space:]]*fn[^(]*\([^)]*(\[|mut)[^)]*\)' demo.blood pipe_tests.blood; then
    static_fail "demo/tests caller fn has array or mut parameter requiring signature propagation"
fi
if grep -E '(^|[^A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\.read\(' "$WORK/pipe.blood.code" | grep -Fv 'Pipe.read(' | grep -q .; then
    static_fail "pipe.blood contains non-definition .read call"
fi

# Private-helper reference check (the retired Python guard is preserved outside the lane).
for file in pipe.blood demo.blood; do
    for fn in $(grep -oE '^[[:space:]]*priv[[:space:]]+fn[[:space:]]+[A-Za-z0-9_]+' "$WORK/$file.code" | awk '{print $NF}' | sort -u); do
        uses="$(grep -oE "\\b$fn\\b" "$WORK/$file.code" | wc -l)"
        [ "$uses" -gt 1 ] || static_fail "$file: unused private helper $fn"
    done
done

# Demo root-Send contract (permanent shell regression for demo.blood).
cat > "$WORK/demo_contract.awk" <<'AWK'
{
    line = $0
    sub(/\/\/.*/, "", line)
    n++
    lines[n] = line
    if (line == "    p.close(alice, root)?") { close_count++; close_idx = n }
    if (grant_read == 0 && index(line, "let read_b = p.grant(alice, root, bob, ipc.Rights.receive_only())?") > 0) grant_read = n
    if (grant_write == 0 && index(line, "let write_c = p.grant(alice, root, carol, ipc.Rights.send_only())?") > 0) grant_write = n
    if (first_io == 0 && (index(line, "p.write(carol, write_c,") > 0 || index(line, "p.read(bob, read_b,") > 0)) first_io = n
    code = code line "\n"
}
END {
    bad = 0
    if (close_count != 1) { print "demo root close count != 1" > "/dev/stderr"; bad = 1 }
    if (grant_read == 0 || grant_write == 0 || close_idx == 0 || first_io == 0 || !(grant_read < grant_write && grant_write < close_idx && close_idx < first_io)) {
        print "demo root close ordering invalid" > "/dev/stderr"; bad = 1
    }
    for (i = close_idx + 1; i <= n; i++) {
        if (lines[i] ~ /(^|[^A-Za-z0-9_])root([^A-Za-z0-9_]|$)/) {
            print "demo uses root after close line " i > "/dev/stderr"; bad = 1
        }
    }
    after = ""
    for (i = close_idx + 1; i <= n; i++) after = after lines[i] "\n"
    if (index(after, "p.write(carol, write_c,") == 0 || index(after, "p.read(bob, read_b,") == 0) {
        print "demo children not operable after root close" > "/dev/stderr"; bad = 1
    }
    ntok = split("Backpressure|p.write_closed() && !p.read_closed()|p.read(bob, read_b, mut eof)? == 0u64|p.close(bob, read_b)?|p.closed() && p.buffered() == 0u64|pipe.Pipe.open|pipe.PipeError.BrokenPipe|pipe.PipeError.RevokedHandle|p4.revoke(alice, child4)? == 1u64|p4.audit().count == 0u64|p.audit().count == 0u64|p2.audit().count == 0u64|p3.audit().count == 0u64", toks, "|")
    for (i = 1; i <= ntok; i++) if (index(code, toks[i]) == 0) {
        print "demo missing intended invariant token: " toks[i] > "/dev/stderr"; bad = 1
    }
    rc = 0
    for (i = 1; i <= n; i++) {
        if (lines[i] ~ /[A-Za-z_][A-Za-z0-9_]*\.read\(/) {
            rc++
            if (lines[i] !~ /\.read\([^,()]+,[^,()]+,[[:space:]]*mut[[:space:]]+/) {
                print "demo read missing mut line " i > "/dev/stderr"; bad = 1
            }
        }
    }
    if (rc != 7) { print "demo read call count " rc " != 7" > "/dev/stderr"; bad = 1 }
    if (bad) exit 1
}
AWK
LC_ALL=C awk -f "$WORK/demo_contract.awk" demo.blood || static_fail "demo root-Send contract failed"

# Public-tree privacy/clutter checks (historical evidence/provenance bytes are preserved unchanged).
[ -z "$(find . -type l -print -quit)" ] || static_fail "lane contains symlink"
[ -z "$(find . \( -name '__pycache__' -o -name '*.pyc' -o -name '.tmp-*' \) -print -quit)" ] || \
    static_fail "lane contains bytecode/temp clutter"
if grep -rIqE '/(home|Users)/[A-Za-z0-9._-]+' .; then static_fail "host home path in lane"; fi
if grep -rIqE '[A-Za-z]:\\Users\\[A-Za-z0-9._-]+' .; then static_fail "windows host path in lane"; fi
if grep -rIqE 'BEGIN [A-Z ]+PRIVATE KEY' .; then static_fail "private key marker in lane"; fi
if grep -rIqE 'bloodos-heavy-[0-9]+\.scope' .; then static_fail "raw UID scope identifier in lane"; fi
if [ "${#BLOODOS_CHECKOUT_ROOT}" -gt 12 ] && grep -rIFq -- "$BLOODOS_CHECKOUT_ROOT" .; then
    static_fail "absolute checkout path in lane"
fi
if [ -n "${USER:-}" ] && [ "$USER" != "root" ] && grep -rIqw -- "$USER" .; then
    static_fail "account name in lane"
fi

cat README.md INVARIANTS.md REFERENCES.md PROVENANCE.md HANDOFF.md STATUS.md UNREACHABLE.md > "$WORK/docs.txt"
for phrase in \
    'posix' 'pipe_buf' 'brokenpipe' 'eof' 'earliest failure' \
    'warm-only' 'warm-only host' 'independently reproduced' \
    'independent review pending' 'runner difference' 'tmpdir' 'tombstone' \
    'close-detach' 'unreachable' 'no test backdoor' \
    'call-site mut' 'option<ipc.handleid>' 'not booted-os'; do
    grep -Fqi -- "$phrase" "$WORK/docs.txt" || static_fail "docs missing required boundary phrase: $phrase"
done

for token in BLOODOS_PIPE_STATIC_ONLY pipe.demo.main bloodos-pipe-lane stage/ipc.blood; do
    grep -Fq -- "$token" test.sh || static_fail "test.sh missing token: $token"
done
if grep -Eq 'scripts/(check_paths|compile_conventions|demo_contract|earliest_failures|independent_check|make_pins|negative_controls|pipe_model|privacy_check|public_paths|repro_check|reproduce|scenarios|semantics_oracle|stage|static_check|traces|unused_bindings_check|verify)\.py|tests/test_pipe\.py' \
    README.md AGENTS.md HANDOFF.md STATUS.md INVARIANTS.md REFERENCES.md UNREACHABLE.md PROVENANCE.md; then
    static_fail "active docs reference removed lane Python scripts/tests/commands"
fi

echo "PASS shell static/pin checks"
if [ "${BLOODOS_PIPE_STATIC_ONLY:-0}" = "1" ]; then
    echo "pipe/test: static-only requested; compiler checks skipped"
    exit 0
fi

# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any compiler/toolchain
# or heavy execution. There is no environment-variable or marker bypass; the lightweight
# static-only branch above and the underlying compiler/heavy suite below are preserved.
printf '%s\n' 'pipe/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
exit 77

if [ ! -x "$BLOOD" ]; then
    echo "pipe/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

# The pinned compiler refuses a cache inside its detected checkout. Stage lane sources in
# private .bloodos/tmp scratch with an empty scratch .git boundary marker; the cache remains
# under checkout .bloodos/cache and is therefore outside the staged checkout. Nothing is
# written to the real repository's Git metadata.
STAGE="$WORK/workspace"
cp "$ROOT/package.blood" "$ROOT/pipe.blood" "$ROOT/pipe_tests.blood" "$ROOT/demo.blood" \
    "$ROOT/blood-lint.json" "$STAGE/"
cp "$ROOT/stage/ipc.blood" "$STAGE/ipc.blood"
cd "$STAGE"

echo "== Blood check and lint (pinned $( "$BLOOD" --version 2>/dev/null || echo unknown )) =="
"$BLOOD" --db "$WORK/db" check .
"$BLOOD" --db "$WORK/db" lint .
echo "PASS blood check/lint"

echo "== Blood tests (VM engine, pure package caps: []) =="
"$BLOOD" --db "$WORK/db" test --engine vm .
echo "PASS blood tests"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "pipe/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev pipe.demo.main -o "$WORK/pipe-demo-x64"
test -x "$WORK/pipe-demo-x64"
echo "PASS standalone build"

echo "== Standalone binary properties and run =="
(
    cd "$WORK"
    file pipe-demo-x64
    readelf -d pipe-demo-x64
    readelf -l pipe-demo-x64
    set +e
    ldd pipe-demo-x64 2>&1
    ldd_rc=$?
    ./pipe-demo-x64
    run_rc=$?
    set -e
    echo "ldd_exit=$ldd_rc"
    echo "standalone_run_exit=$run_rc"
    test "$run_rc" -eq 0
    if ! file pipe-demo-x64 | grep -q "statically linked"; then
        echo "pipe/test: standalone binary is not static" >&2
        exit 1
    fi
    if ! readelf -d pipe-demo-x64 | grep -qi "no dynamic section"; then
        echo "pipe/test: standalone binary has a dynamic section" >&2
        exit 1
    fi
    if readelf -l pipe-demo-x64 | grep -q "LOAD.*RW"; then
        echo "pipe/test: standalone binary has a writable load segment" >&2
        exit 1
    fi
    if strings -a pipe-demo-x64 | grep -Eiq 'libc\.so|ld-linux|glibc'; then
        echo "pipe/test: standalone binary contains foreign libc strings" >&2
        exit 1
    fi
    sha256sum pipe-demo-x64
)
echo "PASS standalone run and guest-core binary checks"
echo "pipe/test: all checks passed"
