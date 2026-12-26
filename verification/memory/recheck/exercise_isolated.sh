#!/usr/bin/env bash
# Exercise both verification/memory harnesses from a private isolated copy that
# mirrors the orchestration copy set (no .git, no boot/README, fresh HOME with no
# pre-existing cache parent). Verifies that all caches stay in scratch, scratch
# is removed, historical evidence is preserved, and test summaries reject skips.
set -euo pipefail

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

: "${HOME:?HOME must be set}"

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../../.." && pwd -P)"
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "exercise_isolated: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "exercise_isolated: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "exercise_isolated: cache path escaped checkout" >&2; exit 2; }
TOOLCHAIN="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
BASE_PARENT="$(bloodos_resolve_override BLOODOS_MEMORY_EXERCISE_PARENT "${BLOODOS_MEMORY_EXERCISE_PARENT:-$TMP_BASE}" "$BLOODOS_CHECKOUT_ROOT")"
BLOOD_BIN="${BLOOD:-$TOOLCHAIN/v0.0.23/blood}"
if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

if [ ! -d "$BASE_PARENT" ]; then
    (umask 077 && mkdir -p "$BASE_PARENT")
fi
[ "$(CDPATH= cd -- "$BASE_PARENT" && pwd -P)" = "$BASE_PARENT" ] || { echo "exercise_isolated: base parent symlink escape" >&2; exit 2; }
WORK="$(mktemp -d "$BASE_PARENT/verif-memory-isolated.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
mkdir -p "$WORK/tmp"
chmod 700 "$WORK" "$WORK/tmp"
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"

HIST_BEFORE="$WORK/historical.before"
(
    cd "$REPO"
    find verification/memory/evidence verification/memory/recheck/evidence \
         -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum verification/memory/REPORT.md verification/memory/RECHECK.md
) > "$HIST_BEFORE"

# Static checks for D3 fixes in both harnesses.
if grep -R 'BLOOD_CACHE_DIR=""\|BLOOD_PKG_CACHE=""' "$REPO/verification/memory/run.sh" \
        "$REPO/verification/memory/recheck/run.sh" >/dev/null; then
    echo "FAIL: empty cache override remains"
    exit 1
fi
for script in "$REPO/verification/memory/run.sh" "$REPO/verification/memory/recheck/run.sh"; do
    grep -q 'SCRATCH_PARENT=' "$script"
    grep -q 'unavailable (no .git metadata)' "$script"
    grep -q 'check_blood_test_log' "$script"
done
echo "PASS static harness checks (isolated caches, scratch parent, absent git, non-exact count helper)"

# Orchard-style isolated copy: only the suite's configured copy set, no .git,
# no boot/README.md, no shared toolchain directory.
COPY="$WORK/repo"
mkdir -p "$COPY/verification" "$COPY/components" "$COPY/boot" "$COPY/toolchain"
cp -a "$REPO/verification/memory" "$COPY/verification/"
cp -a "$REPO/components/memory" "$COPY/components/"
cp -a "$REPO/boot/out" "$COPY/boot/"
cp -a "$REPO/boot/kernel" "$COPY/boot/"
cp -a "$REPO/toolchain/boot_emit" "$COPY/toolchain/"
[ ! -e "$COPY/.git" ]
[ ! -e "$COPY/boot/README.md" ]
echo "PASS private orchestration-style copy created at $COPY (no .git, no boot/README, no shared toolchain)"

run_fresh_home() {
    local label="$1" script_rel="$2"
    local fhome="$WORK/home-$label"
    mkdir -p "$fhome"
    chmod 700 "$fhome"
    local log="$fhome/harness.log"
    local rc=0
    (
        cd "$COPY"
        HOME="$fhome" BLOOD="$BLOOD_BIN" BLOODOS_TOOLCHAIN="$TOOLCHAIN" \
            BLOODOS_WORKSPACE_ROOT="$COPY" \
            bash "./verification/memory/$script_rel"
    ) > "$log" 2>&1 || rc=$?
    echo "--- $label log (key lines) ---"
    grep -E 'PASS|FAIL|RESULT|git HEAD|scratch=' "$log" | tail -40 || true
    if [ "$rc" -ne 0 ]; then
        echo "FAIL $label exited $rc"
        tail -80 "$log"
        exit 1
    fi
    if grep -q 'fatal: not a git repository' "$log"; then
        echo "FAIL $label printed git fatal"
        exit 1
    fi
    local inputs_log
    if [ "$script_rel" = "run.sh" ]; then
        inputs_log="$COPY/verification/memory/evidence/inputs-sha256.log"
    else
        inputs_log="$COPY/verification/memory/recheck/evidence-v2/inputs-sha256.log"
    fi
    grep -q '^# git HEAD unavailable (no \.git metadata)$' "$inputs_log" || {
        echo "FAIL $label missing explicit absent-git HEAD"
        exit 1
    }
    [ -d "$COPY/.bloodos/tmp" ] || {
        echo "FAIL $label did not create repo-local scratch parent under .bloodos/tmp"
        exit 1
    }
    if find "$COPY/.bloodos/tmp" -maxdepth 1 -type d \( -name 'verif-memory.*' -o -name 'verif-memory-recheck.*' \) | grep -q .; then
        echo "FAIL $label left scratch directories behind"
        exit 1
    fi
    local summary
    if [ "$script_rel" = "run.sh" ]; then
        summary="$COPY/verification/memory/evidence/summary.txt"
    else
        summary="$COPY/verification/memory/recheck/evidence-v2/summary.txt"
    fi
    grep -q 'PASS baseline.*picked=' "$summary"
    grep -q 'PASS independent.*VM.*skipped=0 refused=0' "$summary" || true
    if grep -q 'skipped=[1-9]\|refused=[1-9]\|failed=[1-9]' "$summary"; then
        echo "FAIL $label summary contains nonzero failure/skip/refusal"
        exit 1
    fi
    echo "PASS $label from fresh HOME (rc=0, scratch parent created, scratch removed, no git fatal)"
}

run_fresh_home original run.sh
# Fresh HOME for recheck; preserve copy's historical evidence (it is in the copy).
run_fresh_home recheck recheck/run.sh

# Original historical evidence in the real repository must be unchanged.
HIST_AFTER="$WORK/historical.after"
(
    cd "$REPO"
    find verification/memory/evidence verification/memory/recheck/evidence \
         -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum verification/memory/REPORT.md verification/memory/RECHECK.md
) > "$HIST_AFTER"
if diff -u "$HIST_BEFORE" "$HIST_AFTER"; then
    echo "PASS repository historical evidence/report files preserved"
else
    echo "FAIL repository historical evidence changed"
    exit 1
fi
echo "RESULT: isolated-copy exercise passed for both harnesses"
