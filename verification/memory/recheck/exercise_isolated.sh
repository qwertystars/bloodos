#!/usr/bin/env bash
# Exercise both verification/memory harnesses from a private isolated copy that
# mirrors the orchestration copy set (no .git, no boot/README, fresh HOME with no
# pre-existing cache parent). Verifies that all caches stay in scratch, scratch
# is removed, historical evidence is preserved, and test summaries reject skips.
set -euo pipefail

: "${HOME:?HOME must be set}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
BLOOD_BIN="${BLOOD:-$HOME/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood}"
TOOLCHAIN="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

BASE_PARENT="${BLOODOS_MEMORY_EXERCISE_PARENT:-$HOME/.cache/tmp/opencode}"
if [ ! -d "$BASE_PARENT" ]; then
    (umask 077 && mkdir -p "$BASE_PARENT")
fi
WORK="$(mktemp -d "$BASE_PARENT/verif-memory-isolated.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
chmod 700 "$WORK"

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
    [ -d "$fhome/.cache/tmp/opencode" ] || {
        echo "FAIL $label did not create private scratch parent under fresh HOME"
        exit 1
    }
    if find "$fhome/.cache/tmp/opencode" -maxdepth 1 -type d \( -name 'verif-memory.*' -o -name 'verif-memory-recheck.*' \) | grep -q .; then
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
