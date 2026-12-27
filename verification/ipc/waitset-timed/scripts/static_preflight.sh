#!/bin/bash
# Shell-native replacement for retired make_pins.py/stage.py/preflight_static.py.
# Verifies pins, the 10-entry stage, exact 8-stage-file set, source/dependency
# bytes, manifest, test declaration count, and next_order absence. Python
# identity/contract/invariant audits are retired (reduced coverage documented).
# Historical Python vendor/reviewed pins retain pre-retirement hashes in
# pins.json; absent .py inputs are reported as dated-retired warnings while all
# remaining pinned files are still verified.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then ROOT="$d"; break; fi
    d="$(dirname -- "$d")"
done
fail() { printf 'static_preflight: %s\n' "$*" >&2; exit 1; }
[ -n "$ROOT" ] || { printf 'static_preflight: cannot locate checkout root\n' >&2; exit 2; }

PINS="$LANE/pins.json"
STAGE="$LANE/stage"
[ -f "$PINS" ] && [ ! -L "$PINS" ] || fail "pins.json missing or symlinked"
[ -d "$STAGE" ] && [ ! -L "$STAGE" ] || fail "stage missing or symlinked"
if grep -Eq '\.bloodos/|/home/|/Users/' "$PINS"; then
    fail "pins.json contains host/scratch path"
fi
grep -Fq '"schema": 1' "$PINS" || fail "pins.json schema mismatch"

section_pairs() {
    local section="$1"
    awk -v sec="$section" '
        $0 == "  \"" sec "\": {" { in_sec = 1; next }
        in_sec && /^  \}/ { in_sec = 0 }
        in_sec && /^    "[^"]+": "[0-9a-f]+",?$/ {
            line = $0
            sub(/^    "/, "", line)
            key = line
            sub(/":.*/, "", key)
            hash = $0
            sub(/^[^:]*: "/, "", hash)
            sub(/".*/, "", hash)
            printf "%s %s\n", key, hash
        }
    ' "$PINS"
}

failures=0
lane_count=0
while read -r rel expected; do
    [ -n "${rel:-}" ] || continue
    lane_count=$((lane_count + 1))
    file="$LANE/source/$rel"
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        printf 'static_preflight: pin lane source missing: %s\n' "$rel" >&2
        failures=1
        continue
    fi
    actual="$(sha256sum -- "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        printf 'static_preflight: pin drift lane_sources:%s\n' "$rel" >&2
        failures=1
    fi
done < <(section_pairs lane_sources)

reviewed_count=0
missing_historical_py=0
while read -r rel expected; do
    [ -n "${rel:-}" ] || continue
    reviewed_count=$((reviewed_count + 1))
    file="$ROOT/$rel"
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        case "$rel" in
            *.py)
                printf 'static_preflight: WARN historical Python input absent (external retirement): %s\n' "$rel" >&2
                missing_historical_py=$((missing_historical_py + 1))
                continue
                ;;
        esac
        printf 'static_preflight: reviewed pin missing: %s\n' "$rel" >&2
        failures=1
        continue
    fi
    actual="$(sha256sum -- "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        printf 'static_preflight: pin drift reviewed_source_pins:%s\n' "$rel" >&2
        failures=1
    fi
done < <(section_pairs reviewed_source_pins)

dep_count=0
while IFS=$'\t' read -r rel expected; do
    [ -n "${rel:-}" ] || continue
    dep_count=$((dep_count + 1))
    file="$ROOT/$rel"
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        printf 'static_preflight: stage dependency missing: %s\n' "$rel" >&2
        failures=1
        continue
    fi
    actual="$(sha256sum -- "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        printf 'static_preflight: pin drift stage_dependencies:%s\n' "$rel" >&2
        failures=1
    fi
done < <(awk '
    $0 == "  \"stage_dependencies\": {" { in_sec = 1; next }
    in_sec && /^  \}/ { in_sec = 0 }
    in_sec && /^    "[^"]+": \{/ { block = 1; src = ""; hash = ""; next }
    in_sec && block && /"sha256": "/ {
        hash = $0; sub(/^.*"sha256": "/, "", hash); sub(/".*/, "", hash); next
    }
    in_sec && block && /"source": "/ {
        src = $0; sub(/^.*"source": "/, "", src); sub(/".*/, "", src); next
    }
    in_sec && block && /^    }/ {
        if (src != "" && hash != "") print src "\t" hash
        block = 0; src = ""; hash = ""
    }
' "$PINS")

vendor_count=0
while IFS=$'\t' read -r rel upstream expected; do
    [ -n "${rel:-}" ] || continue
    vendor_count=$((vendor_count + 1))
    vfile="$LANE/$rel"
    if [ -L "$vfile" ]; then
        printf 'static_preflight: vendor pin symlink refused: %s\n' "$rel" >&2
        failures=1
    elif [ ! -f "$vfile" ]; then
        case "$rel" in
            *.py)
                printf 'static_preflight: WARN historical Python vendor input absent (retired 2026-12-27): %s\n' "$rel" >&2
                missing_historical_py=$((missing_historical_py + 1))
                ;;
            *)
                printf 'static_preflight: vendor pin missing: %s\n' "$rel" >&2
                failures=1
                ;;
        esac
    else
        actual="$(sha256sum -- "$vfile" | cut -d' ' -f1)"
        if [ "$actual" != "$expected" ]; then
            printf 'static_preflight: pin drift vendor_model_pins:%s\n' "$rel" >&2
            failures=1
        fi
    fi
    ufile="$ROOT/$upstream"
    if [ -L "$ufile" ] || [ ! -f "$ufile" ]; then
        case "$upstream" in
            *.py)
                printf 'static_preflight: WARN historical Python vendor upstream absent (external retirement): %s\n' "$upstream" >&2
                continue
                ;;
        esac
        printf 'static_preflight: vendor upstream missing: %s\n' "$upstream" >&2
        failures=1
        continue
    fi
    actual="$(sha256sum -- "$ufile" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        printf 'static_preflight: pin drift vendor_model_pins upstream:%s\n' "$upstream" >&2
        failures=1
    fi
done < <(awk '
    $0 == "  \"vendor_model_pins\": {" { in_sec = 1; next }
    in_sec && /^  \}/ { in_sec = 0 }
    in_sec && /^    "vendor\/[^"]+": \{/ {
        path = $0; sub(/^    "/, "", path); sub(/".*/, "", path)
        block = 1; upstream = ""; hash = ""; next
    }
    in_sec && block && /"sha256": "/ {
        hash = $0; sub(/^.*"sha256": "/, "", hash); sub(/".*/, "", hash); next
    }
    in_sec && block && /"upstream": "/ {
        upstream = $0; sub(/^.*"upstream": "/, "", upstream); sub(/".*/, "", upstream); next
    }
    in_sec && block && /^    }/ {
        if (path != "" && upstream != "" && hash != "") print path "\t" upstream "\t" hash
        block = 0; path = ""; upstream = ""; hash = ""
    }
' "$PINS")

[ "$lane_count" -eq 5 ] || { printf 'static_preflight: expected 5 lane pins, saw %s\n' "$lane_count" >&2; failures=1; }
[ "$reviewed_count" -eq 13 ] || { printf 'static_preflight: expected 13 reviewed pins, saw %s\n' "$reviewed_count" >&2; failures=1; }
[ "$dep_count" -eq 3 ] || { printf 'static_preflight: expected 3 dependency pins, saw %s\n' "$dep_count" >&2; failures=1; }
[ "$vendor_count" -eq 3 ] || { printf 'static_preflight: expected 3 vendor pins, saw %s\n' "$vendor_count" >&2; failures=1; }

expected_entries="$(printf '%s\n' \
    MANIFEST.sha256 \
    blood-lint.json \
    clock.blood \
    demo.blood \
    ipc.blood \
    package.blood \
    scheduler.blood \
    stage.json \
    waitset_deadlines.blood \
    waitset_deadlines_tests.blood | LC_ALL=C sort)"
actual_entries="$(find "$STAGE" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)"
[ "$actual_entries" = "$expected_entries" ] || { printf 'static_preflight: stage entries mismatch\n' >&2; failures=1; }

for name in waitset_deadlines.blood waitset_deadlines_tests.blood demo.blood package.blood blood-lint.json; do
    cmp -s -- "$LANE/source/$name" "$STAGE/$name" \
        || { printf 'static_preflight: source/stage mismatch: %s\n' "$name" >&2; failures=1; }
done
cmp -s -- "$ROOT/verification/scheduler/deadline-queue/inputs/fixed/clock.blood" "$STAGE/clock.blood" \
    || { printf 'static_preflight: clock dependency mismatch\n' >&2; failures=1; }
cmp -s -- "$ROOT/verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood" "$STAGE/scheduler.blood" \
    || { printf 'static_preflight: scheduler dependency mismatch\n' >&2; failures=1; }
cmp -s -- "$ROOT/components/ipc/ipc.blood" "$STAGE/ipc.blood" \
    || { printf 'static_preflight: ipc dependency mismatch\n' >&2; failures=1; }

( cd "$STAGE" && sha256sum -c MANIFEST.sha256 >/dev/null ) \
    || { printf 'static_preflight: MANIFEST.sha256 mismatch\n' >&2; failures=1; }
[ "$(wc -l < "$STAGE/MANIFEST.sha256")" -eq 8 ] \
    || { printf 'static_preflight: manifest line count mismatch\n' >&2; failures=1; }
expected_manifest_names="$(printf '%s\n' \
    blood-lint.json clock.blood demo.blood ipc.blood package.blood scheduler.blood \
    waitset_deadlines.blood waitset_deadlines_tests.blood | LC_ALL=C sort)"
actual_manifest_names="$(awk '{print $2}' "$STAGE/MANIFEST.sha256" | LC_ALL=C sort)"
[ "$actual_manifest_names" = "$expected_manifest_names" ] \
    || { printf 'static_preflight: manifest file set mismatch\n' >&2; failures=1; }
manifest_sha="$(sha256sum -- "$STAGE/MANIFEST.sha256" | cut -d' ' -f1)"
grep -Fq "\"manifest_sha256\": \"$manifest_sha\"" "$STAGE/stage.json" \
    || { printf 'static_preflight: stage.json manifest hash mismatch\n' >&2; failures=1; }

test_decl_count="$(sed -n 's/^[[:space:]]*test "\([^"]*\)".*$/\1/p' "$LANE/source/waitset_deadlines_tests.blood" | grep -c . || true)"
[ "$test_decl_count" -eq 8 ] \
    || { printf 'static_preflight: expected 8 test declarations, saw %s\n' "$test_decl_count" >&2; failures=1; }
for name in waitset_deadlines.blood waitset_deadlines_tests.blood demo.blood package.blood; do
    if grep -Fq 'next_order' "$STAGE/$name"; then
        printf 'static_preflight: private next_order in stage: %s\n' "$name" >&2
        failures=1
    fi
done
if grep -Eq '\.bloodos/|/home/|/Users/' "$STAGE"/* 2>/dev/null; then
    printf 'static_preflight: stage contains host/scratch path\n' >&2
    failures=1
fi

[ "$failures" -eq 0 ] || exit 1
printf 'pins: PASS reviewed=%s lane=%s deps=%s vendor=%s historical_py_missing=%s\n' \
    "$reviewed_count" "$lane_count" "$dep_count" "$vendor_count" "$missing_historical_py"
printf 'stage: PASS files=8 entries=10 manifest=%s privacy=clean\n' "${manifest_sha:0:12}"
printf 'STATIC_PREFLIGHT_PASS mode=shell pins=ok stage=ok test_declarations=8 next_order_stage_absent=true historical_py_missing=%s audit_reduced=true\n' \
    "$missing_historical_py"
