#!/bin/bash
# Shell-native replacement for retired make_pins.py --check.
# Verifies pinned lane source and read-only published input hashes.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then ROOT="$d"; break; fi
    d="$(dirname -- "$d")"
done
fail() { printf 'check_pins: %s\n' "$*" >&2; exit 1; }
[ -n "$ROOT" ] || { printf 'check_pins: cannot locate checkout root\n' >&2; exit 2; }
PINS="$LANE/pins.json"
[ -f "$PINS" ] && [ ! -L "$PINS" ] || fail "pins.json missing or symlinked"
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
    file="$LANE/$rel"
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        printf 'pin drift: lane_sources:%s missing or symlinked\n' "$rel" >&2
        failures=1
        continue
    fi
    actual="$(sha256sum -- "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        printf 'pin drift: lane_sources:%s %s != %s\n' "$rel" "$actual" "$expected" >&2
        failures=1
    fi
done < <(section_pairs lane_sources)

read_only_count=0
missing_historical_py=0
while read -r rel expected; do
    [ -n "${rel:-}" ] || continue
    read_only_count=$((read_only_count + 1))
    file="$ROOT/$rel"
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        case "$rel" in
            *.py)
                printf 'pins: WARN historical Python input absent (external retirement): %s\n' "$rel" >&2
                missing_historical_py=$((missing_historical_py + 1))
                continue
                ;;
        esac
        printf 'pin drift: read_only_inputs:%s missing or symlinked\n' "$rel" >&2
        failures=1
        continue
    fi
    actual="$(sha256sum -- "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        printf 'pin drift: read_only_inputs:%s %s != %s\n' "$rel" "$actual" "$expected" >&2
        failures=1
    fi
done < <(section_pairs read_only_inputs)

[ "$lane_count" -eq 5 ] || { printf 'pin drift: expected 5 lane sources, saw %s\n' "$lane_count" >&2; failures=1; }
[ "$read_only_count" -eq 3 ] || { printf 'pin drift: expected 3 read-only inputs, saw %s\n' "$read_only_count" >&2; failures=1; }
[ "$failures" -eq 0 ] || exit 1
printf 'pins: PASS read_only=%s lane_sources=%s historical_py_missing=%s\n' \
    "$read_only_count" "$lane_count" "$missing_historical_py"
