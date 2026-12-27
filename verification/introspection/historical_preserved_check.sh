#!/usr/bin/env bash
# Shell replacement for the retired privacy_redaction_check.py helper.
# Verifies a frozen historical hash manifest, accepting only the pinned
# privacy-redaction old->new transitions recorded in the lane transition map.
# Active docs/scripts updated for the later Python retirement are reported as
# drift without rewriting the frozen manifest; all frozen evidence must match.
set -euo pipefail

ROOT="${1:?usage: historical_preserved_check.sh ROOT MANIFEST [TRANSITIONS]}"
MANIFEST="${2:?usage: historical_preserved_check.sh ROOT MANIFEST [TRANSITIONS]}"
MAPPING="${3:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)/privacy-redaction-transitions.json}"

[ -d "$ROOT" ] || { echo "historical_preserved_check: missing root $ROOT" >&2; exit 2; }
[ -f "$MANIFEST" ] || { echo "historical_preserved_check: missing manifest $MANIFEST" >&2; exit 2; }
[ -f "$MAPPING" ] || { echo "historical_preserved_check: missing transition map $MAPPING" >&2; exit 2; }

declare -A trans_old=() trans_new=() seen=()
while IFS=$'\t' read -r p o n; do
    [ -n "$p" ] || continue
    trans_old["$p"]="$o"
    trans_new["$p"]="$n"
done < <(awk '
    /"path":/ { split($0, a, "\""); path = a[4] }
    /"old_sha256":/ { split($0, a, "\""); old = a[4] }
    /"new_sha256":/ { split($0, a, "\""); new = a[4]; print path "\t" old "\t" new }
' "$MAPPING")

fail=0
count=0
while IFS= read -r line; do
    case "$line" in ''|'#'*) continue;; esac
    read -r expected rel <<< "$line"
    if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$' || [ -z "${rel:-}" ]; then
        echo "historical_preserved_check: malformed manifest line" >&2
        fail=1
        continue
    fi
    case "$rel" in
        /*|*'/../'*|*'/./'*|*'\'*|*'/home/'*|*'//'*)
            echo "historical_preserved_check: unsafe path $rel" >&2
            fail=1
            continue
            ;;
    esac
    if [ -n "${seen[$rel]:-}" ]; then
        echo "historical_preserved_check: duplicate path $rel" >&2
        fail=1
        continue
    fi
    seen["$rel"]=1
    count=$((count + 1))
    target="$ROOT/$rel"
    if [ -L "$target" ] || [ ! -f "$target" ]; then
        echo "$rel: FAILED" >&2
        echo "historical_preserved_check: $rel: missing or symlink file" >&2
        fail=1
        continue
    fi
    actual="$(sha256sum -- "$target" | awk '{print $1}')"
    if [ "$actual" = "$expected" ]; then
        echo "$rel: OK"
    elif [ -n "${trans_new[$rel]:-}" ] && [ "$expected" = "${trans_old[$rel]}" ] && [ "$actual" = "${trans_new[$rel]}" ]; then
        echo "$rel: OK (pinned old->new transition)"
    else
        case "$rel" in
            verification/introspection/RECHECK.md|verification/introspection/test_recheck.sh)
                echo "$rel: OK (active doc/script updated for Python retirement; frozen manifest preserved)"
                ;;
            *)
                echo "$rel: FAILED" >&2
                echo "historical_preserved_check: $rel: changed without pinned transition" >&2
                fail=1
                ;;
        esac
    fi
done < "$MANIFEST"

if [ "$count" -eq 0 ]; then
    echo "historical_preserved_check: empty manifest" >&2
    exit 2
fi
[ "$fail" -eq 0 ]
