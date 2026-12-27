#!/bin/bash
# Shell-native replacement for retired stage.py --verify-only and check_stage.py.
# Verifies the clean stage, pinned source/dependency bytes, manifest, and 13 test
# identities. Deeper Python model/wake-obligation audits are retired (reduced
# coverage documented in README/HANDOFF).
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then ROOT="$d"; break; fi
    d="$(dirname -- "$d")"
done
fail() { printf 'check_stage: %s\n' "$*" >&2; exit 1; }
[ -n "$ROOT" ] || { printf 'check_stage: cannot locate checkout root\n' >&2; exit 2; }
STAGE="$LANE/stage"
[ -d "$STAGE" ] && [ ! -L "$STAGE" ] || fail "stage missing or symlinked"

expected_entries="$(printf '%s\n' \
    MANIFEST.sha256 \
    blood-lint.json \
    demo.blood \
    ipc.blood \
    package.blood \
    scheduler.blood \
    stage.json \
    waitset.blood \
    waitset_tests.blood | LC_ALL=C sort)"
actual_entries="$(find "$STAGE" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)"
[ "$actual_entries" = "$expected_entries" ] || fail "stage entries differ"

for name in waitset.blood waitset_tests.blood demo.blood package.blood blood-lint.json; do
    cmp -s -- "$LANE/$name" "$STAGE/$name" || fail "stage byte mismatch: $name"
done
cmp -s -- "$ROOT/components/scheduler/scheduler.blood" "$STAGE/scheduler.blood" \
    || fail "stage byte mismatch: scheduler.blood"
cmp -s -- "$ROOT/components/ipc/ipc.blood" "$STAGE/ipc.blood" \
    || fail "stage byte mismatch: ipc.blood"

( cd "$STAGE" && sha256sum -c MANIFEST.sha256 >/dev/null ) || fail "stage MANIFEST.sha256 mismatch"
[ "$(wc -l < "$STAGE/MANIFEST.sha256")" -eq 7 ] || fail "stage manifest line count mismatch"
expected_manifest_names="$(printf '%s\n' \
    blood-lint.json demo.blood ipc.blood package.blood scheduler.blood waitset.blood waitset_tests.blood \
    | LC_ALL=C sort)"
actual_manifest_names="$(awk '{print $2}' "$STAGE/MANIFEST.sha256" | LC_ALL=C sort)"
[ "$actual_manifest_names" = "$expected_manifest_names" ] || fail "stage manifest file set mismatch"

manifest_sha="$(sha256sum -- "$STAGE/MANIFEST.sha256" | cut -d' ' -f1)"
grep -Fq "\"manifest_sha256\": \"$manifest_sha\"" "$STAGE/stage.json" \
    || fail "stage.json manifest hash mismatch"
grep -Fq '"schema": 1' "$STAGE/stage.json" || fail "stage.json schema mismatch"
grep -Fq '"scope": "verification/ipc/waitset independently reproduced waitset stage against published scheduler/IPC; corrected call sites and scoped lint config"' \
    "$STAGE/stage.json" || fail "stage.json scope mismatch"
grep -Fq '"ipc.blood": "components/ipc/ipc.blood"' "$STAGE/stage.json" \
    || fail "stage.json ipc dependency mismatch"
grep -Fq '"scheduler.blood": "components/scheduler/scheduler.blood"' "$STAGE/stage.json" \
    || fail "stage.json scheduler dependency mismatch"
for name in blood-lint.json demo.blood ipc.blood package.blood scheduler.blood waitset.blood waitset_tests.blood; do
    hash="$(sha256sum -- "$STAGE/$name" | cut -d' ' -f1)"
    grep -Fq "\"$name\": \"$hash\"" "$STAGE/stage.json" \
        || fail "stage.json file hash mismatch: $name"
done

actual_tests="$(sed -n 's/^[[:space:]]*test "\([^"]*\)".*$/\1/p' "$LANE/waitset_tests.blood" | LC_ALL=C sort)"
expected_tests="$(cat <<'EOF' | LC_ALL=C sort
bounded config, entry capacity, snapshots, clear and init
readiness-before-block picks lowest ready index and cancels earlier tokens
blocked wait uses serialized notify and deterministic resolve winner
explicit cancellation cancels tokens wakes owner and prevents dispatch
revocation wakes blocked owner and deterministically reports cancellation or ready winner
rollback on waitset and realm waiter capacity exhaustion and revoked handle
task cancellation and slot reuse reject stale waitset and clean tokens
stale notify after external wake and key reuse preserves other waiter
arm rejects duplicate wait key while another task is blocked
armed init rejects busy and preserves token ownership
failed notify WrongOwner keeps blocked obligation and retries after wait-slot reuse
failed cancel under waiter exhaustion reclaims slot and retry wakes owner
stale token after endpoint close and waiter slot reuse preserves new waiter
EOF
)"
test_count="$(printf '%s\n' "$actual_tests" | grep -c . || true)"
unique_count="$(printf '%s\n' "$actual_tests" | sort -u | grep -c . || true)"
[ "$test_count" -eq 13 ] && [ "$unique_count" -eq 13 ] && [ "$actual_tests" = "$expected_tests" ] \
    || fail "stage test identities mismatch"

printf 'stage: PASS files=7 manifest=%s\n' "${manifest_sha:0:12}"
printf 'stage-audit: PASS dependencies=[ipc.blood scheduler.blood] tests=13 wake_checks=shell-reduced\n'
