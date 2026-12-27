#!/usr/bin/env bash
# Static shell verification for verification/sessions/bounded-storage.
# No compiler, QEMU, scope, Git write, network, or retired interpreter invocation.
set -euo pipefail
export LC_ALL=C

ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO="$(CDPATH= cd -- "$ROOT/../../.." && pwd -P)"
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS %s\n' "$*"; }

[ "$ROOT" = "$REPO/verification/sessions/bounded-storage" ] || fail "unexpected lane path $ROOT"
[ -x "$ROOT/test.sh" ] || fail "test.sh is not executable"
[ -x "$ROOT/scripts/sync_frozen_fixtures.sh" ] || fail "sync_frozen_fixtures.sh is not executable"
pass "lane path and executable mode"

retired_hits="$(find "$ROOT" \( -name '*.py' -o -name '*.pyc' -o -name '__pycache__' \) -print)"
[ -z "$retired_hits" ] || fail "retired interpreter artifact remains under lane: $retired_hits"
symlink_hits="$(find "$ROOT" -type l -print)"
[ -z "$symlink_hits" ] || fail "symlink under lane: $symlink_hits"
pass "no active/frozen interpreter source file or symlink in lane"

"$ROOT/scripts/sync_frozen_fixtures.sh" --check >/dev/null || fail "frozen fixture mirror check failed"
pass "frozen fixture mirrors match delta owners"

check_sha256() {
  local rel="$1" want="$2" got
  got="$(sha256sum -- "$ROOT/$rel" | awk '{print $1}')"
  [ "$got" = "$want" ] || fail "frozen provenance hash drift: $rel got=$got want=$want"
  pass "frozen provenance hash: $rel"
}
check_sha256 "snapshot/MANIFEST.sha256" "625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93"
check_sha256 "pins.json" "451fe994c45e180fa3370f05641cfc99d274f37fd1c1e93de2fbbf8e6f7686d1"
check_sha256 "stage/MANIFEST.sha256" "ab9c3a00e007b03296d124be6d6612be09f0532c33545d47a2e696f185efccb7"
check_sha256 "evidence/historical/gated-attempt-1-lint-fail/MANIFEST.json" "7b634bcf60c5559da208fd70bbfd6cf87d94e784ec57295fd66a7482235d89a7"
check_sha256 "evidence/historical/gated-attempt-2-quota-vm-fail/MANIFEST.json" "4beadd48a179d41b0202e2ee4f69dbe41b9bde6c20b69e825da34c5150fde5c4"
check_sha256 "evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/evidence/gated/results.json" "bdb4715a38e0e4e3b24b29baa72ddfa181d546d7035edf298f1f632d21e181e4"
check_sha256 "evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/gated-results.txt" "b69b895c1b029728f22a519154f93a72d38e40be32ee5194f904e3cdfe461274"

stage_files="$(find "$ROOT/stage" -type f ! -name MANIFEST.sha256 -print | wc -l)"
stage_lines="$(wc -l < "$ROOT/stage/MANIFEST.sha256")"
[ "$stage_files" -eq "$stage_lines" ] || fail "stage manifest/file count differs files=$stage_files manifest=$stage_lines"
( cd "$ROOT/stage" && sha256sum -c --quiet MANIFEST.sha256 ) || fail "stage manifest mismatch"
pass "stage manifest matches $stage_lines staged files"

while IFS=$'\t' read -r variant expected classification; do
  files=("$ROOT/stage/$variant/sessions"/*.blood)
  actual_names="$(sed -n 's/^test[[:space:]]*"\([^"]*\)".*/\1/p' "${files[@]}" | sort)"
  expected_names="$(jq -r --arg v "$variant" '.variants[] | select(.name == $v) | .test_groups[].required_test_names[]' "$ROOT/fixtures/comparison.json" | sort)"
  count="$(printf '%s\n' "$actual_names" | sed '/^$/d' | wc -l)"
  [ "$count" -eq "$expected" ] || fail "staged test count $variant: got=$count want=$expected"
  uniq_count="$(printf '%s\n' "$actual_names" | sed '/^$/d' | sort -u | wc -l)"
  [ "$count" -eq "$uniq_count" ] || fail "duplicate staged test names in $variant"
  [ "$actual_names" = "$expected_names" ] || fail "staged test identity set drift in $variant"
  jq -e --arg v "$variant" --argjson e "$expected" --arg c "$classification" \
    '.variants[] | select(.name == $v) | .expected_tests == $e and .expected_classification == $c' \
    "$ROOT/fixtures/comparison.json" >/dev/null || fail "comparison contract drift for $variant"
done < <(jq -r '.variants[] | [.name, (.expected_tests|tostring), .expected_classification] | @tsv' "$ROOT/fixtures/comparison.json")
pass "staged test identities and 30/37/44 discovery"

jq -e '.schema == "bloodos.verification.sessions.bounded-storage.pins.v1"' "$ROOT/pins.json" >/dev/null || fail "pins schema mismatch"
jq -e '.compiler == {"sha256":"94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654","version":"0.0.23"}' "$ROOT/pins.json" >/dev/null || fail "pins compiler mismatch"
jq -e --slurpfile comp "$ROOT/fixtures/comparison.json" \
  '.expected_tests == ($comp[0].variants | map({key:.name, value:.expected_tests}) | from_entries) and
   .policy_separation_mode == $comp[0].policy_separation.mode' \
  "$ROOT/pins.json" >/dev/null || fail "pins contract differs from comparison manifest"
diff -u <(jq -r '.inputs[]' "$ROOT/fixtures/comparison.json" | sort) \
        <(jq -r '.inputs_sha256 | keys[]' "$ROOT/pins.json" | sort) >/dev/null || fail "pins input key set drift"
jq -r '.inputs_sha256 | to_entries[] | "\(.value)  \(.key)"' "$ROOT/pins.json" \
  | ( cd "$REPO" && sha256sum -c --quiet - ) || fail "pinned input hash mismatch"
diff -u <(jq -r '.oracle_outputs_sha256 | keys[]' "$ROOT/pins.json" | sort) \
        <( cd "$ROOT/evidence/oracle" && find . -type f -printf '%P\n' | sort ) >/dev/null || fail "oracle output set drift"
( cd "$ROOT/evidence/oracle" && jq -r '.oracle_outputs_sha256 | to_entries[] | "\(.value)  \(.key)"' "$ROOT/pins.json" | sha256sum -c --quiet - ) || fail "pinned oracle output hash mismatch"
pass "pins input/oracle hashes and contract bindings"

verify_archive() {
  local dir="$1" want_status="$2" expected_files actual_files
  [ -d "$dir" ] && [ ! -L "$dir" ] || fail "archive missing/symlink: $dir"
  [ -f "$dir/MANIFEST.json" ] && [ ! -L "$dir/MANIFEST.json" ] || fail "archive manifest missing/symlink: $dir"
  [ -z "$(find "$dir" ! -type f ! -type d -print)" ] || fail "non-regular entry in archive: $dir"
  diff -u <(cd "$dir" && find . -type f ! -name MANIFEST.json -printf '%P\n' | sort) \
          <(jq -r '.files | keys[]' "$dir/MANIFEST.json" | sort) >/dev/null || fail "archive file set drift: $dir"
  ( cd "$dir" && jq -r '.files | to_entries[] | "\(.value)  \(.key)"' MANIFEST.json | sha256sum -c --quiet - ) \
    || fail "archive file hash mismatch: $dir"
  jq -e --arg s "$want_status" '.status == $s and .labels.historical_frozen == true' "$dir/MANIFEST.json" >/dev/null \
    || fail "archive status drift: $dir"
}
A1="$ROOT/evidence/historical/gated-attempt-1-lint-fail"
A2="$ROOT/evidence/historical/gated-attempt-2-quota-vm-fail"
verify_archive "$A1" "archived-first-gated-attempt-FAIL"
warning="$(jq -r '.first_failure.warning' "$A1/MANIFEST.json")"
[ "$(grep -F -c -- "$warning" "$A1/gated/published_host-lint.log")" -eq 1 ] || fail "attempt-1 lint warning count drift"
grep -q '^exit=1 elapsed_s=' "$A1/gated/published_host-lint.log" || fail "attempt-1 lint exit anchor missing"
for token in "status: FAIL" "FAIL published_host-lint exit=1" "MISSING published_host-vm" "MISSING published_host-native" "stopped_at_first_failure: true"; do
  grep -Fq -- "$token" "$A1/gated-results.txt" || fail "attempt-1 summary missing anchor: $token"
done
verify_archive "$A2" "archived-second-gated-attempt-FAIL"
while IFS= read -r failing_test; do
  grep -Fq -- "$failing_test" "$A2/gated/quota_release-vm.log" || fail "attempt-2 vm log missing failing test: $failing_test"
done < <(jq -r '.first_failure.failing_tests[].test' "$A2/MANIFEST.json")
[ "$(grep -F -c -- 'listed=0 picked=44 executed=44 passed=42 failed=2 skipped=0 refused=0' "$A2/gated/quota_release-vm.log")" -eq 1 ] \
  || fail "attempt-2 vm counts drift"
pass "immutable attempt-1/attempt-2 FAIL archives"

VAL="$ROOT/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0"
RESULTS="$VAL/evidence/gated/results.json"
jq -e '.schema == "bloodos.verification.sessions.bounded-storage.gated-results.v1" and
       .status == "PASS" and
       .scope == "host-first isolated Blood check/lint/VM/native comparison; bounded logs; no QEMU/guest boot" and
       .compiler == {"sha256":"94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654","version":"0.0.23"}' \
  "$RESULTS" >/dev/null || fail "attempt-3 result header/compiler mismatch"
while IFS=$'\t' read -r variant expected classification; do
  jq -e --arg v "$variant" --argjson e "$expected" --arg c "$classification" '
    .variants[$v] as $r |
    $r.expected_tests == $e and $r.classification == $c and
    (($r.commands | keys | sort) == ["check","lint","native","vm"]) and
    all(["check","lint","vm","native"][]; . as $cmd | $r.commands[$cmd].exit == 0 and $r.commands[$cmd].truncated == false) and
    all(["vm","native"][]; . as $cmd |
      ($r.commands[$cmd].counts as $x |
        $x.listed == 0 and $x.picked == $e and $x.executed == $e and $x.passed == $e and
        $x.failed == 0 and $x.skipped == 0 and $x.refused == 0))
  ' "$RESULTS" >/dev/null || fail "attempt-3 variant command/count contract mismatch: $variant"
done < <(jq -r '.variants[] | [.name, (.expected_tests|tostring), .expected_classification] | @tsv' "$ROOT/fixtures/comparison.json")
log_count=0
while IFS=$'\t' read -r variant command log log_sha log_bytes exit_code truncated; do
  [ "$exit_code" = "0" ] || fail "attempt-3 non-zero exit: $variant/$command"
  [ "$truncated" = "false" ] || fail "attempt-3 truncated log: $variant/$command"
  [ "$log" = "evidence/gated/${variant}-${command}.log" ] || fail "attempt-3 unexpected log path: $log"
  [ "$log_bytes" -gt 0 ] && [ "$log_bytes" -le 65536 ] || fail "attempt-3 log size out of bounds: $variant/$command"
  path="$VAL/$log"
  [ -f "$path" ] && [ ! -L "$path" ] || fail "attempt-3 log missing/symlink: $log"
  [ "$(wc -c < "$path")" -eq "$log_bytes" ] || fail "attempt-3 log size mismatch: $log"
  [ "$(sha256sum -- "$path" | awk '{print $1}')" = "$log_sha" ] || fail "attempt-3 log hash mismatch: $log"
  log_count=$((log_count + 1))
done < <(jq -r '.variants | to_entries[] | .key as $v | .value.commands | to_entries[] |
  [$v, .key, .value.log, .value.log_sha256, (.value.log_bytes|tostring), (.value.exit|tostring), (.value.truncated|tostring)] | @tsv' "$RESULTS")
[ "$log_count" -eq 12 ] || fail "attempt-3 expected 12 bounded logs got $log_count"
[ ! -e "$ROOT/evidence/gated" ] && [ ! -e "$ROOT/evidence/gated-results.txt" ] || fail "live evidence/gated artifacts present"
pass "validated attempt-3 result and 12 bounded logs (historical host-process evidence only)"

printf 'bounded-storage static shell checks: ALL PASSED (fixtures, 30/37/44 discovery, pins, archives, validated evidence, no active interpreter source)\n'
