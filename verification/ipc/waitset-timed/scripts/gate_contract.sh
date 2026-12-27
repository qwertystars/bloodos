#!/bin/bash
# Shell-native replacement for retired gate_contract.py.
# Validates captured Blood command logs for check, the published lint advisory,
# exact 8-test list identities, 8/8 VM summary, static demo binary identity,
# and the 8-file MANIFEST.sha256 check output.
set -euo pipefail

PUBLISHED_LINT_ADVICE_LINE='clock.MonotonicClock: advice lint[unmarked_copy] (clock.MonotonicClock): `struct` holds only values that copy, and is not declared `@derive(Copy)` | fix: add `@derive(Copy)` if copying is intended; to keep it move-only, use `linear struct` (must be consumed) or list `clock.MonotonicClock` under `"affine"` in `blood-lint.json`'
CACHE_FALLBACK_MARKER='ignoring cache directory'
EXPECTED_DEMO_BINARY_SHA256='e558d1e3bdad8cf56e4634b65bac57b99a716b3e1261309cdc12623189264d1d'
EXPECTED_DEMO_BINARY_BASENAME='waitset-deadlines-demo'
TEST_LIST_QUERY='query-v2 test scope=reaching'
TEST_LIST_SUMMARY='ok listed=8 picked=8 executed=0 passed=0 failed=0 skipped=0 refused=0'
TEST_VM_SUMMARY='ok listed=0 picked=8 executed=8 passed=8 failed=0 skipped=0 refused=0'
EXPECTED_TESTS_TEXT="$(cat <<'EOF' | LC_ALL=C sort
timed arm attaches scheduler deadline and notify before expiry wins single wake
expiry before notify owns single wake and resolve returns timeout
explicit cancellation wakes blocked timed owner and cancels attached deadline
cancel of expired wait does not steal single wake from key competitor
stale timeout after slot reuse preserves new timed waiter and deadline
failed timed arm rolls back tokens on realm capacity deadline capacity and overflow
recoverable wrong owner keeps blocked obligation and retry wakes reused waiter safe
terminal timeout exhaustion cleans all tokens and rejects repeat wake
EOF
)"
EXPECTED_STAGE_FILES_TEXT="$(printf '%s\n' \
    waitset_deadlines.blood waitset_deadlines_tests.blood demo.blood package.blood \
    scheduler.blood clock.blood ipc.blood blood-lint.json | LC_ALL=C sort)"

errors=()
err() { errors+=("$1"); }
nonempty_count() { grep -cve '^[[:space:]]*$' "$1" || true; }
check_cache_marker() {
    if grep -Fq "$CACHE_FALLBACK_MARKER" "$1"; then err cache_fallback_marker; fi
}

validate_lint() {
    local file="$1" count
    check_cache_marker "$file"
    count="$(nonempty_count "$file")"
    if [ "$count" -ne 1 ]; then err "unexpected_lint_line_count:$count"; fi
    if ! grep -Fxq -- "$PUBLISHED_LINT_ADVICE_LINE" "$file"; then
        err missing_or_mismatched_published_unmarked_copy_advice
    fi
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if [ "$line" != "$PUBLISHED_LINT_ADVICE_LINE" ]; then
            err "unexpected_lint_finding:${line:0:160}"
        fi
    done < <(grep -v '^[[:space:]]*$' "$file" || true)
}

validate_check() {
    local file="$1"
    check_cache_marker "$file"
    if [ "$(nonempty_count "$file")" -ne 1 ] || ! grep -Fxq 'ok: check' "$file"; then
        err check_summary_mismatch
    fi
}

validate_test_vm() {
    local file="$1"
    check_cache_marker "$file"
    if [ "$(nonempty_count "$file")" -ne 1 ] || ! grep -Fxq "$TEST_VM_SUMMARY" "$file"; then
        err test_vm_summary_mismatch
    fi
}

validate_test_list() {
    local file="$1" summary_count query_count names count unique
    check_cache_marker "$file"
    summary_count="$(grep -Fxc -- "$TEST_LIST_SUMMARY" "$file" || true)"
    query_count="$(grep -Fxc -- "$TEST_LIST_QUERY" "$file" || true)"
    [ "$summary_count" -eq 1 ] || err "test_list_summary_count:$summary_count"
    [ "$query_count" -eq 1 ] || err "test_list_query_count:$query_count"
    if grep -Fq 'next_order' "$file"; then err private_state_exposed; fi
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if [ "$line" = "$TEST_LIST_SUMMARY" ] || [ "$line" = "$TEST_LIST_QUERY" ]; then
            continue
        fi
        if printf '%s\n' "$line" | grep -Eq '^waitset_deadlines\.tests\..+ \(depth 0, Direct\) native$'; then
            continue
        fi
        if printf '%s\n' "$line" | grep -Fq ' native'; then
            err "unexpected_native_format:${line:0:160}"
        else
            err "unexpected_test_list_line:${line:0:160}"
        fi
    done < <(grep -v '^[[:space:]]*$' "$file" || true)
    names="$(sed -n 's/^waitset_deadlines\.tests\.\(.*\) (depth 0, Direct) native$/\1/p' "$file" | LC_ALL=C sort)"
    count="$(printf '%s\n' "$names" | grep -c . || true)"
    unique="$(printf '%s\n' "$names" | sort -u | grep -c . || true)"
    if [ "$count" -ne 8 ] || [ "$unique" -ne 8 ] || [ "$names" != "$EXPECTED_TESTS_TEXT" ]; then
        err native_test_identities_mismatch
    fi
}

validate_binary() {
    local file="$1" sha_line sha_count digest name basename_value
    check_cache_marker "$file"
    grep -Fq 'ELF 64-bit LSB executable, x86-64' "$file" || err not_elf64_x86_64_executable
    grep -Fq 'statically linked' "$file" || err not_statically_linked
    grep -Fq 'There is no dynamic section in this file.' "$file" || err dynamic_section_present
    if grep -Eq '^[[:space:]]*(INTERP|DYNAMIC)[[:space:]]+' "$file"; then
        err dynamic_program_header_present
    fi
    sha_count="$(grep -Ec '^[0-9a-f]{64}  .+$' "$file" || true)"
    if [ "$sha_count" -ne 1 ]; then
        err "sha256_line_count:$sha_count"
    else
        sha_line="$(grep -E '^[0-9a-f]{64}  .+$' "$file" | head -n 1)"
        digest="${sha_line%%  *}"
        name="${sha_line#*  }"
        basename_value="$(basename -- "$name")"
        [ "$digest" = "$EXPECTED_DEMO_BINARY_SHA256" ] || err demo_binary_sha256_mismatch
        [ "$basename_value" = "$EXPECTED_DEMO_BINARY_BASENAME" ] || err demo_binary_name_mismatch
    fi
    if ! awk '
        function flush_block(   flags) {
            if (block != "") {
                nblocks++
                if (match(block, /(^|[[:space:]])(RWE|RW|R E|R|W|E)([[:space:]]|$)/)) {
                    flags = substr(block, RSTART, RLENGTH)
                    if (index(flags, "W") > 0) bad = 1
                } else {
                    bad = 1
                }
            }
            block = ""
        }
        /^[[:space:]]*LOAD[[:space:]]/ { flush_block(); block = $0; inblock = 1; next }
        inblock {
            if ($0 ~ /^[[:space:]]*$/) { flush_block(); inblock = 0; next }
            if ($0 ~ /^[[:space:]]*[A-Z][A-Z0-9_]*[[:space:]]/) { flush_block(); inblock = 0; next }
            if ($0 ~ /^[[:space:]]/) { block = block " " $0; next }
            flush_block(); inblock = 0
        }
        END { flush_block(); exit (bad || nblocks == 0) ? 1 : 0 }
    ' "$file"; then
        err load_segment_check_failed
    fi
}

validate_pkg_sha256() {
    local file="$1" names count unique
    check_cache_marker "$file"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if ! printf '%s\n' "$line" | grep -Eq '^[^:]+: OK$'; then
            err "unexpected_pkg_sha256_line:${line:0:160}"
        fi
    done < <(grep -v '^[[:space:]]*$' "$file" || true)
    names="$(sed -n 's/^\([^:]*\): OK$/\1/p' "$file" | LC_ALL=C sort)"
    count="$(printf '%s\n' "$names" | grep -c . || true)"
    unique="$(printf '%s\n' "$names" | sort -u | grep -c . || true)"
    if [ "$names" != "$EXPECTED_STAGE_FILES_TEXT" ] || [ "$count" -ne 8 ] || [ "$unique" -ne 8 ]; then
        err pkg_sha256_file_set_mismatch
    fi
}

if [ "$#" -ne 2 ]; then
    printf 'usage: gate_contract.sh <lint|check|test-list|test-vm|binary|pkg-sha256> <log>\n' >&2
    exit 2
fi
kind="$1"
file="$2"
[ -f "$file" ] || { printf 'CONTRACT_FAIL kind=%s errors=missing_log\n' "$kind"; exit 1; }
case "$kind" in
    lint) validate_lint "$file" ;;
    check) validate_check "$file" ;;
    test-list) validate_test_list "$file" ;;
    test-vm) validate_test_vm "$file" ;;
    binary) validate_binary "$file" ;;
    pkg-sha256) validate_pkg_sha256 "$file" ;;
    *) err "unknown_kind:$kind" ;;
esac
if [ "${#errors[@]}" -gt 0 ]; then
    joined="$(IFS=';'; printf '%s' "${errors[*]}")"
    printf 'CONTRACT_FAIL kind=%s errors=%s\n' "$kind" "$joined"
    exit 1
fi
if [ "$kind" = "lint" ]; then
    printf 'CONTRACT_PASS kind=lint published_unmarked_copy_advice_only=true extra_findings=0 cache_fallback=false\n'
else
    printf 'CONTRACT_PASS kind=%s errors=0\n' "$kind"
fi
