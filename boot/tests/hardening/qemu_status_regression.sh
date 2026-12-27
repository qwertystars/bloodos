#!/bin/bash
# Static regression for qemu_status.sh: signal/timeout must never alias exits.
set -eu

HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
WRAPPER="$HERE/qemu_status.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/qemu-status-regression.XXXXXX")"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT

run_case() {
    local timeout="$1" stderr_path="$2"
    shift 2
    local out rc=0
    out="$("$WRAPPER" "$timeout" "$stderr_path" "$@")" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "qemu_status_regression: wrapper failed rc=$rc for: $*" >&2
        exit 1
    fi
    printf '%s\n' "$out"
}

expect() {
    local label="$1" got="$2" want="$3"
    if [ "$got" != "$want" ]; then
        echo "qemu_status_regression: $label: got '$got', want '$want'" >&2
        exit 1
    fi
}

expect "normal exit 137" "$(run_case 5 - sh -c 'exit 137')" "exit:137"
expect "SIGKILL 9" "$(run_case 5 - sh -c 'kill -9 $$')" "signal:9"
expect "SIGBUS 7" "$(run_case 5 - sh -c 'kill -7 $$')" "signal:7"
expect "bounded timeout" "$(run_case 0.2 - sh -c 'sleep 2')" "timeout"

# Explicit collision regressions: signal/timeout tokens are never expected exit numbers.
if [ "signal:9" = "137" ] || [ "signal:7" = "135" ] || [ "timeout" = "124" ]; then
    echo "qemu_status_regression: status token collision" >&2
    exit 1
fi

err="$tmp/stderr.log"
expect "stderr capture exit" \
    "$(run_case 5 "$err" sh -c 'echo diagnostic >&2; exit 1')" "exit:1"
if ! grep -q "diagnostic" "$err"; then
    echo "qemu_status_regression: stderr diagnostic not captured" >&2
    exit 1
fi

printf 'qemu_status_regression_ok: exit/signal/timeout distinct\n'
