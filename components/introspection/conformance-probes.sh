#!/bin/bash
# Rerun the independent conformance probes from verification/introspection/probes/ against
# the current component in a private scratch workspace on both VM and native engines.
# Read-only on verification/; stages unmodified component, sessions, and probe sources.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
VERIFY="$REPO/verification/introspection/probes"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="${BLOODOS_INTROSPECTION_PROBES_WORK:-$HOME/.cache/tmp/opencode/bloodos-introspection-probes}"
CACHE="$WORK/cache"
PKGCACHE="$WORK/pkgcache"
STAGES="$WORK/stages"

if [ ! -x "$BLOOD" ]; then
    echo "conformance-probes: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ ! -d "$VERIFY" ]; then
    echo "conformance-probes: missing verification probes at $VERIFY" >&2
    exit 2
fi

rm -rf "$WORK"
mkdir -p "$CACHE" "$PKGCACHE" "$STAGES"
chmod 700 "$WORK" "$CACHE" "$PKGCACHE"
export BLOOD_CACHE_DIR="$CACHE"
export BLOOD_PKG_CACHE="$PKGCACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

stage_probe() {
    local probe="$1"
    local stage="$STAGES/$probe"
    local ws="$stage/ws"
    mkdir -p "$ws/introspection" "$ws/sessions" "$ws/verify" "$stage/db"
    cp "$ROOT"/*.blood "$ROOT/blood-lint.json" "$ws/introspection/"
    cp "$REPO/components/sessions"/*.blood "$REPO/components/sessions/blood-lint.json" "$ws/sessions/"
    printf 'Workspace { members: ["introspection", "sessions", "verify"] }\n' > "$ws/workspace.blood"
    printf 'Package { name: "verify", src: ".", caps: [], deps: [Dep { name: "introspection" }, Dep { name: "sessions" }] }\n' > "$ws/verify/package.blood"
    cp "$VERIFY/$probe.blood" "$ws/verify/"
    # Scratch-only API adaptation for the trusted-issuance contract: the immutable historical
    # probes call Service.new directly; rewrite each call to Service.new_with_key with a unique
    # explicit key per service instance, leaving the verification source untouched.
    PROBE="$ws/verify/$probe.blood" python3 - <<'PYADAPT'
import os, pathlib
path = pathlib.Path(os.environ["PROBE"])
text = path.read_text()
needle = "introspection.Service.new("
out = []
pos = 0
key = 7001
while True:
    i = text.find(needle, pos)
    if i < 0:
        out.append(text[pos:])
        break
    out.append(text[pos:i])
    j = i + len(needle)
    depth = 1
    k = j
    while k < len(text) and depth > 0:
        ch = text[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        k += 1
    if depth != 0:
        raise SystemExit("unbalanced Service.new call")
    args = text[j:k]
    out.append("introspection.Service.new_with_key(" + args + ", " + str(key) + "u64)")
    key += 1
    pos = k + 1
path.write_text("".join(out))
PYADAPT
    echo "$ws"
}

echo "== pinned compiler =="
"$BLOOD" --version
echo "== note: historical probes staged for scratch-only Service.new -> Service.new_with_key adaptation =="
echo "== input hashes =="
( cd "$REPO" && sha256sum \
    components/introspection/introspection.blood \
    components/introspection/demo.blood \
    components/sessions/sessions.blood \
    verification/introspection/probes/cross_service_caller_conformance.blood \
    verification/introspection/probes/capability_existence_metadata_conformance.blood \
    verification/introspection/probes/hidden_display_oracle_conformance.blood \
    verification/introspection/probes/private_caller_construct_probe.blood \
    verification/introspection/probes/private_caller_field_probe.blood )

for probe in \
    cross_service_caller_conformance \
    capability_existence_metadata_conformance \
    hidden_display_oracle_conformance; do
    WS="$(stage_probe "$probe")"
    DB="$STAGES/$probe/db"
    echo "== conformance probe $probe: check =="
    ( cd "$WS/verify" && "$BLOOD" --db "$DB" check . )
    echo "== conformance probe $probe: VM =="
    ( cd "$WS/verify" && "$BLOOD" --db "$DB" test --engine vm . )
    echo "== conformance probe $probe: native =="
    ( cd "$WS/verify" && "$BLOOD" --db "$DB" test --engine native . )
done

for probe in private_caller_construct_probe private_caller_field_probe; do
    WS="$(stage_probe "$probe")"
    DB="$STAGES/$probe/db"
    echo "== negative compile probe $probe: expected rejection =="
    set +e
    out="$(cd "$WS/verify" && "$BLOOD" --db "$DB" check . 2>&1)"
    rc=$?
    set -e
    printf '%s\n' "$out"
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: $probe unexpectedly compiled"
        exit 1
    fi
    if [ "$probe" = "private_caller_construct_probe" ]; then
        printf '%s\n' "$out" | grep -q "privacy_violation" || {
            echo "FAIL: expected privacy_violation"; exit 1;
        }
    else
        printf '%s\n' "$out" | grep -q "sealed_field_read" || {
            echo "FAIL: expected sealed_field_read"; exit 1;
        }
    fi
    echo "PASS: $probe rejected (rc=$rc)"
done

echo "== scope =="
echo "independent conformance probes passed native+VM in isolated scratch workspace; not I5/G3/G6 conformance"
rm -rf "$WORK"
