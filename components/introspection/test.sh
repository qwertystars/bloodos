#!/bin/bash
# Reproducible lane verification for components/introspection using the pinned Blood toolchain
# and a private cache/scratch workspace. The staged workspace contains the unmodified real
# components/sessions sources, so no policy model is duplicated in this lane.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="${BLOODOS_INTROSPECTION_WORK:-$HOME/.cache/tmp/opencode/bloodos-introspection-work}"
WS="$WORK/ws"
CACHE="$WORK/cache"
DB="$WORK/db"
PKGCACHE="$WORK/pkgcache"
ARTIFACTS="$WORK/artifacts"

if [ ! -x "$BLOOD" ]; then
    echo "introspection/test: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ ! -f "$REPO/components/sessions/sessions.blood" ]; then
    echo "introspection/test: missing real sessions source at $REPO/components/sessions" >&2
    exit 2
fi

rm -rf "$WS"
mkdir -p "$WS/introspection" "$WS/sessions" "$CACHE" "$DB" "$PKGCACHE" "$ARTIFACTS"
chmod 700 "$WORK" "$CACHE" "$DB" "$PKGCACHE" "$ARTIFACTS"
chmod go-w "$CACHE" "$DB" "$PKGCACHE"

# Stage the isolated workspace: lane sources + unmodified real sessions package copied in.
cp "$ROOT"/*.blood "$ROOT/blood-lint.json" "$WS/introspection/"
cp "$REPO/components/sessions"/*.blood "$REPO/components/sessions/blood-lint.json" "$WS/sessions/"
printf 'Workspace { members: ["introspection", "sessions"] }\n' > "$WS/workspace.blood"
# Workspace lint reads workspace-level config; keep the same scoped lane allowances.
cp "$ROOT/blood-lint.json" "$WS/blood-lint.json"

export BLOOD_CACHE_DIR="$CACHE"
export BLOOD_PKG_CACHE="$PKGCACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

cd "$WS/introspection"
echo "== pinned compiler =="
"$BLOOD" --version
echo "== authoritative sessions source hashes (copied unmodified into scratch workspace) =="
( cd "$REPO/components/sessions" && sha256sum package.blood sessions.blood sessions_tests.blood demo.blood )
echo "== lane source hashes =="
( cd "$ROOT" && sha256sum package.blood introspection.blood introspection_tests.blood demo.blood )
echo "== blood check . =="
"$BLOOD" --db "$DB" check .
echo "== blood lint . =="
"$BLOOD" --db "$DB" lint .
echo "== blood test --engine vm . =="
"$BLOOD" --db "$DB" test --engine vm .
echo "== blood test --engine native . =="
"$BLOOD" --db "$DB" test --engine native .
echo "== build and run demo =="
"$BLOOD" --db "$DB" build --dev introspection.demo.main -o "$ARTIFACTS/introspection-demo"
"$ARTIFACTS/introspection-demo"
echo "demo_exit=$?"
echo "== recorded scope =="
echo "scope: host Blood VM/native structured-query policy-model prototype over real sessions model"
echo "not an OS enforcement, booted guest, auth, secret-broker, durable-audit, or I5/G3/G6 result"
echo "scratch=$WORK"
