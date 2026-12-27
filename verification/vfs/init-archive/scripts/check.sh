#!/bin/bash
# Shell-only lightweight verification for the portable init_vfs candidate.
# Active Python generators/verifiers/tests were removed under the
# no-Python-files rule and preserved under .bloodos/work/python-retired/vfs-lanes/.
# The last frozen pinned Python snapshot input (inputs/frozen/fix/reference.py)
# was retired on 2026-12-27 and preserved under
# .bloodos/work/python-retired/frozen/; historical pins/manifests retain its
# pre-retirement hash unchanged. This reduced check validates file presence,
# remaining pinned/frozen snapshot hashes, stage/fixture manifests, source/stage
# byte parity, and absence of Python files in the lane. It invokes no
# interpreter, compiler, build, QEMU, scope, or external scratch, and leaves
# frozen evidence untouched (stdout only).
set -euo pipefail
LANE="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/.." && pwd -P)"
fail() { printf 'init-vfs check: FAIL: %s\n' "$*" >&2; exit 1; }
require_file() {
    [ -f "$LANE/$1" ] || fail "missing required file: $1"
    [ ! -L "$LANE/$1" ] || fail "symlink refused for required file: $1"
}
check_hash() {
    local rel="$1" expected="$2" actual
    require_file "$rel"
    actual="$(sha256sum "$LANE/$rel" | awk '{print $1}')"
    [ "$actual" = "$expected" ] || fail "pinned hash mismatch: $rel ($actual != $expected)"
}

echo "== shell-only reduced package checks (historical Python checks retired) =="
for rel in \
    inputs/init_archive.blood \
    inputs/vfs.blood \
    source/init_vfs.blood \
    source/init_vfs_tests.blood \
    source/init_vfs_fixtures.blood \
    source/demo.blood \
    source/package.blood \
    source/blood-lint.json \
    stage/MANIFEST.sha256 \
    stage/.team-init-vfs-public-stage \
    fixtures/MANIFEST.sha256 \
    fixtures/MANIFEST.json \
    pins.json; do
    require_file "$rel"
done
[ ! -e "$LANE/inputs/frozen/fix/reference.py" ] && [ ! -L "$LANE/inputs/frozen/fix/reference.py" ] \
    || fail "retired frozen Python snapshot returned: inputs/frozen/fix/reference.py"

echo "== pinned dependency/frozen snapshot hashes =="
check_hash inputs/init_archive.blood 1ce749c83f07d08fb09621b2d3fb10209b1d3ca7904bfafeab091ec65eae7764
check_hash inputs/vfs.blood 5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184
check_hash source/demo.blood 32a79cfadd37d60e2e7a624f3fb7a988851a7501c3cc171523dafab2f6c0372c
# inputs/frozen/fix/reference.py retired 2026-12-27 (pre-retirement hash
# e6d31cc198f46b562ff25b87f5cbbef96b6c975de49e48eb16880e21459ea9a1 remains in
# historical pins.json/manifests; preserved under .bloodos/work/python-retired/frozen/).
check_hash inputs/frozen/final/run_gated.sh 752a7f9e847dbb1c25e10e748e4bb8f6d5f050e512c0520a106e7cbee3d5d096
check_hash inputs/frozen/fix/init_vfs.blood 891449945ba3ed85d72440eaaa2810571ff18844f151a2593b1cae009ce60569
check_hash inputs/frozen/fix/run_gated.sh 088037295d8999cf0d2e70c05bc48efdf6cf087454d48f77cec28420b99ca09b
check_hash evidence/preserved/team-init-vfs-REVIEW.md 59d4de5f132fc479bd684f49222a2519325a0929c6a2a8dea37f7c733310811c
check_hash evidence/preserved/team-init-vfs-fix-REVIEW.md fba12008a34bae8afe2b1dfa6b29eb3d942250a99fc554295045fef8281d592d

echo "== frozen stage and fixture manifests =="
( cd "$LANE/stage" && sha256sum -c MANIFEST.sha256 )
( cd "$LANE/fixtures" && sha256sum -c MANIFEST.sha256 )

echo "== source/inputs/stage byte parity =="
for f in blood-lint.json demo.blood init_vfs.blood init_vfs_fixtures.blood init_vfs_tests.blood package.blood; do
    cmp -s "$LANE/source/$f" "$LANE/stage/package/$f" || fail "stage differs from source: $f"
done
cmp -s "$LANE/inputs/init_archive.blood" "$LANE/stage/package/init_archive.blood" || fail "stage differs from init_archive snapshot"
cmp -s "$LANE/inputs/vfs.blood" "$LANE/stage/package/vfs.blood" || fail "stage differs from published vfs snapshot"

echo "== no Python files remain in lane =="
active_py="$(find "$LANE" -type f -name '*.py' -print)"
if [ -n "$active_py" ]; then
    printf '%s\n' "$active_py" >&2
    fail "Python file remains in retired lane (preserve under .bloodos/work/python-retired/frozen/)"
fi

echo "PASS lightweight init-vfs shell checks (reduced coverage; retired Python checks not run)"
