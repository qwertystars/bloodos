#!/usr/bin/env bash
# Provision a freestanding-capable Blood compiler and matching sealed std-store from the
# pinned Blood source snapshot plus toolchain/patches/blood-freestanding.patch.
#
# All extracted source, cache, compiler output, and the sealed std-store stay under the
# private toolchain cache (or BLOODOS_PATCHED_TOOLCHAIN). The result is reusable only for
# the exact pinned patch + source + seed hashes and verified compiler/std-store hashes
# checked below (legacy stamps can omit the store hash). Source/seed/dependency pins are fixed; the
# script fails closed on any mismatch before a build or cache reuse.
#
# Usage (from anywhere in the repository):
#   toolchain/scripts/provision_patched_toolchain.sh
# Output is data. Never evaluate paths as shell commands.
set -euo pipefail

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-script}"
bloodos_checkout_root() {
    local d best="" p
    d="$(CDPATH= cd -- "$1" && pwd -P)" || return 1
    p="$d"
    while [ -n "$p" ] && [ "$p" != "/" ]; do
        if [ -d "$p/.bloodos" ]; then best="$p"; fi
        p="$(dirname -- "$p")"
    done
    [ -n "$best" ] || return 1
    printf '%s\n' "$best"
}
BLOODOS_CHECKOUT_ROOT="$(bloodos_checkout_root "$(dirname -- "${BASH_SOURCE[0]:-$0}")")" || {
    echo "$BLOODOS_LABEL: cannot locate checkout .bloodos root" >&2
    exit 2
}
bloodos_validate_workspace_root() {
    local cand="$1" root="$2"
    case "$cand" in /*) ;; *) return 1;; esac
    case "/$cand/" in *"/../"*|*"/./"*) return 1;; esac
    [ -d "$cand" ] && [ ! -L "$cand" ] || return 1
    [ "$(realpath -e -- "$cand")" = "$cand" ] || return 1
    [ -n "$root" ] || return 1
    if [ "$cand" = "$root" ]; then return 0; fi
    case "$cand" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_workspace() {
    local cand="$1" root="$2"
    if ! bloodos_validate_workspace_root "$cand" "$root"; then
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT (must be checkout root or isolated checkout under .bloodos, not private/symlink/traversal): $cand" >&2
        exit 2
    fi
    printf '%s\n' "$cand"
}
bloodos_norm_path() {
    local val="$1" root="$2" path rp
    [ -n "$val" ] || return 1
    case "$val" in
        /*) path="$val" ;;
        *) case "/$val/" in *"/../"*|*"/./"*) return 1;; esac; path="$root/$val" ;;
    esac
    case "/$path/" in *"/../"*|*"/./"*) return 1;; esac
    rp="$(realpath -m -- "$path")" || return 1
    [ "$rp" = "$path" ] || return 1
    case "$rp" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) printf '%s\n' "$rp"; return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_path "$val" "$root")"; then
        echo "$BLOODOS_LABEL: invalid $name (must be inside checkout .bloodos tree, not private/symlink/traversal/external): $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
SCRIPT_REPO="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
_bloodos_default="$SCRIPT_REPO"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "provision_patched_toolchain: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "provision_patched_toolchain: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "provision_patched_toolchain: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
PATCH="$SCRIPT_REPO/toolchain/patches/blood-freestanding.patch"
if [ -n "${BLOOD_SOURCE_TARBALL:-}" ]; then
    TARBALL="$BLOOD_SOURCE_TARBALL"
elif [ -r "$TOOL/source/blood-main-full.tar.gz" ]; then
    TARBALL="$TOOL/source/blood-main-full.tar.gz"
else
    TARBALL="$ROOT/.bloodos/work/bloodos-research/blood-main-full.tar.gz"
fi
TARBALL="$(bloodos_resolve_override BLOOD_SOURCE_TARBALL "$TARBALL" "$BLOODOS_CHECKOUT_ROOT")"
SEED_ARCHIVE="$(bloodos_resolve_override BLOOD_SEED_ARCHIVE "${BLOOD_SEED_ARCHIVE:-$TOOL/blood-0.0.23-linux-x86_64.tar.gz}" "$BLOODOS_CHECKOUT_ROOT")"
SEED_BLOOD="$(bloodos_resolve_override BLOOD_SEED_COMPILER "${BLOOD_SEED_COMPILER:-$TOOL/v0.0.23/blood}" "$BLOODOS_CHECKOUT_ROOT")"
CLANG_BIN="$(bloodos_resolve_override BLOOD_TEMP_CLANG_BIN "${BLOOD_TEMP_CLANG_BIN:-$TOOL/temp-deps/root/usr/lib/llvm-21/bin}" "$BLOODOS_CHECKOUT_ROOT")"
TEMP_DEBS_DIR="$(bloodos_resolve_override BLOOD_TEMP_DEBS_DIR "${BLOOD_TEMP_DEBS_DIR:-$TOOL/temp-deps/debs}" "$BLOODOS_CHECKOUT_ROOT")"
OUT_BASE="$(bloodos_resolve_override BLOODOS_PATCHED_TOOLCHAIN "${BLOODOS_PATCHED_TOOLCHAIN:-$TOOL/freestanding-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"

PINNED_PATCH_SHA="c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
PINNED_TARBALL_SHA="18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
PINNED_SEED_ARCHIVE_SHA="22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"
PINNED_SEED_COMPILER_SHA="94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654"
PINNED_COMPILER_SHA="5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
PINNED_STD_STORE_SHA="d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"
PINNED_CLANG_SHA="412bbe8c60571a1eb06f48fde89635033621caeb01a9b4ee76d46711bae8e932"
PINNED_LLD_SHA="6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c"
PINNED_CLANG_DEB_SHA="792701d9c82e5f237879cc0bda552d8a127ea24b0c7d520e815aff14bd314b03"
PINNED_LLD_DEB_SHA="eb4f4208329364938c91d958fcdc3226db032c88ae3529adce13c4f3983c0603"

die() { printf 'provision_patched_toolchain: %s\n' "$*" >&2; exit 2; }
need_file() {
    local path="$1" label="$2"
    [ -r "$path" ] || die "missing pinned $label $path"
}
check_hash() {
    local path="$1" want="$2" label="$3"
    need_file "$path" "$label"
    local got
    got="$(sha256sum "$path" | awk '{print $1}')"
    [ "$got" = "$want" ] || die "$label hash mismatch for $path: got $got, want $want"
}

need_file "$PATCH" "compiler/std patch"
need_file "$TARBALL" "Blood source tarball (set BLOOD_SOURCE_TARBALL)"
need_file "$SEED_ARCHIVE" "Blood seed archive (set BLOOD_SEED_ARCHIVE)"
[ -x "$SEED_BLOOD" ] || die "missing pinned Blood v0.0.23 seed compiler $SEED_BLOOD (set BLOOD_SEED_COMPILER)"
[ -x "$CLANG_BIN/clang" ] || die "missing temporary host Clang at $CLANG_BIN (set BLOOD_TEMP_CLANG_BIN)"
[ -f "$CLANG_BIN/lld" ] && [ ! -L "$CLANG_BIN/lld" ] && [ -x "$CLANG_BIN/lld" ] ||
    die "expected regular executable LLD"
# Clang resolves the driver name ld.lld. Require the same file whose bytes
# are pinned below, including when the package uses a relative symlink.
[[ "$CLANG_BIN/ld.lld" -ef "$CLANG_BIN/lld" ]] ||
    die "ld.lld does not resolve to pinned LLD"

# Verify all pinned inputs/dependencies before trusting or building anything.
check_hash "$PATCH" "$PINNED_PATCH_SHA" "patch"
check_hash "$TARBALL" "$PINNED_TARBALL_SHA" "source tarball"
check_hash "$SEED_ARCHIVE" "$PINNED_SEED_ARCHIVE_SHA" "seed archive"
check_hash "$SEED_BLOOD" "$PINNED_SEED_COMPILER_SHA" "seed compiler"
check_hash "$CLANG_BIN/clang" "$PINNED_CLANG_SHA" "temporary Clang"
check_hash "$CLANG_BIN/lld" "$PINNED_LLD_SHA" "temporary LLD"
check_hash "$TEMP_DEBS_DIR/clang-21_1%3a21.1.8-6ubuntu1_amd64.deb" "$PINNED_CLANG_DEB_SHA" "temporary Clang deb"
check_hash "$TEMP_DEBS_DIR/lld-21_1%3a21.1.8-6ubuntu1_amd64.deb" "$PINNED_LLD_DEB_SHA" "temporary LLD deb"

# Cache key includes patch, source, and seed compiler identities. The legacy key is only
# consulted when its full stamp and actual compiler/store hashes pass the same fixed pins.
key="${PINNED_PATCH_SHA:0:16}-${PINNED_TARBALL_SHA:0:16}-${PINNED_SEED_COMPILER_SHA:0:16}"
legacy_key="${PINNED_PATCH_SHA:0:16}-${PINNED_TARBALL_SHA:0:16}"

validate_cache_dir() {
    local dir="$1"
    local part
    for part in "$dir" "$dir/blood" "$dir/std-store" "$dir/std-store/sysroot.k2" "$dir/stamp"; do
        [ ! -L "$part" ] || return 1
    done
    [ -f "$dir/blood" ] && [ -f "$dir/std-store/sysroot.k2" ] && [ -f "$dir/stamp" ] || return 1
    [ -x "$dir/blood" ] && [ -r "$dir/std-store/sysroot.k2" ] && [ -r "$dir/stamp" ] || return 1
    grep -qx "patch_sha256=$PINNED_PATCH_SHA" "$dir/stamp" || return 1
    grep -qx "source_tarball_sha256=$PINNED_TARBALL_SHA" "$dir/stamp" || return 1
    grep -qx "seed_archive_sha256=$PINNED_SEED_ARCHIVE_SHA" "$dir/stamp" || return 1
    grep -qx "seed_compiler_sha256=$PINNED_SEED_COMPILER_SHA" "$dir/stamp" || return 1
    grep -qx "compiler_sha256=$PINNED_COMPILER_SHA" "$dir/stamp" || return 1
    local got_compiler got_store
    got_compiler="$(sha256sum "$dir/blood" | awk '{print $1}')"
    got_store="$(sha256sum "$dir/std-store/sysroot.k2" | awk '{print $1}')"
    [ "$got_compiler" = "$PINNED_COMPILER_SHA" ] || return 1
    [ "$got_store" = "$PINNED_STD_STORE_SHA" ] || return 1
    if grep -q '^std_store_sysroot_sha256=' "$dir/stamp"; then
        grep -qx "std_store_sysroot_sha256=$PINNED_STD_STORE_SHA" "$dir/stamp" || return 1
    fi
    return 0
}

for candidate in "$OUT_BASE/$key" "$OUT_BASE/$legacy_key"; do
    if validate_cache_dir "$candidate"; then
        printf 'BLOOD=%s\nBLOOD_STD_STORE=%s\n' "$candidate/blood" "$candidate/std-store"
        exit 0
    fi
done

# Cache lookup cannot authorize a cold compiler build. Keep the cold path
# dormant until a reviewed gate can establish ownership before execution.
printf '%s\n' 'provision_patched_toolchain: heavy gate retired; cold build refused' >&2
exit 77

out="$OUT_BASE/$key"
mkdir -p "$OUT_BASE"
tmp="$TMP_BASE/provision-patched-$$"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src" "$tmp/cache"
chmod 700 "$tmp" "$tmp/cache"
export TMPDIR="$tmp" TMP="$tmp" TEMP="$tmp"
tar -xzf "$TARBALL" -C "$tmp/src" blood-dev
cd "$tmp/src/blood-dev"
patch -p1 --batch --forward < "$PATCH" >/dev/null

export PATH="$CLANG_BIN:$PATH"
export BLOOD_JOBS=1 BLOOD_THREADS=1
BLOOD_STD_STORE=0 BLOOD_CACHE_DIR="$tmp/cache" "$SEED_BLOOD" build --dev blood.drive.main -o "$tmp/blood" >&2
BLOOD_STD_STORE=0 BLOOD_CACHE_DIR="$tmp/cache" "$tmp/blood" build --std-store "$tmp/std-store" >&2
built_sha="$(sha256sum "$tmp/blood" | awk '{print $1}')"
store_sha="$(sha256sum "$tmp/std-store/sysroot.k2" | awk '{print $1}')"
[ "$built_sha" = "$PINNED_COMPILER_SHA" ] || die "built compiler hash mismatch: got $built_sha, want $PINNED_COMPILER_SHA"
[ "$store_sha" = "$PINNED_STD_STORE_SHA" ] || die "built std-store hash mismatch: got $store_sha, want $PINNED_STD_STORE_SHA"
cat > "$tmp/stamp" <<STAMP
patch_sha256=$PINNED_PATCH_SHA
source_tarball_sha256=$PINNED_TARBALL_SHA
seed_archive_sha256=$PINNED_SEED_ARCHIVE_SHA
seed_compiler_sha256=$PINNED_SEED_COMPILER_SHA
compiler_sha256=$built_sha
std_store_sysroot_sha256=$store_sha
STAMP
validate_cache_dir "$tmp" || die "newly built cache failed self-validation"
rm -rf "$tmp/src" "$tmp/cache"
rm -rf "$out"
mv "$tmp" "$out"
trap - EXIT
printf 'BLOOD=%s\nBLOOD_STD_STORE=%s\n' "$out/blood" "$out/std-store"
