#!/bin/bash
# Local host-only regression. Requires the pinned warm input cache.
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."
[[ ! -L .bloodos && ! -L .bloodos/tmp ]] || exit 2
mkdir -p -m 700 .bloodos/tmp
scratch=$(mktemp -d .bloodos/tmp/provision-check.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
runner=toolchain/scripts/provision_patched_toolchain.sh
# Do not exercise the cold branch if its unconditional stop is removed.
awk '
    /^exit 77$/ { stop = NR }
    /^out="\$OUT_BASE\/\$key"$/ { cold = NR }
    END { exit !(stop && cold && stop < cold) }
' "$runner"
lookup() {
    env -i PATH=/usr/bin:/bin "$@" /bin/bash "$runner" >"$scratch/out" 2>"$scratch/err"
}
refuse() {
    local want=$1 reason=$2 rc=0
    shift 2
    lookup "$@" || rc=$?
    if [[ $rc != "$want" || -s $scratch/out ]] || ! grep -Fq "$reason" "$scratch/err"; then
        printf 'expected %s (%s), observed %s\n' "$want" "$reason" "$rc" >&2
        exit 1
    fi
}
lookup || { echo 'Warm cache or pinned inputs unavailable; verification blocked' >&2; exit 2; }
grep -q '^BLOOD_STD_STORE=' "$scratch/out"
compiler=$(sed -n 's/^BLOOD=//p' "$scratch/out")
[[ $compiler == "$PWD"/.bloodos/toolchains/*/blood && -f $compiler ]] || exit 1
cache=${compiler%/blood}
mkdir "$scratch/cache"
override="BLOODOS_PATCHED_TOOLCHAIN=$PWD/$scratch/cache"
refuse 77 'cold build refused' "$override"
ln -s "$cache" "$scratch/cache/${cache##*/}"
refuse 77 'cold build refused' "$override"
mkdir "$scratch/bin"
touch "$scratch/bin/"{clang,lld,ld.lld}
chmod 700 "$scratch/bin/"{clang,lld,ld.lld}
refuse 2 'ld.lld does not resolve to pinned LLD' "BLOOD_TEMP_CLANG_BIN=$PWD/$scratch/bin"
echo 'PASS: warm lookup, cold refusal, symlink refusal and linker identity'
