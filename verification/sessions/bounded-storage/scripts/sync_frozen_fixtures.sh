#!/usr/bin/env bash
# Shell replacement for the retired frozen-fixture sync helper.
# Regenerates or checks the byte-identical frozen fixture mirrors under
# inputs/frozen/{lifetime,state}/tests/source/ from their delta owners.
set -euo pipefail
export LC_ALL=C

WORK="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$WORK/../../.." && pwd -P)"

die() { printf 'sync_frozen_fixtures: %s\n' "$*" >&2; exit 2; }
failures=0
fail_line() { printf 'FAIL %s\n' "$*"; failures=$((failures + 1)); }

MIRROR_PAIRS=(
  "inputs/frozen/lifetime/tests/source/lifetime_authority_ready_fixtures.blood|inputs/deltas/ready/lifetime_authority_ready_fixtures.blood"
  "inputs/frozen/lifetime/tests/source/lifetime_published_host_fixtures.blood|inputs/deltas/published_host/lifetime_published_host_fixtures.blood"
  "inputs/frozen/lifetime/tests/source/lifetime_quota_review_fixtures.blood|inputs/deltas/quota_release/lifetime_quota_review_fixtures.blood"
  "inputs/frozen/state/tests/source/interleaving_published_host_fixtures.blood|inputs/deltas/published_host/interleaving_published_host_fixtures.blood"
  "inputs/frozen/state/tests/source/interleaving_quota_fixtures.blood|inputs/deltas/quota_release/interleaving_quota_fixtures.blood"
  "inputs/frozen/state/tests/source/interleaving_ready_fixtures.blood|inputs/deltas/ready/interleaving_ready_fixtures.blood"
)
MIRROR_TREES=(
  "inputs/frozen/lifetime/tests/source"
  "inputs/frozen/state/tests/source"
)

check_mirrors() {
  failures=0
  local pair target owner tree entry rel actual expected expected_one
  for pair in "${MIRROR_PAIRS[@]}"; do
    target="${pair%%|*}"
    owner="${pair#*|}"
    if [ -L "$WORK/$owner" ] || [ ! -f "$WORK/$owner" ]; then
      fail_line "missing/symlink owner fixture: $owner"
      continue
    fi
    if [ -L "$WORK/$target" ] || [ ! -f "$WORK/$target" ]; then
      fail_line "missing/symlink frozen mirror: $target"
      continue
    fi
    if ! cmp -s -- "$WORK/$owner" "$WORK/$target"; then
      fail_line "frozen mirror differs from owner: $target != $owner"
    fi
  done
  for tree in "${MIRROR_TREES[@]}"; do
    if [ -L "$WORK/$tree" ] || [ ! -d "$WORK/$tree" ]; then
      fail_line "missing/symlink mirror tree: $tree"
      continue
    fi
    while IFS= read -r entry; do
      rel="${entry#"$WORK/"}"
      fail_line "non-regular entry in mirror tree: $rel"
    done < <(find "$WORK/$tree" -mindepth 1 -maxdepth 1 ! -type f -print)
    actual="$(find "$WORK/$tree" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' | sort)"
    expected=""
    for pair in "${MIRROR_PAIRS[@]}"; do
      target="${pair%%|*}"
      case "$target" in
        "$tree"/*)
          expected_one="${target##*/}"
          expected+="$expected_one"$'\n'
          ;;
      esac
    done
    expected="$(printf '%s' "$expected" | sort)"
    if [ "$actual" != "$expected" ]; then
      fail_line "mirror tree file set drift $tree: actual=[$actual] expected=[$expected]"
    fi
  done
  [ "$failures" -eq 0 ]
}

mode="write"
if [ "$#" -gt 1 ]; then
  die "usage: sync_frozen_fixtures.sh [--check]"
elif [ "$#" -eq 1 ]; then
  [ "$1" = "--check" ] || die "usage: sync_frozen_fixtures.sh [--check]"
  mode="check"
fi

if [ "$WORK" != "$ROOT/verification/sessions/bounded-storage" ] || [ -L "$WORK" ]; then
  die "unexpected or symlinked lane path"
fi

if [ "$mode" = "check" ]; then
  if check_mirrors; then
    printf 'sync_frozen_fixtures: PASS frozen mirrors match owner fixtures files=%d\n' "${#MIRROR_PAIRS[@]}"
    exit 0
  fi
  exit 1
fi

for pair in "${MIRROR_PAIRS[@]}"; do
  target="${pair%%|*}"
  owner="${pair#*|}"
  if [ -L "$WORK/$owner" ] || [ ! -f "$WORK/$owner" ]; then
    die "missing/symlink owner $owner"
  fi
  if [ -L "$WORK/$target" ]; then
    die "refusing symlink mirror $target"
  fi
  if [ -e "$WORK/$target" ] && [ ! -f "$WORK/$target" ]; then
    die "refusing non-regular mirror $target"
  fi
  if [ ! -f "$WORK/$target" ] || ! cmp -s -- "$WORK/$owner" "$WORK/$target"; then
    mkdir -p -- "$(dirname -- "$WORK/$target")"
    cat -- "$WORK/$owner" > "$WORK/$target"
  fi
done

if ! check_mirrors; then
  exit 1
fi
printf 'sync_frozen_fixtures: wrote frozen mirrors from delta owners files=%d\n' "${#MIRROR_PAIRS[@]}"
for pair in "${MIRROR_PAIRS[@]}"; do
  target="${pair%%|*}"
  printf '  %s  %s\n' "$(sha256sum -- "$WORK/$target" | awk '{print $1}')" "$target"
done
