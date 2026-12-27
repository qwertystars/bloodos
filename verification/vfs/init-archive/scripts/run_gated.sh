#!/bin/bash
# Retired deferred gated handoff for the init_vfs public package.
# Active lane Python privacy/sanitization/gate-output/evidence tooling was
# removed under the no-Python-files rule and preserved under
# .bloodos/work/python-retired/vfs-lanes/. This script fails closed and invokes
# no interpreter, heavy gate, compiler, or QEMU. Blood sources, stage package,
# and frozen pre-retirement evidence remain intact; a Blood-native gated
# handoff is pending.
set -euo pipefail
umask 077

LANE="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/.." && pwd -P)"
CHECKOUT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then CHECKOUT="$d"; break; fi
    d="$(dirname -- "$d")"
done
[ -n "$CHECKOUT" ] || { echo "init-vfs: cannot locate checkout root" >&2; exit 2; }
for d in "$CHECKOUT/.bloodos" "$CHECKOUT/.bloodos/tmp"; do
    [ ! -L "$d" ] || { echo "init-vfs: refusing symlinked scratch path $d" >&2; exit 2; }
done

echo "init-vfs: retired; Python gated-handoff tooling was removed and no active gated runner exists" >&2
exit 2
