#!/usr/bin/env python3
"""Sanitize retained gated log text: replace host checkout/lane/user paths."""
from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True


def main() -> int:
    root = sys.argv[1]
    lane = sys.argv[2]
    user = sys.argv[3]
    data = sys.stdin.read()
    data = data.replace(lane, "<lane>")
    data = data.replace(root, "<root>")
    data = re.sub("/" + "home/[A-Za-z0-9._-]+", "/" + "home/<user>", data)
    if user:
        data = data.replace(user, "<user>")
    sys.stdout.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
