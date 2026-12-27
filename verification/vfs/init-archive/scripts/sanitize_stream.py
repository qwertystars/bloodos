#!/usr/bin/env python3
"""Sanitize a log stream by replacing host checkout paths with tokens."""
from __future__ import annotations

import os
import sys

ROOT = os.path.realpath(os.environ.get("BLOODOS_SANITIZE_ROOT", ""))
LANE = os.path.realpath(os.environ.get("BLOODOS_SANITIZE_LANE", ""))

data = sys.stdin.buffer.read().decode("utf-8", "replace")
if ROOT:
    data = data.replace(ROOT, "<checkout>")
home = os.path.expanduser("~")
if home and home not in ("", "/"):
    data = data.replace(home, "<home>")
if LANE:
    data = data.replace(LANE, "<lane>")
sys.stdout.write(data)
