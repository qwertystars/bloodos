#!/usr/bin/env python3
"""Shared stdlib-only helpers for the standalone journal/recovery guest overlay.

All paths are derived relative to the overlay root and a discovered checkout root;
nothing here reads a private sibling lane or an external scratch directory.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

TRACKED_INPUT_KEYS = (
    "components/journal/journal.blood",
    "components/recovery/recovery.blood",
    "components/recovery/recovery_tests.blood",
    "boot/out/v3/boot-image.elf",
    "boot/out/v3/kernel-payload.elf",
    "boot/out/v3/SHA256SUMS",
    "boot/expected-sha256sums.v3",
    "boot/out/boot-image.elf",
    "boot/out/kernel-payload.elf",
    "boot/out/SHA256SUMS",
    "boot/expected-sha256sums",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "toolchain/patches/blood-freestanding.patch",
    "toolchain/scripts/provision_patched_toolchain.sh",
    "boot/tests/hardening/qemu_status.py",
    "boot/tests/hardening/check_emitted_wx.py",
)
OVERLAY_INPUT_KEYS = (
    "pins.json",
    "source/guest/package.blood",
    "source/guest/main.blood",
    "source/guest/frames.blood",
)


class OverlayError(RuntimeError):
    """Fail-closed validation error."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_checkout_root(start: Path) -> Path:
    workspace_env = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    workspace = None
    if workspace_env:
        raw = Path(workspace_env)
        if not raw.is_absolute() or raw.is_symlink() or not raw.is_dir():
            raise OverlayError(
                f"invalid BLOODOS_WORKSPACE_ROOT (must be an existing non-symlink absolute dir): {workspace_env}"
            )
        workspace = raw.resolve()
        if workspace != raw:
            raise OverlayError(
                f"invalid BLOODOS_WORKSPACE_ROOT (must be canonical): {workspace_env}"
            )
    cur = Path(start).resolve()
    for candidate in (cur, *cur.parents):
        if (
            (candidate / "PROJECT.md").is_file()
            and (candidate / "components/journal/journal.blood").is_file()
            and (candidate / "boot/expected-sha256sums.v3").is_file()
        ):
            if workspace is not None and candidate != workspace:
                raise OverlayError(
                    "checkout root discovery escaped BLOODOS_WORKSPACE_ROOT: "
                    f"root={candidate} workspace={workspace}"
                )
            return candidate
    raise OverlayError(f"cannot locate checkout root from {start}")


def load_pins(base: Path) -> dict:
    import json

    path = Path(base) / "pins.json"
    if not path.is_file():
        raise OverlayError(f"missing pins file: {path}")
    pins = json.loads(path.read_text())
    if pins.get("schema") != "bloodos.journal-overlay.pins.v1":
        raise OverlayError("unsupported pins schema")
    return pins


def parse_sha_manifest(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise OverlayError(f"malformed manifest line in {path}")
        digest, name = parts[0], parts[1].strip()
        if name in entries:
            raise OverlayError(f"duplicate manifest entry {name!r} in {path}")
        entries[name] = digest
    return entries


def verify_pins(root: Path, pins: dict) -> int:
    """Verify every published/preserved file pin and both v3/v2 manifest pins."""
    root = Path(root).resolve()
    files = pins.get("files")
    if not isinstance(files, dict) or not files:
        raise OverlayError("pins.files missing or empty")
    checked = 0
    for rel, spec in sorted(files.items()):
        if rel.startswith("/") or ".." in Path(rel).parts:
            raise OverlayError(f"invalid pinned path {rel!r}")
        path = root / rel
        if path.is_symlink() or not path.is_file():
            raise OverlayError(f"missing pinned input {rel}")
        got = sha256_file(path)
        want = spec["sha256"]
        if got != want:
            raise OverlayError(f"pin mismatch for {rel}: got {got}, want {want}")
        checked += 1

    for manifest_rel, dir_rel, key in (
        ("boot/out/v3/SHA256SUMS", "boot/out/v3", "v3_expected_entries"),
        ("boot/expected-sha256sums.v3", "boot/out/v3", "v3_expected_entries"),
        ("boot/out/SHA256SUMS", "boot/out", "v2_preserved_expected_entries"),
        ("boot/expected-sha256sums", "boot/out", "v2_preserved_expected_entries"),
    ):
        entries = parse_sha_manifest(root / manifest_rel)
        want = pins.get(key)
        if entries != want:
            raise OverlayError(f"manifest entries mismatch for {manifest_rel}")
        for name, digest in entries.items():
            artifact = root / dir_rel / name
            if not artifact.is_file() or sha256_file(artifact) != digest:
                raise OverlayError(f"manifest artifact mismatch {dir_rel}/{name}")
        checked += 1
    return checked


def input_specs(root: Path, base: Path) -> dict[str, Path]:
    root = Path(root).resolve()
    base = Path(base).resolve()
    specs: dict[str, Path] = {}
    for rel in TRACKED_INPUT_KEYS:
        specs[rel] = root / rel
    for rel in OVERLAY_INPUT_KEYS:
        specs[f"overlay/{rel}"] = base / rel
    return specs


def write_input_log(root: Path, base: Path, out: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for key, path in input_specs(root, base).items():
        if path.is_symlink() or not path.is_file():
            raise OverlayError(f"missing input for hash log: {key}")
        entries[key] = sha256_file(path)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(f"{entries[k]}  {k}\n" for k in sorted(entries)))
    return entries


def verify_input_log(log_path: Path, root: Path, base: Path) -> int:
    log_path = Path(log_path)
    if not log_path.is_file():
        raise OverlayError(f"missing input hash log: {log_path}")
    got = parse_sha_manifest(log_path)
    want_specs = input_specs(root, base)
    want_keys = set(want_specs)
    got_keys = set(got)
    missing = sorted(want_keys - got_keys)
    extra = sorted(got_keys - want_keys)
    if missing or extra:
        raise OverlayError(f"input hash key mismatch missing={missing} extra={extra}")
    for key, path in want_specs.items():
        if path.is_symlink() or not path.is_file():
            raise OverlayError(f"missing input file for key {key}")
        digest = sha256_file(path)
        if got[key] != digest:
            raise OverlayError(f"input hash mismatch for {key}: got {got[key]}, want {digest}")
    return len(want_keys)


def strip_blood(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
        elif c == '"':
            out.append('"')
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append('"')
        elif c == "'":
            out.append("'")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == "'":
                    i += 1
                    break
                else:
                    i += 1
            out.append("'")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def match_brace(text: str, at: int, open_ch: str = "{", close_ch: str = "}") -> int:
    depth = 0
    for i in range(at, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    raise OverlayError("unmatched brace")


def parse_functions(src: str) -> dict[str, list[str]]:
    text = strip_blood(src)
    funcs: dict[str, list[str]] = {}
    for m in re.finditer(r"(?:pub|priv)\s+fn\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\(", text):
        name = m.group(1).split(".")[-1]
        paren_open = m.end() - 1
        paren_close = None
        depth = 0
        for i in range(paren_open, len(text)):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    paren_close = i
                    break
        if paren_close is None:
            raise OverlayError(f"unclosed parameter list for {name}")
        i = paren_close + 1
        while i < len(text):
            if text[i] == "{":
                prev = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", text[paren_close + 1:i])
                if prev and prev.group(1) in ("fails", "needs"):
                    i = match_brace(text, i) + 1
                    continue
                end = match_brace(text, i)
                body = text[i + 1:end]
                funcs.setdefault(name, []).append(body)
                break
            i += 1
    return funcs


def find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Return one representative cycle per cyclic SCC (deterministic)."""
    index = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    low: dict[str, int] = {}
    cycles: list[list[str]] = []

    def strongconnect(v: str):
        nonlocal index
        indices[v] = index
        low[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph.get(v, set())):
            if w not in indices:
                strongconnect(w)
                low[v] = min(low[v], low[w])
            elif w in on_stack:
                low[v] = min(low[v], indices[w])
        if low[v] == indices[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1 or (len(comp) == 1 and comp[0] in graph.get(comp[0], set())):
                cycles.append(sorted(comp))

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)
    return sorted(cycles)
