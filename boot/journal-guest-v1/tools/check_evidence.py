#!/usr/bin/env python3
"""Validate gated guest-journal evidence after an isolated heavy run.

Not run in the lightweight pass. Re-verifies all published pins, canonical input
hash keys, staged byte identity, bounded QEMU statuses, W^X/bounds logs, and
compiled payload properties. Checks guest runtime evidence only from the runner's
own generated logs/artifacts and validated checkout .bloodos scratch work dir;
never runs QEMU itself.
"""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402


def sha(path: Path) -> str:
    return C.sha256_file(path)


def parse_sha_lines(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise C.OverlayError(f"malformed hash line in {path.name}")
        out[parts[1]] = parts[0]
    return out


def verify_evidence(
    base: Path, root: Path, work_dir: Path, pins: dict | None = None
) -> dict:
    base = Path(base).resolve()
    root = Path(root).resolve()
    work = Path(work_dir)
    if work.is_symlink():
        raise C.OverlayError("runner work directory must not be a symlink")
    work = work.resolve()
    scratch = (root / ".bloodos").resolve()
    try:
        rel_work = work.relative_to(scratch)
    except ValueError as exc:
        raise C.OverlayError("runner work directory must stay under checkout .bloodos") from exc
    if not rel_work.parts or rel_work.parts[0] == "private":
        raise C.OverlayError("runner work directory must be a non-private .bloodos scratch path")
    pins = pins or C.load_pins(base)
    pinned = C.verify_pins(root, pins)
    layout = pins["layout"]
    log = base / "evidence/logs"
    art = work / "artifacts"

    if not log.is_dir() or not art.is_dir():
        raise C.OverlayError("missing evidence/logs or runner work/artifacts")

    qemu_text = (log / "qemu-status.txt").read_text()
    if layout["qemu_version_prefix"] not in qemu_text:
        raise C.OverlayError("pinned QEMU 10.2.1 version missing from qemu-status.txt")
    statuses = {}
    for line in qemu_text.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] != "qemu_version":
            statuses[parts[0]] = parts[1].strip()
    want_statuses = {
        label: f"exit:{layout['expected_qemu_exit']}"
        for label in layout["qemu_memory_runs"]
    }
    if statuses != want_statuses:
        raise C.OverlayError(f"QEMU status mismatch: got {statuses}, want {want_statuses}")

    keys_checked = C.verify_input_log(log / "input-sha256.txt", root, base)
    for rel in ("journal.blood", "recovery.blood"):
        tracked = "components/journal/journal.blood" if rel == "journal.blood" else \
            "components/recovery/recovery.blood"
        if (base / "staging/guest" / rel).read_bytes() != (root / tracked).read_bytes():
            raise C.OverlayError(f"staged {rel} differs from published {tracked}")

    artifacts = parse_sha_lines(log / "artifact-sha256.txt")
    want_artifacts = {"guest-journal-payload.elf", "guest-journal-image.elf", "boot-emit"}
    if set(artifacts) != want_artifacts:
        raise C.OverlayError(f"artifact hash keys mismatch: {sorted(artifacts)}")
    for name, digest in artifacts.items():
        if not (art / name).is_file() or digest != sha(art / name):
            raise C.OverlayError(f"artifact hash mismatch: {name}")

    wx = (log / "wx-check.log").read_text()
    if "emitted_wx_static_ok" not in wx:
        raise C.OverlayError("emitted W^X static check did not report success")
    bounds = (log / "bounds-check.log").read_text()
    if "check_bounds: PASS" not in bounds:
        raise C.OverlayError("bounded stack/storage static check did not report success")
    stage = (log / "stage-check.log").read_text()
    if "stage: PASS" not in stage:
        raise C.OverlayError("staging/pin check did not report success")

    payload_path = art / "guest-journal-payload.elf"
    payload = payload_path.read_bytes()
    if payload[:4] != b"\x7fELF" or payload[4] != 2 or payload[5] != 1:
        raise C.OverlayError("payload is not ELF64 little-endian")
    if struct.unpack_from("<H", payload, 16)[0] != 2:
        raise C.OverlayError("payload is not ET_EXEC")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        if bad in payload:
            raise C.OverlayError(f"foreign string {bad!r} in payload")
    dis = subprocess.check_output(["objdump", "-d", str(payload_path)], text=True)
    syscalls = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+([0-9a-f]{2} [0-9a-f]{2})\s+syscall$", line)
        if m:
            syscalls.append(m.group(1))
    if syscalls:
        raise C.OverlayError(f"decoded syscall instructions: {syscalls}")
    return {
        "pinned": pinned,
        "keys_checked": keys_checked,
        "artifacts": len(artifacts),
        "qemu_runs": len(statuses),
    }


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_evidence.py <overlay-root> <runner-work-dir>", file=sys.stderr)
        return 2
    base = Path(sys.argv[1]).resolve()
    work = Path(sys.argv[2])
    try:
        root = C.find_checkout_root(base)
        info = verify_evidence(base, root, work)
    except (C.OverlayError, AssertionError) as exc:
        print(f"check_evidence: FAIL: {exc}", file=sys.stderr)
        return 1
    print(
        "check_evidence: PASS "
        f"qemu=exit:181 artifacts={info['artifacts']} inputs={info['keys_checked']} "
        f"pinned={info['pinned']} scope=guest-runtime-evidence"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
