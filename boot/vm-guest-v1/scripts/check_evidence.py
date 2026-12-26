#!/usr/bin/env python3
"""Validate collected vm-guest-v1 run evidence without doing any heavy work.

Binds evidence to pinned upstream/ELF/VM/guest source hashes, validated
provenance/overlay state, the staged manifest, strict artifact/status schemas,
and rejects signal/timeout/duplicate status tokens, stale provenance, substituted
sources, and missing rollback source assertions. No compiler/QEMU is invoked.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_paths import (  # noqa: E402
    INPUT_FILES,
    ROLLBACK_MARKERS,
    base_from_script,
    expected_input_pins,
    expected_stage_manifest,
    find_repo_root,
    overlay_state_sha256,
    provenance_sha256,
    resolve_contained_scratch_dir,
    sha256_file,
    validate_provenance,
)

OVERLAY = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(OVERLAY)
EXPECTED_GUESTS = ("guest64a", "guest64b", "guest128")
EXPECTED_ARTIFACTS = ("guest-map-payload.elf", "guest-map-image.elf", "boot-emit")
HEX_RE = r"[0-9a-f]{64}"
def strip_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def require_rollback_markers(guest_text: str) -> None:
    code = strip_comments(guest_text)
    for needle in ROLLBACK_MARKERS:
        assert needle in code, f"guest source missing rollback poststate assertion: {needle}"


def parse_qemu_status(text: str) -> tuple[str, dict[str, str]]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    version: str | None = None
    status: dict[str, str] = {}
    for line in lines:
        parts = line.split(None, 1)
        assert len(parts) == 2, f"malformed qemu-status line: {line!r}"
        key, val = parts
        if key == "qemu_version":
            assert version is None, "duplicate qemu_version line"
            assert re.fullmatch(
                r"QEMU emulator version 10\.2\.1(?: \([^\r\n]*\))?", val) is not None, \
                f"QEMU version not pinned 10.2.1: {val!r}"
            version = val
            continue
        assert key in EXPECTED_GUESTS, f"unexpected qemu-status label: {key!r}"
        assert key not in status, f"duplicate qemu-status label: {key!r}"
        m = re.fullmatch(r"exit:(\d{1,3})", val)
        assert m is not None, f"non-exit or signal/timeout token for {key}: {val!r}"
        assert int(m.group(1)) <= 255, f"exit status out of range for {key}: {val!r}"
        status[key] = val
    assert version is not None, "missing qemu_version line"
    assert set(status) == set(EXPECTED_GUESTS), \
        f"qemu-status labels mismatch: {sorted(status)}"
    for label in EXPECTED_GUESTS:
        assert status[label] == "exit:201", \
            f"{label} expected exit:201, got {status[label]}"
    return version, status


def parse_sha_lines(path: Path, *, allow_owner: bool = False) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        if allow_owner:
            m = re.fullmatch(rf"({HEX_RE})  (\S+)  owner=(\S+)", line)
            if m is None:
                raise AssertionError(f"malformed manifest line: {line!r}")
            digest, name = m.group(1), m.group(2)
        else:
            parts = line.split(None, 1)
            if len(parts) != 2 or not re.fullmatch(HEX_RE, parts[0]):
                raise AssertionError(f"malformed sha256 line: {line!r}")
            digest, name = parts
        if name in out:
            raise AssertionError(f"duplicate hash entry: {name}")
        out[name] = digest
    return out


def parse_stage_manifest(path: Path) -> dict[str, str]:
    assert path.is_file() and not path.is_symlink(), "missing/symlink stage-manifest.sha256"
    raw: dict[str, str] = {}
    owners: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        m = re.fullmatch(rf"({HEX_RE})  (\S+)  owner=(\S+)", line.strip())
        assert m is not None, f"malformed stage manifest line: {line!r}"
        digest, rel, owner = m.groups()
        assert rel not in raw, f"duplicate stage entry: {rel}"
        raw[rel] = digest
        owners[rel] = owner
    expected = expected_stage_manifest()
    assert set(raw) == set(expected), \
        f"stage manifest entries mismatch: {sorted(set(raw) ^ set(expected))}"
    for rel, (want_digest, want_owner) in expected.items():
        assert raw[rel] == want_digest, f"staged digest mismatch for {rel}"
        assert owners[rel] == want_owner, f"staged owner mismatch for {rel}"
    return raw


def parse_input_hashes(path: Path) -> dict[str, str]:
    inputs = parse_sha_lines(path)
    pins = expected_input_pins()
    assert set(inputs) == set(INPUT_FILES), \
        f"input hash entries mismatch: {sorted(set(inputs) ^ set(INPUT_FILES))}"
    for rel in INPUT_FILES:
        assert inputs[rel] == pins[rel], f"unpinned/substituted input hash: {rel}"
        p = REPO / rel
        assert p.is_file() and not p.is_symlink(), f"missing/symlink tracked input {rel}"
        assert sha256_file(p) == pins[rel], f"current input pin mismatch {rel}"
    return inputs


def parse_artifact_hashes(path: Path) -> dict[str, str]:
    hashes = parse_sha_lines(path)
    assert set(hashes) == set(EXPECTED_ARTIFACTS), \
        f"artifact hash entries mismatch: {sorted(set(hashes) ^ set(EXPECTED_ARTIFACTS))}"
    return hashes


def parse_elf64_loads(path: Path):
    b = path.read_bytes()
    assert len(b) >= 64, "payload too short"
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "payload not ELF64 LE"
    assert struct.unpack_from("<H", b, 18)[0] == 62, "payload not x86-64"
    e_type = struct.unpack_from("<H", b, 16)[0]
    assert e_type == 2, "payload must be ET_EXEC"
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", b, off)
        assert p_type != 2, "payload has PT_DYNAMIC"
        if p_type == 1:
            assert p_vaddr == p_paddr and p_filesz == p_memsz and p_align == 4096
            assert (p_flags & 2) == 0, "payload has writable PT_LOAD"
            assert (p_flags & 1) in (0, 1)
            assert p_offset + p_filesz <= len(b), "payload segment exceeds file"
            segs.append((p_flags, p_offset, p_vaddr, p_filesz))
    assert segs, "no PT_LOAD"
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        assert bad not in b, f"foreign string {bad!r} in payload"
    return b, segs


def check_image(image_path: Path, payload_path: Path):
    img = image_path.read_bytes()
    pay, segs = parse_elf64_loads(payload_path)
    assert len(img) >= 52, "image too short"
    assert img[:4] == b"\x7fELF" and img[4] == 1 and img[5] == 1, "image not ELF32 LE"
    assert struct.unpack_from("<H", img, 18)[0] == 3, "image not x86"
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    img_segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", img, off)
        if p_type == 1:
            assert p_offset % 4096 == 0 and p_filesz == p_memsz and p_vaddr == p_paddr
            assert p_offset + p_filesz <= len(img), "image segment exceeds file"
            img_segs.append((p_offset, p_vaddr, p_filesz, p_flags))
    assert img_segs, "image has no PT_LOAD"
    by_va = {va: (off, size, flags) for off, va, size, flags in img_segs}
    matched = 0
    for flags, off, va, size in segs:
        assert va in by_va, f"payload segment {va:#x} missing from image"
        ioff, isize, iflags = by_va[va]
        assert isize == size and iflags == flags
        assert img[ioff:ioff + isize] == pay[off:off + size], "payload bytes differ in image"
        matched += 1
    assert matched == len(segs)
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        assert bad not in img, f"foreign string {bad!r} in image"
    return {"payload_segments": len(segs), "image_segments": len(img_segs),
            "payload_bytes": len(pay), "image_bytes": len(img)}


def check_no_decoded_syscalls(payload_path: Path):
    pay, segs = parse_elf64_loads(payload_path)
    for flags, off, _va, size in segs:
        if flags & 1:
            assert b"\x0f\x05" not in pay[off:off + size], \
                "raw Linux syscall opcode in payload executable segment"
    dis = subprocess.check_output(["objdump", "-d", str(payload_path)], text=True)
    syscalls = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", line)
        if not m:
            continue
        bs = [int(x, 16) for x in m.group(2).split()]
        if bs[:2] == [0x0F, 0x05] or m.group(3).startswith("syscall"):
            syscalls.append(m.group(1))
    assert not syscalls, f"decoded syscall instruction(s): {syscalls}"
    return 0


def parse_host_tests(text: str) -> None:
    summaries = re.findall(
        r"(?m)^ok\s+listed=(\d+)\s+picked=(\d+)\s+executed=(\d+)"
        r"\s+passed=(\d+)\s+failed=(\d+)\s+skipped=(\d+)\s+refused=(\d+)\s*$",
        text)
    assert len(summaries) == 1, \
        "host-tests.log must contain exactly one passing Blood test summary line"
    listed, picked, executed, passed, failed, skipped, refused = (
        int(x) for x in summaries[0])
    assert picked >= 6 and passed >= 6, "host VM tests passed count < 6"
    assert executed == picked and passed == picked, \
        "host VM tests did not execute/pass every picked test"
    assert failed == 0 and skipped == 0 and refused == 0 and listed == 0, \
        "host VM tests reported failures, skips, refusals, or unexpected listings"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", default="run")
    args = parser.parse_args()
    run_dir = resolve_contained_scratch_dir(REPO, args.run_dir)
    art = run_dir / "artifacts"
    log = run_dir / "evidence" / "logs"
    try:
        validate_provenance(OVERLAY, REPO)
        guest_src = (OVERLAY / "source" / "guest" / "vm_guest.blood").read_text(encoding="utf-8")
        require_rollback_markers(guest_src)
        for name in ("stage-manifest.sha256", "qemu-status.txt",
                     "artifact-sha256.txt", "input-sha256.txt",
                     "wx-check.log", "host-tests.log"):
            p = log / name
            assert p.is_file() and not p.is_symlink(), f"missing/symlink evidence log {name}"
        stage_manifest = log / "stage-manifest.sha256"
        parse_stage_manifest(stage_manifest)

        qversion, qstatus = parse_qemu_status(
            (log / "qemu-status.txt").read_text(encoding="utf-8"))
        hashes = parse_artifact_hashes(log / "artifact-sha256.txt")
        inputs = parse_input_hashes(log / "input-sha256.txt")

        for name in EXPECTED_ARTIFACTS:
            p = art / name
            assert p.is_file() and not p.is_symlink(), f"missing/symlink artifact {name}"
            assert hashes[name] == sha256_file(p), f"artifact hash mismatch {name}"
        guest_artifacts = check_image(
            art / "guest-map-image.elf", art / "guest-map-payload.elf")
        wx = (log / "wx-check.log").read_text(encoding="utf-8")
        assert "emitted_wx_static_ok" in wx, "v3 W^X static check log missing"
        syscalls = check_no_decoded_syscalls(art / "guest-map-payload.elf")
        host_txt = (log / "host-tests.log").read_text(encoding="utf-8")
        parse_host_tests(host_txt)

        result = {
            "schema": 2,
            "namespace": "vm-guest-v1",
            "provenance_sha256": provenance_sha256(OVERLAY),
            "overlay_state_sha256": overlay_state_sha256(OVERLAY),
            "input_pins": expected_input_pins(),
            "component_inputs": {rel: inputs[rel] for rel in INPUT_FILES},
            "stage_manifest_sha256": sha256_file(stage_manifest),
            "qemu_version": qversion,
            "qemu_status": qstatus,
            "guest_artifacts": guest_artifacts,
            "v3_emitted_wx_static_check": True,
            "decoded_syscall_instructions": syscalls,
            "host_vm_tests_log_present": True,
            "artifact_hashes": {name: hashes[name] for name in EXPECTED_ARTIFACTS},
            "evidence_label": "own gated runtime evidence; independent review pending",
        }
        out_path = run_dir / "evidence" / "results.json"
        assert not out_path.is_symlink(), "refusing symlink results.json"
        out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")
    except (AssertionError, RuntimeError, OSError, KeyError, ValueError) as exc:
        print(f"check_evidence: FAIL {exc}")
        return 1
    print("check_evidence: PASS", json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
