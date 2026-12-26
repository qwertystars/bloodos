#!/usr/bin/env python3
"""Validate gated map-guest-v1 runtime evidence collected by gated_acceptance.sh.

Runs only after the gated heavy command populated a scratch run directory. Checks
signal-safe QEMU status tokens (exit tokens only, no signal/timeout), live multiboot
control exit 85 at 64M/96M/128M, all 20 fixture rows at 64M/96M, offline-only case
exclusion, manifest/JSON/generator contract and overlay provenance closure, stale
preserved-artifact reuse refusal, fixture payload/image/blob/log/hash consistency,
artifact/input hashes, and basic payload/image purity. Writes a sanitized own-check
results.json. No compiler/build/QEMU/Git/network is invoked here.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

BASE = SCRIPT.parent
REPO = C.find_checkout_root(BASE)

INPUT_FILES = [
    "boot/expected-sha256sums.v3", "boot/expected-sha256sums",
    "boot/out/v3/SHA256SUMS", "boot/out/SHA256SUMS",
    "boot/out/v3/boot-image.elf", "boot/out/v3/kernel-payload.elf",
    "boot/out/boot-image.elf", "boot/out/kernel-payload.elf",
    "boot/test.sh", "boot/kernel/main.blood", "boot/kernel/memory.blood",
    "boot/kernel/package.blood", "boot/hardening-fixtures/early_map_cases.json",
    "toolchain/boot_emit/main.blood", "toolchain/boot_emit/package.blood",
    "toolchain/patches/blood-freestanding.patch",
    "toolchain/scripts/provision_patched_toolchain.sh",
    "boot/tests/hardening/qemu_status.py",
    "boot/tests/hardening/qemu_status_regression.py",
    "boot/tests/hardening/check_emitted_wx.py",
    "coordination/scripts/heavy_job.py",
    "components/memory/memory.blood",
    "boot/map-guest-v1/workspace.blood",
    "boot/map-guest-v1/kernel/early.blood", "boot/map-guest-v1/kernel/main.blood",
    "boot/map-guest-v1/kernel/memory.blood", "boot/map-guest-v1/kernel/package.blood",
    "boot/map-guest-v1/oracle.py", "boot/map-guest-v1/scripts/gated_acceptance.sh",
    "boot/map-guest-v1/scripts/check_warm_cache.py",
    "boot/map-guest-v1/scripts/qemu_status.py",
    "boot/map-guest-v1/scripts/qemu_status_regression.py",
    "boot/map-guest-v1/STAGE_MANIFEST.json", "boot/map-guest-v1/STAGE_SHA256SUMS",
    "boot/map-guest-v1/PROVENANCE.json",
]

REACHABLE_REJECTS = {
    "EARLY_INFO_UNMAPPED", "EARLY_MMAP_UNMAPPED", "EARLY_MMAP_LIMIT",
    "EARLY_NO_MMAP", "EARLY_MAP_MALFORMED", "EARLY_MAP_OVERFLOW",
    "EARLY_NO_FREE_FRAMES", "EARLY_STRING_UNMAPPED", "EARLY_MODULE_RANGE",
    "EARLY_MODULE_UNMAPPED", "EARLY_HANDOFF_INVALID",
    "EARLY_RESERVATION_FAILED", "EARLY_RESERVATION_COVERAGE",
    "EARLY_PRESENT_MAP_INVALID", "EARLY_STRING_TOO_LONG",
}
RUNNER_LOGS = (
    "fixtures.log", "generator-check.log", "map-guest-static.log", "oracle.log",
    "bash.log", "qemu-status-regression.log", "stage.log", "check-kernel.log",
    "check-early.log", "check-emit.log", "build-kernel.log", "build-emit.log",
    "emit-live.log",
)


def parse_sha_lines(path: Path) -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        assert len(parts) == 2, f"malformed checksum line in {path.name}"
        digest, name = parts[0], parts[1].strip()
        assert re.fullmatch(r"[0-9a-f]{64}", digest), f"malformed digest in {path.name}"
        assert name not in rows, f"duplicate checksum path {name} in {path.name}"
        rows[name] = digest
    return rows


def load_image_checker():
    path = BASE / "tests" / "hardening" / "check_early_guest_image.py"
    assert path.is_file(), f"missing {path}"
    spec = importlib.util.spec_from_file_location("map_guest_image_check", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_elf_payload(path: Path) -> dict:
    b = path.read_bytes()
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "payload not ELF64 LE"
    assert struct.unpack_from("<H", b, 16)[0] == 2, "payload not ET_EXEC"
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    assert phent == 56 and phnum > 0 and phoff + phnum * phent <= len(b), \
        "payload program headers out of bounds"
    segs = []
    for i in range(phnum):
        at = phoff + i * phent
        p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", b, at)
        assert p_type != 2, "payload has PT_DYNAMIC"
        if p_type != 1:
            continue
        assert p_off + p_filesz <= len(b), "payload segment past EOF"
        assert p_vaddr == p_paddr and p_filesz == p_memsz and p_align == 4096
        assert (p_flags & 2) == 0, "payload has writable PT_LOAD"
        if p_flags & 1:
            assert b"\x0f\x05" not in b[p_off:p_off + p_filesz], \
                "Linux syscall opcode in payload executable segment"
        segs.append((p_flags, p_off, p_vaddr, p_filesz))
    assert segs, "payload has no PT_LOAD"
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        assert bad not in b, f"foreign libc string {bad!r}"
    assert struct.unpack_from("<H", b, 18)[0] == 62, "payload not x86-64"
    return {"bytes": len(b), "segments": len(segs)}


def check_elf_image(image_path: Path, payload_path: Path) -> dict:
    img = image_path.read_bytes()
    pay = payload_path.read_bytes()
    assert img[:4] == b"\x7fELF" and img[4] == 1 and img[5] == 1, "image not ELF32 LE"
    assert struct.unpack_from("<H", img, 16)[0] == 2, "image not ET_EXEC"
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    assert phent == 32 and phnum > 0 and phoff + phnum * phent <= len(img), \
        "image program headers out of bounds"
    segs = []
    for i in range(phnum):
        at = phoff + i * phent
        p_type, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", img, at)
        if p_type != 1:
            continue
        assert p_off % 4096 == 0 and p_filesz == p_memsz and p_vaddr == p_paddr
        assert p_off + p_filesz <= len(img), "image segment past EOF"
        assert p_align == 4096
        assert not ((p_flags & 2) and (p_flags & 1)), "image has W+X PT_LOAD"
        for old in segs:
            assert not (p_vaddr < old[1] + old[2] and old[1] < p_vaddr + p_filesz), \
                "image has overlapping PT_LOAD segments"
        segs.append((p_off, p_vaddr, p_filesz, p_flags))
    assert segs, "image has no PT_LOAD"
    boot_off = segs[0][0]
    magic, flags, checksum = struct.unpack_from("<III", img, boot_off)
    assert magic == 0x1badb002 and flags == 2 and ((magic + flags + checksum) & 0xffffffff) == 0
    pay_phoff = struct.unpack_from("<Q", pay, 32)[0]
    phent, phnum = struct.unpack_from("<HH", pay, 54)
    by_va = {va: (off, size, fl) for off, va, size, fl in segs}
    matched = 0
    for i in range(phnum):
        at = pay_phoff + i * phent
        p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", pay, at)
        if p_type != 1:
            continue
        assert p_vaddr in by_va, f"payload segment 0x{p_vaddr:x} missing in image"
        io, isz, ifl = by_va[p_vaddr]
        assert isz == p_filesz and ifl == p_flags
        assert img[io:io + isz] == pay[p_off:p_off + p_filesz], "payload bytes differ"
        matched += 1
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        assert bad not in img, f"foreign libc string {bad!r} in image"
    return {"bytes": len(img), "segments": len(segs), "payload_segments": matched}


def verify_overlay_provenance(base: Path) -> None:
    actual = set(C.overlay_source_files(base))
    sums = parse_sha_lines(base / "STAGE_SHA256SUMS")
    expected = {f"{C.OVERLAY_REL}/{rel}" for rel in actual}
    assert set(sums) == expected, \
        f"STAGE_SHA256SUMS entry drift: {sorted(set(sums) ^ expected)}"
    for rel in actual:
        assert sums[f"{C.OVERLAY_REL}/{rel}"] == C.sha_file(base / rel), \
            f"overlay file hash drift: {rel}"
    manifest = json.loads((base / "STAGE_MANIFEST.json").read_text())
    assert manifest.get("schema") == 1 and manifest.get("namespace") == "map-guest-v1"
    entries = {e["path"]: e for e in manifest.get("entries", [])}
    assert set(entries) == actual, "STAGE_MANIFEST entry set drift"
    assert manifest.get("entry_count") == len(entries), "STAGE_MANIFEST entry_count drift"
    for rel, entry in entries.items():
        assert entry.get("sha256") == C.sha_file(base / rel), f"manifest hash drift: {rel}"
        assert entry.get("bytes") == (base / rel).stat().st_size, f"manifest byte drift: {rel}"
    provenance = json.loads((base / "PROVENANCE.json").read_text())
    assert provenance.get("namespace") == "map-guest-v1"
    assert provenance.get("status") == "lightweight-static-plus-gated-own-check-runtime-evidence"
    runtime = provenance.get("runtime", {})
    assert runtime.get("state") == "gated-own-check-evidence-recorded" and \
        runtime.get("artifacts_published") is False, "PROVENANCE runtime state/label drift"
    assert runtime.get("artifact_namespace") is None, "artifact namespace must remain unpublished"
    overlay_files = provenance.get("overlay_files", {})
    assert set(overlay_files) == actual, "PROVENANCE overlay file set drift"
    for rel, digest in overlay_files.items():
        assert digest == C.sha_file(base / rel), f"PROVENANCE overlay hash drift: {rel}"
    evidence_root = base / "evidence" / "runtime"
    evidence_files = sorted(
        p.relative_to(base).as_posix() for p in evidence_root.rglob("*")
        if p.is_file() and not p.is_symlink()
    )
    bound_evidence = provenance.get("runtime_evidence", {}).get("files", {})
    assert evidence_files and set(bound_evidence) == set(evidence_files), \
        "PROVENANCE runtime evidence file set drift"
    for rel in evidence_files:
        entry = bound_evidence[rel]
        assert entry.get("sha256") == C.sha_file(base / rel), \
            f"PROVENANCE runtime evidence hash drift: {rel}"
        assert entry.get("bytes") == (base / rel).stat().st_size, \
            f"PROVENANCE runtime evidence byte drift: {rel}"
    for rel, want in provenance.get("generated_manifests", {}).items():
        assert (base / rel).is_file() and C.sha_file(base / rel) == want, \
            f"generated manifest hash drift: {rel}"
    pins = json.loads((base / "pins.json").read_text())
    for rel, want in C.INPUT_PINS.items():
        assert pins.get("files", {}).get(rel, {}).get("sha256") == want, \
            f"pins.json input pin drift: {rel}"
    assert C.parse_hashes_manifest(base / "provenance/inputs.sha256", "inputs") == C.INPUT_PINS


def expected_manifest(base: Path, data: dict) -> dict[str, str]:
    values = data.get("values", {})
    cases = data.get("cases", [])
    assert data.get("schema") == 1 and len(cases) == 21
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)) == 21, "case id drift"
    excluded = [c["id"] for c in cases if c.get("qemu_fixture", True) is False]
    assert excluded == ["info_above_window_but_mapped"], "offline-only exclusion drift"
    rows: dict[str, str] = {}
    covered = set()
    accept_exits = set()
    reject_exits = []
    ordered = []
    for case in cases:
        cid = case["id"]
        exp = case["expected"]
        assert exp["id"] in values, f"{cid}: unknown expected status"
        marker = values[exp["id"]]
        assert exp["exit"] == marker["exit"] == ((marker["value"] << 1) | 1) & 0xff, \
            f"{cid}: exit/marker drift"
        assert exp["accept"] == (exp["id"] == "SUCCESS"), f"{cid}: accept drift"
        assert exp["id"] != "EARLY_INFO_INVALID", "unreachable InfoInvalid fixture"
        if case.get("qemu_fixture", True) is False:
            info_addr = int(case["info"]["addr"], 0) if isinstance(
                case["info"]["addr"], str) else int(case["info"]["addr"])
            assert info_addr + 116 > 64 * 1024 * 1024
            ordered.append(None)
            continue
        row = (cid, str(exp["exit"]), f"boot.tests.early_map.{cid}.main",
               f"boot/map-guest-v1/hardening-fixtures/early_guest/{cid}.bin")
        ordered.append(row)
        rows[cid] = str(exp["exit"])
        if exp["accept"]:
            accept_exits.add(exp["exit"])
        else:
            covered.add(exp["id"])
            reject_exits.append(exp["exit"])
    assert len(rows) == 20, f"expected 20 QEMU fixtures, got {len(rows)}"
    assert accept_exits == {97}, "accept exit drift"
    assert covered == REACHABLE_REJECTS, \
        f"rejection coverage drift: {sorted(covered ^ REACHABLE_REJECTS)}"
    assert len(reject_exits) == len(set(reject_exits)), "duplicate rejection exits"
    assert not (set(reject_exits) & {97, 85, 181}), "rejection exit collides"
    manifest_lines = [line.split("\t") for line in
                      (base / "hardening-fixtures/early_guest/manifest.tsv")
                      .read_text().splitlines() if line]
    expected_lines = [list(row) for row in ordered if row is not None]
    assert manifest_lines == expected_lines, "manifest.tsv differs from JSON contract"
    for cid in rows:
        blob = base / "hardening-fixtures/early_guest" / f"{cid}.bin"
        assert blob.is_file() and not blob.is_symlink(), f"missing fixture blob {cid}"
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", required=True)
    args = parser.parse_args()
    try:
        run_dir = C.validate_scratch_path(REPO, args.run_dir, "run-dir", min_depth=2)
        art = run_dir / "artifacts"
        logs = run_dir / "logs"
        fixtures_dir = run_dir / "fixtures"
        data = json.loads((BASE / "hardening-fixtures" / "early_map_cases.json").read_text())
        verify_overlay_provenance(BASE)
        manifest_exits = expected_manifest(BASE, data)
        expected_statuses: dict[str, str] = {
            "live-64M": "exit:85", "live-96M": "exit:85", "live-128M": "exit:85",
        }
        for cid, exit_s in manifest_exits.items():
            for mem in ("64M", "96M"):
                expected_statuses[f"fixture-{cid}-{mem}"] = f"exit:{exit_s}"
        excluded = [c["id"] for c in data["cases"]
                    if c.get("qemu_fixture", True) is False]
        assert excluded == ["info_above_window_but_mapped"], "offline-only exclusion drift"
        assert len(data["cases"]) == 21
        assert not any("info_above_window_but_mapped" in k for k in expected_statuses)

        qfile = logs / "qemu-status.txt"
        assert qfile.is_file(), "missing logs/qemu-status.txt"
        observed: dict[str, str] = {}
        qver = None
        for line in qfile.read_text(encoding="utf-8").splitlines():
            if line.startswith("qemu_version "):
                qver = line[len("qemu_version "):]
                continue
            if not line.strip():
                continue
            parts = line.split(None, 1)
            assert len(parts) == 2, f"malformed QEMU status line {line!r}"
            label, status = parts[0], parts[1].strip()
            assert status.startswith("exit:"), \
                f"{label}: non-exit QEMU status {status!r} (signal/timeout is failure)"
            assert re.fullmatch(r"exit:(?:0|[1-9][0-9]{0,2})", status), \
                f"{label}: malformed exit QEMU status {status!r}"
            assert int(status.split(":", 1)[1]) <= 255, f"{label}: exit out of range"
            assert label not in observed, f"duplicate QEMU status label {label}"
            observed[label] = status
        assert qver and qver.startswith("QEMU emulator version 10.2.1"), \
            f"QEMU version not pinned 10.2.1: {qver!r}"
        assert observed == expected_statuses, \
            f"QEMU status reconciliation drift: missing={sorted(set(expected_statuses)-set(observed))} extra={sorted(set(observed)-set(expected_statuses))}"

        for name in RUNNER_LOGS:
            assert (logs / name).is_file(), f"missing runner log {name}"
        assert "early_guest_artifacts_ok" in \
            (logs / "generator-check.log").read_text(encoding="utf-8"), "generator PASS missing"
        assert "early_guest_fixture_tests_ok" in \
            (logs / "map-guest-static.log").read_text(encoding="utf-8"), "static fixture PASS missing"
        assert "stage: PASS" in (logs / "stage.log").read_text(encoding="utf-8"), \
            "clean staging PASS missing"
        assert "early_map_oracle_ok" in (logs / "oracle.log").read_text(encoding="utf-8"), \
            "oracle PASS missing"
        assert "qemu_status_regression_ok" in \
            (logs / "qemu-status-regression.log").read_text(encoding="utf-8"), \
            "qemu_status regression PASS missing"

        artifacts = parse_sha_lines(logs / "artifact-sha256.txt")
        assert set(artifacts) == {"boot-image.elf", "kernel-payload.elf", "boot-emit"}, \
            "artifact-sha256.txt entry drift"
        preserved_hashes = set(C.PRESERVED_V2.values()) | set(C.PRESERVED_V3.values())
        for name in ("boot-image.elf", "kernel-payload.elf", "boot-emit"):
            p = art / name
            assert p.is_file() and not p.is_symlink(), f"missing candidate artifact {name}"
            assert artifacts.get(name) == C.sha_file(p), f"artifact hash mismatch {name}"
            assert artifacts[name] not in preserved_hashes, \
                f"stale preserved v2/v3 artifact reused as {name}"
        inputs = parse_sha_lines(logs / "input-sha256.txt")
        for rel in INPUT_FILES:
            p = REPO / rel
            assert p.is_file() and not p.is_symlink(), f"missing input {rel}"
            assert inputs.get(rel) == C.sha_file(p), f"input hash mismatch {rel}"
            if rel in C.INPUT_PINS:
                assert C.INPUT_PINS[rel] == inputs[rel], f"preserved pin drift {rel}"

        payload = check_elf_payload(art / "kernel-payload.elf")
        image = check_elf_image(art / "boot-image.elf", art / "kernel-payload.elf")

        image_checker = load_image_checker()
        fixture_hashes = parse_sha_lines(logs / "fixture-sha256.txt")
        expected_fixture_hash_keys = set()
        for cid in manifest_exits:
            for suffix in ("payload.elf", "image.elf"):
                expected_fixture_hash_keys.add(f"{cid}-{suffix}")
        assert set(fixture_hashes) == expected_fixture_hash_keys, \
            "fixture-sha256.txt entry drift"
        assert fixtures_dir.is_dir() and not fixtures_dir.is_symlink(), "missing fixtures dir"
        for cid in manifest_exits:
            payload_path = fixtures_dir / f"{cid}-payload.elf"
            image_path = fixtures_dir / f"{cid}-image.elf"
            blob_path = BASE / "hardening-fixtures" / "early_guest" / f"{cid}.bin"
            for p in (payload_path, image_path):
                assert p.is_file() and not p.is_symlink(), f"missing fixture artifact {p.name}"
                assert fixture_hashes[p.name] == C.sha_file(p), \
                    f"fixture hash mismatch {p.name}"
            for log_name in (f"{cid}-build.log", f"{cid}-emit.log", f"{cid}-image.log"):
                assert (logs / log_name).is_file(), f"missing fixture log {log_name}"
            assert "early_guest_image_check_ok" in \
                (logs / f"{cid}-image.log").read_text(encoding="utf-8"), \
                f"{cid}: image static-check PASS missing"
            check_elf_payload(payload_path)
            check_elf_image(image_path, payload_path)
            image_checker.check_image(image_path.read_bytes(), blob_path.read_bytes())

        results = {
            "schema": 1,
            "namespace": "map-guest-v1",
            "evidence_label": "own gated runtime evidence; independent review pending",
            "qemu_version": qver,
            "qemu_run_count": len(observed),
            "live_multiboot_control": {
                "exit": 85, "ram": ["64M", "96M", "128M"], "statuses": {
                    k: observed[k] for k in ("live-64M", "live-96M", "live-128M")
                },
            },
            "fixture_manifest": {
                "cases": 21, "qemu_fixtures": 20,
                "offline_only": excluded, "qemu_ram": ["64M", "96M"],
                "rejection_classes": len(REACHABLE_REJECTS),
            },
            "fixture_artifacts": {
                "payloads": 20, "images": 20,
                "sha_manifest": fixture_hashes,
            },
            "qemu_status": dict(sorted(observed.items())),
            "candidate_artifacts": {
                "boot-image.elf": artifacts["boot-image.elf"],
                "kernel-payload.elf": artifacts["kernel-payload.elf"],
                "boot-emit": artifacts["boot-emit"],
            },
            "payload": payload,
            "image": image,
            "preserved_versions": {
                "v3": C.PRESERVED_V3,
                "v2": C.PRESERVED_V2,
            },
            "input_hashes": {rel: inputs[rel] for rel in INPUT_FILES},
        }
        (run_dir / "evidence").mkdir(parents=True, exist_ok=True)
        (run_dir / "evidence" / "results.json").write_text(
            json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("check_evidence: PASS "
              f"qemu_runs={len(observed)} live=exit:85x3 fixtures=20x2 "
              f"artifacts={results['candidate_artifacts']['boot-image.elf'][:12]}..."
              f"/{results['candidate_artifacts']['kernel-payload.elf'][:12]}...")
        return 0
    except (AssertionError, C.OverlayError, KeyError, ValueError, OSError) as exc:
        print(f"check_evidence: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
