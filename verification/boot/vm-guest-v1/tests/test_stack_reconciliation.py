#!/usr/bin/env python3
"""Portable regressions for the vm-guest-v1 stack-bound reconciliation.

Uses only published tracked inputs (source/evidence/report) plus inline
synthetic fixtures. No compiler, build, QEMU, scopes, scratch files, network,
Git writes, or external tools are used.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
LANE = HERE.parent


def find_root(start: Path) -> Path:
    for cand in (start, *start.parents):
        if ((cand / "toolchain/boot_emit/main.blood").is_file()
                and (cand / "verification/boot/vm-guest-v1/REPORT.md").is_file()):
            return cand
    raise RuntimeError("cannot locate BloodOS checkout root")


ROOT = find_root(LANE)
LANE_REL = Path("verification/boot/vm-guest-v1")

EXPECTED_HASHES = {
    "guest_source": "667404a7e44740a5a9c279f0a4feee240ae7008729676dcab0d1cd896454fba6",
    "boot_emit_source": "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
    "provenance": "4d71bca36948bf46dd4173ddf2e6316b994ee5a57949d88b5c0ea77540945b5b",
    "payload": "a807c11b4aa69718b88daa2852846d83af73bae2992adcc3b29119a37fc12d41",
    "image": "4ac06da4f86e0ca75ec3b4e20a7d2c8e80868fbe14773121357f52d3efa6d049",
    "boot_emit_artifact": "503373601295115ca827572e5a42004d98fc4e563bbcfc5e6bcd78d3b302f892",
    "results": "868f813a2b129c6369f60dc90cba4ea993f56e2f583237670e4343a4fa2bbb92",
    "rerun_json": "09684d2349365a6317acbdfff0894e3ea7e485e579009eda897db74120df95c7",
    "rerun_log": "b5c2abb05c4b31a8c327fafe52ca5647056261353b9b848383096e524cfa724b",
    "verify_rerun": "8a80a191c2d01a09901c349dd45228b53d967c61057bdd5de9598a4e18e11cfc",
    "artifact_manifest": "607fbdd9919169a0d34d7070494798829e7d5c9ca928978f70b648cea4cf4aaf",
}

CAPACITY = 16360
MAPPED_BYTES = 16384
EXPECTED_CLAIM = {
    "usable_stack_capacity": CAPACITY,
    "mapped_stack_bytes": MAPPED_BYTES,
    "static_max_stack_depth": 15392,
    "static_stack_slack": 968,
    "trace_observed_max_stack_depth": 15304,
    "trace_observed_stack_slack": 1056,
    "scenario_permissions_frame_body": 10576,
    "scenario_permissions_frame_incl_rbp": 10584,
    "negative_overflow_frame_body": 8880,
    "negative_overflow_frame_incl_rbp": 8888,
    "fault_access": "not-present write",
    "debug_payload_retained": False,
    "debug_layout_hash_bound": False,
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_u64_const(text: str, name: str) -> int:
    m = re.search(
        rf"^priv const {name}: u64 = (?:0x([0-9a-f]+)|([0-9]+))u64;",
        text, re.M)
    if not m:
        raise ValueError(f"missing constant {name}")
    return int(m.group(1), 16) if m.group(1) is not None else int(m.group(2))


def derive_stack_bases(text: str) -> dict:
    required = [
        "priv const STACK_TOP: u64 = STACK_LOW_VADDR + STACK_PAGES * PAGE_SIZE - 16u64;",
        "boot.put_u64_le(TSS_OFF + 4u64, STACK_TOP);",
        "tramp.push_bytes([0x48u8, 0xbcu8]);                      // mov rsp, STACK_TOP",
        "tramp.push_bytes([0xffu8, 0xd0u8]);                      // call rax",
        "if i != 0u64 && i != 15u64 {",
    ]
    for needle in required:
        if needle not in text:
            raise ValueError(f"missing emitter invariant: {needle}")
    page = parse_u64_const(text, "PAGE_SIZE")
    guard = parse_u64_const(text, "STACK_GUARD_VADDR")
    low = parse_u64_const(text, "STACK_LOW_VADDR")
    pages = parse_u64_const(text, "STACK_PAGES")
    top = low + pages * page - 16
    entry = top - 8  # trampoline `call rax` pushes an 8-byte return address
    return {
        "guard_absent": [guard, low],
        "mapped_stack": [low, low + pages * page],
        "mapped_stack_bytes": pages * page,
        "tss_rsp0": top,
        "entry_rsp0": entry,
        "usable_capacity_bytes": entry - low,
    }


def full_frame_bytes(seq: list[tuple[int, str]]) -> int:
    if [seq[0][1], seq[1][1]] != ["push %rbp", "mov %rsp,%rbp"]:
        raise ValueError("missing standard prologue")
    frame = 8  # pushed rbp
    pos = 2
    m = re.fullmatch(r"mov \$(0x[0-9a-f]+),%r11", seq[pos][1])
    if m:
        probe = int(m.group(1), 16)
        if probe % 0x1000 != 0 or probe <= 0:
            raise ValueError("bad probe size")
        loop = [t for _a, t in seq[pos + 1:pos + 5]]
        if loop != [
            "sub $0x1000,%rsp",
            "mov %r11,(%rsp)",
            "sub $0x1000,%r11",
            "jne 0x1009",
        ]:
            raise ValueError("malformed stack-probe loop")
        frame += probe
        pos += 5
    m = re.fullmatch(r"sub \$(0x[0-9a-f]+),%rsp", seq[pos][1])
    if m:
        frame += int(m.group(1), 16)
    return frame


def legacy_frame_bytes(seq: list[tuple[int, str]]) -> int:
    """Reproduce verify_rerun.py frame_of: one sub per probe loop site."""
    frame = 0
    for _addr, text in seq:
        if text.startswith("push"):
            frame += 8
        m = re.fullmatch(r"sub \$(0x[0-9a-f]+),%rsp", text)
        if m:
            frame += int(m.group(1), 16)
        if text.startswith(("call", "ret")):
            break
    return frame


def validate_claim(claim: dict) -> list[str]:
    errors = []
    for key, want in EXPECTED_CLAIM.items():
        if claim.get(key) != want:
            errors.append(f"{key}: claimed {claim.get(key)!r}, expected {want!r}")
    if claim.get("static_max_stack_depth") == 12048:
        errors.append("stale 12048 B estimate cannot be published as a bound")
    if claim.get("static_stack_slack") == 4336:
        errors.append("4336 B slack uses raw 16384 B mapped size")
    if claim.get("usable_stack_capacity") == 16384:
        errors.append("16384 B is mapped size, not usable pre-entry capacity")
    return errors


class StackReconciliationPublicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = (ROOT / LANE_REL / "REPORT.md").read_text()
        marker = "## Dated correction"
        idx = cls.report.find(marker)
        cls.correction = cls.report[idx:] if idx >= 0 else ""
        cls.results = json.loads(
            (ROOT / LANE_REL / "evidence/fresh-run/results.json").read_text())
        cls.provenance = json.loads(
            (ROOT / "boot/vm-guest-v1/PROVENANCE.json").read_text())
        cls.rerun = json.loads(
            (ROOT / LANE_REL / "evidence/rerun-verification.json").read_text())
        cls.rerun_log = (
            ROOT / LANE_REL / "evidence/rerun-verification.log").read_text()

    def test_published_inputs_match_bound_identities(self):
        h = EXPECTED_HASHES
        self.assertEqual(
            sha256_file(ROOT / "boot/vm-guest-v1/source/guest/vm_guest.blood"),
            h["guest_source"])
        self.assertEqual(
            sha256_file(ROOT / "toolchain/boot_emit/main.blood"),
            h["boot_emit_source"])
        self.assertEqual(
            sha256_file(ROOT / "boot/vm-guest-v1/PROVENANCE.json"),
            h["provenance"])
        self.assertEqual(
            sha256_file(ROOT / LANE_REL / "evidence/fresh-run/results.json"),
            h["results"])
        self.assertEqual(
            sha256_file(ROOT / LANE_REL / "evidence/rerun-verification.json"),
            h["rerun_json"])
        self.assertEqual(
            sha256_file(ROOT / LANE_REL / "evidence/rerun-verification.log"),
            h["rerun_log"])
        self.assertEqual(
            sha256_file(ROOT / LANE_REL / "verify_rerun.py"),
            h["verify_rerun"])
        self.assertEqual(
            sha256_file(
                ROOT / LANE_REL / "evidence/fresh-run/logs/artifact-sha256.txt"),
            h["artifact_manifest"])
        artifacts = self.results["artifact_hashes"]
        self.assertEqual(artifacts["guest-map-payload.elf"], h["payload"])
        self.assertEqual(artifacts["guest-map-image.elf"], h["image"])
        self.assertEqual(artifacts["boot-emit"], h["boot_emit_artifact"])
        src_key = "boot/vm-guest-v1/source/guest/vm_guest.blood"
        self.assertEqual(self.results["component_inputs"][src_key],
                         h["guest_source"])
        self.assertEqual(
            self.provenance["overlay_files"]["source/guest/vm_guest.blood"],
            h["guest_source"])
        self.assertEqual(
            self.provenance["upstream_pins"]["toolchain/boot_emit/main.blood"],
            h["boot_emit_source"])
        self.assertEqual(
            self.results["provenance_sha256"], h["provenance"])

    def test_historical_evidence_is_preserved_unchanged(self):
        dis = self.rerun["disassembly"]
        self.assertEqual(dis["max_static_stack_path_bytes"], 12048)
        self.assertEqual(dis["static_stack_slack_bytes"], 4336)
        self.assertEqual(dis["scenario_negative_frame_bytes"], 88)
        self.assertEqual(dis["check_prepare_frame_bytes"], 88)
        self.assertEqual(dis["helper_frames"]["negative_overflow"], 4792)
        self.assertEqual(dis["helper_frames"]["negative_dyn_bias"], 7304)
        self.assertIn("max_static_stack_path_bytes=12048 slack_bytes=4336",
                      self.rerun_log)
        self.assertIn("verify_rerun=PASS", self.rerun_log)
        self.assertIn("## Stack-bound caveat (2026-12-27)", self.report)
        self.assertLess(self.report.index("## Stack-bound caveat"),
                        self.report.index("## Dated correction"))
        # Every evidence manifest entry still matches its published file.
        evidence = ROOT / LANE_REL / "evidence"
        entries = 0
        for line in (evidence / "MANIFEST.sha256").read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            target = evidence / rel.strip()
            self.assertTrue(target.is_file(), rel)
            self.assertEqual(sha256_file(target), digest, rel)
            entries += 1
        self.assertGreaterEqual(entries, 20)

    def test_capacity_derives_from_published_emitter_source(self):
        text = (ROOT / "toolchain/boot_emit/main.blood").read_text()
        info = derive_stack_bases(text)
        self.assertEqual(info["guard_absent"], [0x2000000, 0x2001000])
        self.assertEqual(info["mapped_stack"], [0x2001000, 0x2005000])
        self.assertEqual(info["mapped_stack_bytes"], 16384)
        self.assertEqual(info["tss_rsp0"], 0x2004FF0)
        self.assertEqual(info["entry_rsp0"], 0x2004FE8)
        self.assertEqual(info["usable_capacity_bytes"], CAPACITY)
        self.assertEqual(0x2004FE8 - 0x2001000, CAPACITY)
        self.assertEqual(CAPACITY, 0x3FE8)
        # Derivation is source-driven, not a hardcoded constant.
        mutated = text.replace(
            "priv const STACK_PAGES: u64 = 4u64;",
            "priv const STACK_PAGES: u64 = 5u64;")
        self.assertEqual(derive_stack_bases(mutated)["usable_capacity_bytes"],
                         0x4FE8)
        with self.assertRaises(ValueError):
            derive_stack_bases(text.replace(
                "boot.put_u64_le(TSS_OFF + 4u64, STACK_TOP);",
                "boot.put_u64_le(TSS_OFF + 4u64, STACK_TOP + 8u64);"))

    def test_probe_loop_legacy_undercount_is_reproduced(self):
        seq = [
            (0x1000, "push %rbp"),
            (0x1001, "mov %rsp,%rbp"),
            (0x1003, "mov $0x2000,%r11"),
            (0x1009, "sub $0x1000,%rsp"),
            (0x100D, "mov %r11,(%rsp)"),
            (0x1010, "sub $0x1000,%r11"),
            (0x1014, "jne 0x1009"),
            (0x101A, "sub $0x950,%rsp"),
            (0x101E, "mov %r11,(%rsp)"),
            (0x1024, "ret"),
        ]
        self.assertEqual(legacy_frame_bytes(seq), 6488)
        self.assertEqual(full_frame_bytes(seq), 10584)
        self.assertEqual(full_frame_bytes(seq) - legacy_frame_bytes(seq), 4096)
        larger = list(seq)
        larger[2] = (0x1003, "mov $0x3000,%r11")
        self.assertEqual(full_frame_bytes(larger), 10584 + 0x1000)
        self.assertEqual(legacy_frame_bytes(larger), 6488)
        bad = list(seq)
        bad[3] = (0x1009, "sub $0x800,%rsp")
        with self.assertRaises(ValueError):
            full_frame_bytes(bad)

    def test_stale_or_misleading_claims_are_rejected(self):
        self.assertEqual(validate_claim(dict(EXPECTED_CLAIM)), [])
        for key, bad, needle in [
            ("static_max_stack_depth", 12048, "12048"),
            ("static_stack_slack", 4336, "4336"),
            ("usable_stack_capacity", 16384, "16384"),
            ("trace_observed_max_stack_depth", 12048, "trace_observed"),
            ("scenario_permissions_frame_body", 6488, "scenario_permissions"),
            ("negative_overflow_frame_body", 4792, "negative_overflow"),
            ("fault_access", "present-write", "fault_access"),
            ("debug_payload_retained", True, "debug_payload_retained"),
            ("debug_layout_hash_bound", True, "debug_layout_hash_bound"),
        ]:
            claim = dict(EXPECTED_CLAIM)
            claim[key] = bad
            errors = validate_claim(claim)
            self.assertTrue(any(needle in e for e in errors), (key, errors))

    def test_dated_correction_reconciles_bounds_and_fault(self):
        text = self.correction
        flat = re.sub(r"\s+", " ", text)
        self.assertTrue(text.startswith("## Dated correction"))
        self.assertIn("2026-12-27", text)
        for needle in [
            "16360", "16384", "0x3fe8", "0x2004fe8", "0x2004ff0",
            "15392", "0x3c20", "968", "15304", "0x3bc8", "1056",
            "12048", "4336", "4312", "12200", "4096", "539", "756",
            "60943", "7705",
            "0x418040", "0x446430", "0x416420", "0x45d9f0", "0x404390",
            "0x4159c0", "0x40c310", "0x47e260", "0x40cad0", "0x40c860",
            "0x45d9f0", "0x42f540", "0x446790",
            "15240", "56", "96", "15160", "48",
            "e=0002", "P=0", "W/R=1", "not-present write",
            "not a read access", "present-write", "superseded",
            "0x40c86b", "mov %rbx,-0x88(%rbp)", "0x2000fc8", "0x2000fc0",
            "0x2001050", "16416", "56 B below", "64 B below",
            "main=0x417fd0", "unretained", "not hash-bound",
            "gated-02-pf-guard-stack", "gated-03-prepare-stack-nesting",
            "exit:135", "expected exit:201, got exit:135",
            "payload binaries are not retained", "inferred, not proven",
            "not included in this publication", "not re-derivable",
            "preserved", "rerun-verification.json", "verify_rerun.py",
            "not proof of stack safety", "no publication/namespace pin",
            "tests/test_stack_reconciliation.py",
        ]:
            self.assertIn(needle, flat, needle)
        # Earlier present-write wording is explicitly withdrawn/superseded.
        self.assertRegex(
            flat, r"present-write.{0,200}(contradicts|superseded)")
        # No absolute private path or new scratch-lane reference in the addendum.
        self.assertNotIn(".bloodos", text)
        self.assertNotRegex(text, r"/home/[A-Za-z0-9._-]+")
        self.assertIn("supersedes the `12048` B / `4336` B figures", flat)

    def test_public_staging_is_private_path_clean(self):
        private_re = re.compile(
            r"(?<![A-Za-z0-9._-])/(?:home/[A-Za-z0-9._-]+|Users/|root/)")
        scope_re = re.compile(r"ptyxis-spawn-(?!REDACTED)[A-Za-z0-9-]+")
        for path in (ROOT / LANE_REL).rglob("*"):
            if path.is_dir():
                self.assertNotEqual(path.name, "__pycache__", path)
                continue
            if path.suffix == ".pyc":
                self.fail(f"bytecode artifact in public lane: {path}")
            text = path.read_text(errors="replace")
            self.assertNotIn(".bloodos/" + "private", text, path)
            self.assertIsNone(private_re.search(text), path)
            self.assertIsNone(scope_re.search(text), path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
