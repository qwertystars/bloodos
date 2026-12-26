#!/usr/bin/env python3
"""Lightweight static/unit checks for the standalone journal/recovery guest overlay."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import check_bounds  # noqa: E402
import overlay_common as C  # noqa: E402

ROOT = C.find_checkout_root(BASE)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gen_frames = load_module("journal_overlay_gen_frames", BASE / "tools/gen_frames.py")
model = load_module("journal_overlay_model", BASE / "tests/model.py")


def sha(path: Path) -> str:
    return C.sha256_file(path)


def prefix_write(old: bytes, new: bytes, written: int) -> bytes:
    out_len = max(len(old), written)
    out = bytearray(out_len)
    for i in range(out_len):
        if i < written and i < len(new):
            out[i] = new[i]
        elif i < len(old):
            out[i] = old[i]
        else:
            out[i] = 0
    return bytes(out)


class GeneratedFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blood, cls.manifest = gen_frames.expected_outputs(ROOT)
        cls.frames_json = json.loads(cls.manifest)
        cls.frames = {k: bytes.fromhex(v["bytes_hex"]) for k, v in cls.frames_json["frames"].items()}
        cls.decoded = {}
        for name, raw in cls.frames.items():
            rec, err = model.decode(raw)
            assert err is None, (name, err)
            cls.decoded[name] = rec

    def test_generated_files_match_owning_generator(self):
        self.assertEqual((BASE / "source/guest/frames.blood").read_text(), self.blood)
        self.assertEqual((BASE / "generated/frames.json").read_text(), self.manifest)
        self.assertEqual(subprocess.run(
            [sys.executable, "-B", str(BASE / "tools/gen_frames.py"), "--check"],
            capture_output=True, text=True, check=False).returncode, 0)

    def test_golden_vector_matches_authoritative_recovery_test(self):
        src = (ROOT / "components/recovery/recovery_tests.blood").read_text()
        m = re.search(r"let expected: \[u8; 104\] = \[(.*?)\]", src, re.S)
        self.assertIsNotNone(m, "golden vector block not found")
        golden = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", m.group(1)))
        self.assertEqual(len(golden), 104)
        self.assertEqual(golden, gen_frames.GOLDEN_BYTES)
        self.assertEqual(gen_frames.encode(gen_frames.GOLDEN_RECORD, gen_frames.GOLDEN_PAIR), golden)
        self.assertEqual(self.frames_json["golden_vector_sha256"], hashlib.sha256(golden).hexdigest())

    def test_frames_decode_and_match_specs(self):
        self.assertEqual(set(self.frames), {
            "COMMITTED_R1", "COMMITTED_R2", "COMMITTED_R3",
            "PREPARED_R2", "RECOVERY_R1", "RECOVERY_R2",
            "COMMITTED_MAXM1_R1", "COMMITTED_MAXM1_R2",
            "COMMITTED_MAX_R1", "PREPARED_MAX_R2",
        })
        for name, raw in self.frames.items():
            self.assertEqual(len(raw), 104)
            self.assertEqual(raw[:4], b"BTRC")
            self.assertEqual(int.from_bytes(raw[96:], "little"), model.fnv1a(raw[:96]))
            rec = self.decoded[name]
            spec = self.frames_json["frames"][name]["spec"]
            self.assertEqual(rec["sequence"], spec["sequence"])
            self.assertEqual(rec["status"], spec["status"])
            self.assertEqual(rec["verified"], spec["verified"])
            self.assertEqual(rec["transaction"], spec["transaction"])
            self.assertEqual(rec["idempotency"], spec["idempotency"])
            self.assertEqual(rec["tick"], spec["tick"])


class StagingTests(unittest.TestCase):
    def test_staged_sources_are_byte_identical_and_manifest_current(self):
        staging = BASE / "staging"
        pairs = {
            "guest/journal.blood": ROOT / "components/journal/journal.blood",
            "guest/recovery.blood": ROOT / "components/recovery/recovery.blood",
            "guest/main.blood": BASE / "source/guest/main.blood",
            "guest/package.blood": BASE / "source/guest/package.blood",
            "guest/frames.blood": BASE / "source/guest/frames.blood",
            "run.sh": BASE / "tools/run_gated.sh",
        }
        for rel, origin in pairs.items():
            self.assertEqual((staging / rel).read_bytes(), origin.read_bytes(), rel)
        manifest_text = (staging / "MANIFEST.sha256").read_text()
        entries = {}
        for line in manifest_text.splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            entries[rel] = digest
        expected_files = {
            p.relative_to(staging).as_posix()
            for p in staging.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256"
        }
        self.assertEqual(set(entries), expected_files)
        for rel, digest in entries.items():
            self.assertEqual(sha(staging / rel), digest, rel)
        rc = subprocess.run(
            [sys.executable, "-B", str(BASE / "tools/stage.py"), "--check"],
            capture_output=True, text=True, check=False).returncode
        self.assertEqual(rc, 0)

    def test_future_runner_is_syntax_valid_and_gated(self):
        run = BASE / "staging/run.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(run)], check=False).returncode, 0)
        text = run.read_text()
        self.assertEqual(text, (BASE / "tools/run_gated.sh").read_text())
        for needle in (
            "BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS", "heavy_job.py",
            "BLOOD_DEV_STANDALONE=freestanding", "guest.journal.main",
            "QEMU emulator version 10.2.1", "check_bounds.py",
            "record_inputs.py", "check_evidence.py", "qemu_status.py",
            "check_emitted_wx.py", "BLOODOS_WORKSPACE_ROOT", ".bloodos/tmp",
            "check_warm_cache.py", "WARM_CACHE", "<toolchain>", "<parent-checkout>",
        ):
            self.assertIn(needle, text)
        # Warm-cache precheck must precede staging and provisioning must use
        # the isolated verified-cache view, not cold-build the parent toolchain.
        self.assertLess(
            text.index("check_warm_cache.py"),
            text.index("tools/stage.py"),
        )
        self.assertIn('BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT"', text)
        self.assertIn('PROV_LOG="$LOG/provision.log"', text)
        self.assertNotIn("stage-run", text)
        for forbidden in (
            "team-journal" + "-fix", "team-journal" + "-review", "team-journal" + "/",
            ".bloodos/work/" + "team-journal", "BLOOD_CACHE_DIR=\"$CACHE\"",
        ):
            self.assertNotIn(forbidden, text)
        self.assertFalse((BASE / "evidence/logs").exists())
        self.assertFalse((BASE / "stage-run").exists())

    def test_bounded_layout_and_v3_image_checks(self):
        doc = check_bounds.compute_doc(ROOT, BASE)
        self.assertEqual(doc["storage"]["used_bytes"], 208)
        self.assertEqual(doc["storage"]["scratch_bytes"], 16384)
        self.assertFalse(doc["storage"]["block_device"])
        self.assertFalse(doc["storage"]["persistence_claim"])
        self.assertEqual(doc["stack"]["recursive_cycles"], [])
        self.assertEqual(doc["stack"]["available_stack_bytes_entry"], 16360)
        self.assertEqual(doc["stack"]["available_stack_bytes_rsp0"], 16368)
        self.assertIn("v3_pt_stack_guards_absent", doc["checks"])
        self.assertIn("v3_scratch_window_maps_pt_stack_entries_8_11_rw_nx", doc["checks"])
        self.assertTrue(doc["scope"]["kind"].startswith("static host checks"))
        self.assertFalse(doc["scope"]["guest_runtime_verified"])


class SourceInvariantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.main = (BASE / "source/guest/main.blood").read_text()
        cls.pkg = (BASE / "source/guest/package.blood").read_text()
        cls.frames = (BASE / "source/guest/frames.blood").read_text()
        cls.code = "\n".join(
            line for line in cls.main.splitlines() if not line.lstrip().startswith("///")
        )
        cls.flat_comments = " ".join(
            line.lstrip("/ ").strip() for line in cls.main.splitlines()
            if line.lstrip().startswith("///")
        )

    def test_calls_real_staged_sources_and_no_duplicate_policy(self):
        for token in (
            "recovery.decode(", "recovery.recover(", "recovery.check_replay(",
            "journal.claim(", "journal.claim_rollback(", "journal.transition_allowed(",
        ):
            self.assertIn(token, self.code)
        for forbidden in (
            "frame_checksum", "encode_status", "decode_status", "BTRC",
            "fn encode(", "fn decode(", "fn recover(", "fn check_replay(",
            "fn claim(", "fn append(", "fn begin(", "fn advance(", "fn rollback(",
        ):
            self.assertNotIn(forbidden, self.code)
        for forbidden in (
            "Vec", "std.bytes", "std.os", "Libc", "std.sys", "syscall",
            "journal.append", "journal.begin", "journal.advance(",
            "journal.rollback(", "recovery.encode(", "recovery.simulate_torn_write(",
            "fsync", "file",
        ):
            self.assertNotIn(forbidden, self.code)
        self.assertIn("caps: []", self.pkg)
        self.assertIn("ffi: Ffi { symbols: [] }", self.pkg)
        self.assertIn('entry: "guest.journal.main"', self.pkg)

    def test_bounded_ram_layout_and_ram_persistence_distinction(self):
        self.assertIn("SLOT_A_OFF: u64 = 0u64", self.code)
        self.assertIn("SLOT_B_OFF: u64 = 104u64", self.code)
        self.assertIn("SCRATCH_BASE: u64 = 0x02008000u64", self.code)
        self.assertIn("SCRATCH_BYTES: u64 = 0x4000u64", self.code)
        self.assertIn("SLOT_B_OFF + FRAME_BYTES <= SCRATCH_BYTES", self.code)
        self.assertEqual(0x02008000, 8 * 0x1000 + 0x02000000)
        self.assertEqual(0x02008000 + 0x4000, 0x0200C000)
        self.assertIn("no block device", self.flat_comments)
        self.assertIn("clearing RAM discards the store", self.flat_comments)
        self.assertIn("persistence", self.flat_comments)
        self.assertIn("PASS_STATUS: u8 = 90u8", self.code)
        self.assertIn("phase_volatile_ram", self.code)
        self.assertIn("clear_slot", self.code)
        self.assertIn("GENERATED by tools/gen_frames.py", self.frames)
        self.assertNotIn("fn ", self.frames)

    def check_codes(self):
        codes = []
        i = 0
        while True:
            j = self.main.find("need(", i)
            if j < 0:
                break
            depth = 0
            k = j + 4
            start = k
            while k < len(self.main):
                c = self.main[k]
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            call = self.main[start:k]
            m = re.search(r",\s*(\d+)u8\s*$", call)
            if m:
                codes.append(int(m.group(1)))
            i = k + 1
        return codes

    def test_failure_codes_are_bounded_and_do_not_collide_with_pass_or_catch(self):
        codes = self.check_codes()
        self.assertGreater(len(codes), 50)
        self.assertTrue(all(1 <= c <= 89 for c in codes), sorted(set(codes)))
        self.assertNotIn(90, codes)
        self.assertNotIn(121, codes)

    def test_interruption_loops_cover_every_serialized_byte_boundary(self):
        soccurrences = self.main.count("for written in 0..=recovery.RECORD_BYTES")
        self.assertGreaterEqual(soccurrences, 8)
        self.assertIn("prefix_write(mut ram, SLOT_A_OFF", self.main)
        self.assertIn("prefix_write(mut ram, SLOT_B_OFF", self.main)
        self.assertIn("TransactionInProgress", self.main)
        self.assertIn("SupersededTransaction", self.main)
        self.assertIn("RollbackTargetMismatch", self.main)
        self.assertIn("ReplayConflict", self.main)
        self.assertIn("RecoveryBlocked", self.main)


class ScenarioModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        manifest = json.loads((BASE / "generated/frames.json").read_text())
        cls.f = {k: bytes.fromhex(v["bytes_hex"]) for k, v in manifest["frames"].items()}
        cls.rec = {k: model.decode(v)[0] for k, v in cls.f.items()}
        cls.p1 = model.pair_of(cls.rec["COMMITTED_R1"])
        cls.p2 = model.pair_of(cls.rec["COMMITTED_R2"])
        cls.p3 = model.pair_of(cls.rec["COMMITTED_R3"])
        cls.failures = []

    def check(self, cond, msg):
        if not cond:
            self.failures.append(msg)
        self.assertTrue(cond, msg)

    def assert_claim_ok(self, a, b, args, base, seq, label):
        got = model.claim(a, b, *args)
        self.check(got[0] == "ok" and got[1]["base_sequence"] == base and got[1]["sequence"] == seq,
                   f"{label}: claim {args} -> {got}")

    def assert_claim_err(self, a, b, args, want, label):
        got = model.claim(a, b, *args)
        self.check(got == ("error", want), f"{label}: claim {args} -> {got}, want {want}")

    def assert_rb_ok(self, a, b, args, target, base, seq, label):
        got = model.claim_rollback(a, b, *args, target)
        self.check(got[0] == "ok" and got[1]["base_sequence"] == base and got[1]["sequence"] == seq,
                   f"{label}: rollback claim -> {got}")

    def assert_rb_err(self, a, b, args, target, want, label):
        got = model.claim_rollback(a, b, *args, target)
        self.check(got == ("error", want), f"{label}: rollback claim -> {got}, want {want}")

    def test_main_scenario_model_agrees_with_guest_assertions(self):
        f, p1, p2, p3 = self.f, self.p1, self.p2, self.p3
        self.check(model.recover(b"", b"") == ("RecoveryRequired", "EmptyStore"), "empty recover")
        self.assert_claim_ok(b"", b"", (1, 11, 101), 0, 1, "empty claim")
        self.assert_claim_err(b"", b"", (0, 11, 101), "InvalidIdentity", "zero identity")
        self.assert_rb_err(b"", b"", (2, 22, 202), p1, "NoRollbackTarget", "empty rollback")

        self.check(model.recover(f["COMMITTED_R1"], b"")[:4] ==
                   ("BootSelected", "A", p1, self.rec["COMMITTED_R1"]), "baseline recover")
        self.assert_claim_ok(f["COMMITTED_R1"], b"", (2, 22, 202), 1, 2, "baseline claim")
        self.assert_claim_err(f["COMMITTED_R1"], b"", (1, 11, 101), "TransactionFinalized", "finalized")
        self.assert_claim_err(f["COMMITTED_R1"], b"", (2, 22, 101),
                              ("ReplayConflict", "IdempotencyReused"), "idem reuse")
        self.assert_rb_err(f["COMMITTED_R1"], b"", (2, 22, 202), p1, "NoRollbackTarget",
                           "single terminal rollback")
        cand_replay = model.make_candidate(2, "Committed", True, 11, 101, p1, 99)
        self.check(model.check_replay(f["COMMITTED_R1"], b"", cand_replay) ==
                   ("Replay", self.rec["COMMITTED_R1"]), "terminal replay")
        self.check(model.check_replay(f["COMMITTED_R1"], b"",
                   model.make_candidate(2, "Committed", True, 11, 101, p2, 2)) ==
                   ("Conflict", "TransactionIdentityMismatch"), "pair mismatch")
        self.check(model.check_replay(f["COMMITTED_R1"], b"",
                   model.make_candidate(2, "Committed", True, 11, 102, p1, 2)) ==
                   ("Conflict", "TransactionIdentityMismatch"), "idem mismatch")
        self.check(model.check_replay(f["COMMITTED_R1"], b"",
                   model.make_candidate(2, "Committed", True, 22, 101, p2, 2)) ==
                   ("Conflict", "IdempotencyReused"), "replay idem reused")
        self.check(model.check_replay(f["COMMITTED_R1"], b"",
                   model.make_candidate(2, "Committed", True, 22, 202, p2, 2)) == ("Fresh",), "fresh replay")
        self.check(model.check_replay(f["COMMITTED_R1"], b"",
                   model.make_candidate(2, "RolledBack", False, 11, 101, p1, 2)) ==
                   ("Conflict", "TransactionAlreadyFinalized"), "finalized mismatch")
        self.check(model.check_replay(f["COMMITTED_R1"], b"",
                   model.make_candidate(0, "Committed", True, 11, 101, p1, 2)) ==
                   ("error", "InvalidSequence"), "invalid candidate")

        for written in range(105):
            a = prefix_write(b"", f["COMMITTED_R2"], written)
            dec = model.recover(a, b"")
            if written == 104:
                self.check(dec[:4] == ("BootSelected", "A", p2, self.rec["COMMITTED_R2"]),
                           f"install full {dec}")
                self.assert_claim_ok(a, b"", (5, 55, 505), 2, 3, "install full claim")
            elif written == 0:
                self.check(dec == ("RecoveryRequired", "EmptyStore"), f"install empty {dec}")
                self.assert_claim_ok(a, b"", (5, 55, 505), 0, 1, "install empty claim")
            else:
                self.check(dec == ("RecoveryRequired", "CorruptStore"), f"install {written} {dec}")
                self.assert_claim_err(a, b"", (5, 55, 505),
                                      ("RecoveryBlocked", "CorruptStore"), f"install claim {written}")

        base_a = f["COMMITTED_R1"]
        for written in range(105):
            b = prefix_write(b"", f["COMMITTED_R2"], written)
            dec = model.recover(base_a, b)
            if written == 0:
                self.check(dec[:4] == ("BootSelected", "A", p1, self.rec["COMMITTED_R1"])
                           and dec[4] == "Clean", f"update0 {dec}")
                self.assert_claim_ok(base_a, b, (3, 33, 303), 1, 2, "update0 claim")
            elif written == 104:
                self.check(dec[:4] == ("BootSelected", "B", p2, self.rec["COMMITTED_R2"])
                           and dec[4] == "Clean", f"update full {dec}")
                self.assert_claim_ok(base_a, b, (3, 33, 303), 2, 3, "update full claim")
            else:
                self.check(dec[0] == "BootSelected" and dec[1] == "A" and dec[2] == p1 and
                           dec[4] == "DamagedSlotIgnored", f"update {written} {dec}")
                self.assert_claim_err(base_a, b, (3, 33, 303),
                                      ("RecoveryBlocked", "CorruptStore"), f"update claim {written}")

        b_r2 = f["COMMITTED_R2"]
        for written in range(105):
            a = prefix_write(f["COMMITTED_R1"], f["COMMITTED_R3"], written)
            dec = model.recover(a, b_r2)
            if written <= 8:
                self.check(dec[:4] == ("BootSelected", "B", p2, self.rec["COMMITTED_R2"])
                           and dec[4] == "Clean", f"overwrite {written} {dec}")
                self.assert_claim_ok(a, b_r2, (4, 44, 404), 2, 3, f"overwrite {written} claim")
            elif written == 104:
                self.check(dec[:4] == ("BootSelected", "A", p3, self.rec["COMMITTED_R3"])
                           and dec[4] == "Clean", f"overwrite full {dec}")
                self.assert_claim_ok(a, b_r2, (4, 44, 404), 3, 4, "overwrite full claim")
            else:
                self.check(dec[0] == "BootSelected" and dec[1] == "B" and dec[2] == p2 and
                           dec[4] == "DamagedSlotIgnored", f"overwrite {written} {dec}")
                self.assert_claim_err(a, b_r2, (4, 44, 404),
                                      ("RecoveryBlocked", "CorruptStore"), f"overwrite claim {written}")

        for written in range(105):
            b = prefix_write(b"", f["PREPARED_R2"], written)
            dec = model.recover(base_a, b)
            self.check(dec[0] == "BootSelected" and dec[1] == "A" and dec[2] == p1, f"prep {written} {dec}")
            if written == 0:
                self.check(dec[4] == "Clean", f"prep0 {dec}")
                self.assert_claim_ok(base_a, b, (3, 33, 303), 1, 2, "prep0 claim")
            elif written == 104:
                self.check(dec[4][0] == "FallbackAfterInterruptedUpdate" and dec[4][1] == "B",
                           f"prep full {dec}")
                self.assert_claim_err(base_a, b, (3, 33, 303), "TransactionInProgress",
                                      "prep full new tx")
            else:
                self.check(dec[4] == "DamagedSlotIgnored", f"prep {written} {dec}")
                self.assert_claim_err(base_a, b, (3, 33, 303),
                                      ("RecoveryBlocked", "CorruptStore"), f"prep claim {written}")
        prep_b = f["PREPARED_R2"]
        self.assert_claim_ok(base_a, prep_b, (2, 22, 202), 2, 3, "prep continuation")
        self.assert_claim_err(base_a, prep_b, (3, 33, 303), "TransactionInProgress", "prep new tx")
        self.assert_claim_err(base_a, prep_b, (1, 11, 101),
                              ("SupersededTransaction", 11, 22, 2), "prep superseded")

        dmg_b = prefix_write(b"", f["COMMITTED_R2"], 20)
        self.check(model.recover(base_a, dmg_b)[0:3] == ("BootSelected", "A", p1), "damaged recover")
        self.assert_claim_err(base_a, dmg_b, (3, 33, 303),
                              ("RecoveryBlocked", "CorruptStore"), "damaged claim")
        self.check(model.check_replay(base_a, dmg_b,
                   model.make_candidate(3, "Committed", True, 33, 303, p3, 3)) ==
                   ("Conflict", "CorruptStore"), "damaged replay")

        marker_a, marker_b = f["COMMITTED_R1"], f["RECOVERY_R2"]
        self.check(model.recover(marker_a, marker_b) == ("RecoveryRequired", "ExplicitRecovery"),
                   "marker recover")
        self.assert_claim_err(marker_a, marker_b, (3, 33, 303),
                              ("RecoveryBlocked", "ExplicitRecovery"), "marker claim")
        self.assert_rb_ok(marker_a, marker_b, (3, 33, 303), p1, 2, 3, "marker rollback claim")
        self.assert_rb_err(marker_a, marker_b, (3, 33, 303), p2, "RollbackTargetMismatch",
                           "marker bad target")
        self.check(model.check_replay(marker_a, marker_b,
                   model.make_candidate(3, "Committed", True, 33, 303, p3, 3)) ==
                   ("Conflict", "ExplicitRecovery"), "marker fresh replay")
        self.check(model.check_replay(marker_a, marker_b,
                   model.make_candidate(2, "Committed", True, 11, 101, p1, 99)) ==
                   ("Conflict", "ExplicitRecovery"), "marker old replay")

        sup_a, sup_b = f["RECOVERY_R1"], f["PREPARED_R2"]
        self.check(model.recover(sup_a, sup_b) == ("RecoveryRequired", "NoCommittedRecord"),
                   "sup recover")
        self.assert_claim_err(sup_a, sup_b, (1, 11, 101),
                              ("SupersededTransaction", 11, 22, 2), "sup claim")
        self.check(model.check_replay(sup_a, sup_b,
                   model.make_candidate(3, "Staged", False, 11, 101, p1, 3)) == ("Fresh",),
                   "sup replay fresh")
        self.assert_claim_ok(sup_a, sup_b, (2, 22, 202), 2, 3, "sup continuation")
        self.assert_claim_err(sup_a, sup_b, (3, 33, 303), "TransactionInProgress", "sup new tx")

        amb_a, amb_b = f["COMMITTED_R2"], f["PREPARED_R2"]
        self.check(model.recover(amb_a, amb_b) == ("RecoveryRequired", "AmbiguousSequence"),
                   "amb recover")
        self.assert_claim_err(amb_a, amb_b, (3, 33, 303),
                              ("RecoveryBlocked", "AmbiguousSequence"), "amb claim")
        self.assert_rb_err(amb_a, amb_b, (3, 33, 303), p1,
                           ("RecoveryBlocked", "AmbiguousSequence"), "amb rollback")
        self.check(model.check_replay(amb_a, amb_b,
                   model.make_candidate(3, "Committed", True, 33, 303, p3, 3)) ==
                   ("Conflict", "CorruptStore"), "amb replay")

        self.check(model.recover(b"", b"") == ("RecoveryRequired", "EmptyStore"), "volatile clear")
        self.assert_claim_ok(b"", b"", (4, 44, 404), 0, 1, "volatile claim")
        self.assertEqual(self.failures, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
