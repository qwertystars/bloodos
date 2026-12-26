#!/usr/bin/env python3
"""Independent-oracle, boundary, staged-clean-input, tamper, and hash-key tests."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402

ROOT = C.find_checkout_root(BASE)
FIXTURES = BASE / "fixtures"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


A = load_module("journal_overlay_analyze", BASE / "tools/analyze_guest.py")
O = A.O


def sha(path: Path) -> str:
    return C.sha256_file(path)


def load_frames(path: Path):
    manifest = json.loads(path.read_text())
    return {
        name: bytes.fromhex(entry["bytes_hex"])
        for name, entry in manifest["frames"].items()
    }


def copy_clean_root(dst: Path):
    pins = C.load_pins(BASE)
    rels = set(pins["files"]) | {"PROJECT.md"}
    for rel in sorted(rels):
        src = ROOT / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out)


class IndependentOracleTests(unittest.TestCase):
    def test_golden_vector_roundtrip(self):
        golden = A.golden_check()
        self.assertEqual(len(golden), 104)
        self.assertEqual(
            hashlib.sha256(golden).hexdigest(),
            "24d14ec34bab0662d56297fcf2e199dc94a5a90fecb8f870e63a02c21e55e216",
        )

    def test_oracle_reproduces_all_16_hidden_boundaries(self):
        doc = json.loads((FIXTURES / "findings-repro.json").read_text())
        pins = C.load_pins(BASE)
        self.assertTrue(doc["golden_vector_validated"])
        self.assertEqual(doc["historical_baseline_pins"], pins["historical_baseline"]["files_sha256"])
        self.assertEqual(doc["summary"]["stale_retained_defect_loops"], [1, 4])
        self.assertEqual(doc["summary"]["stale_retained_mismatch_boundaries"], 16)
        self.assertFalse(doc["summary"]["baseline_retained_checks_after_failed_ops"])
        self.assertFalse(doc["summary"]["baseline_sequence_exhaustion_controls_in_guest"])
        self.assertTrue(doc["summary"]["baseline_ram_only_scope_present"])
        self.assertTrue(doc["summary"]["baseline_runner_checker_hash_key_mismatch"])
        hidden = doc["hidden_boundaries"]
        self.assertEqual(len(hidden), 16)
        self.assertEqual([h["written"] for h in hidden if h["loop"] == 1], list(range(9)))
        self.assertEqual([h["written"] for h in hidden if h["loop"] == 4], list(range(7)))
        frames = load_frames(BASE / "generated/frames.json")
        for row in hidden:
            self.assertNotEqual(row["guest_slice_decision"], row["retained_decision"])
            raw = bytes.fromhex(row["retained_slot_hex"])
            self.assertEqual(len(raw), 104)
            stale = row["stale_frame"]
            self.assertEqual(raw, frames[stale])
            if row["loop"] == 1:
                a, b, claim_args = raw, b"", (5, 55, 505)
            else:
                a, b, claim_args = frames["COMMITTED_R1"], raw, (3, 33, 303)
            self.assertEqual(A.simplify(O.recover(a, b).decision), row["retained_decision"])
            self.assertEqual(
                A.simplify(A.claim_outcome(a, b, *claim_args)), row["retained_claim"]
            )
        hidden_doc = json.loads((FIXTURES / "hidden-boundaries.json").read_text())
        self.assertEqual(hidden_doc["count"], 16)
        self.assertEqual(hidden_doc["boundaries"], hidden)
        for rel, digest in doc["inputs_sha256"].items():
            if rel.startswith("components/"):
                origin = ROOT / rel
            elif rel == "oracle.py" or rel == "pins.json" or rel == "generated/" or rel.startswith(("source/", "generated/")):
                origin = BASE / rel
            else:
                origin = BASE / rel
            self.assertEqual(sha(origin), digest, rel)

    def test_sequence_exhaustion_oracle_no_wrap_and_torn_max(self):
        m1 = O.make_record(O.U64_MAX - 1, "Committed", True, 11, 101, O.make_pair(1), 1)
        mx = O.make_record(O.U64_MAX, "Committed", True, 11, 101, O.make_pair(1), 1)
        older = O.make_record(O.U64_MAX - 1, "Committed", True, 22, 202, O.make_pair(2), 1)
        m1_raw, mx_raw, older_raw = O.encode(m1), O.encode(mx), O.encode(older)
        for a, b in ((m1_raw, b""), (b"", m1_raw)):
            self.assertEqual(A.claim_outcome(a, b, 5, 55, 505),
                             ("ok", 5, 55, 505, O.U64_MAX - 1, O.U64_MAX))
        for a, b in ((mx_raw, older_raw), (older_raw, mx_raw)):
            self.assertEqual(A.claim_outcome(a, b, 3, 33, 303),
                             ("err", ("JournalError", "SequenceOverflow")))
            self.assertEqual(A.rb_outcome(a, b, 3, 33, 303, O.make_pair(2)),
                             ("err", ("JournalError", "SequenceOverflow")))
            self.assertEqual(A.rb_outcome(a, b, 3, 33, 303, O.make_pair(3)),
                             ("err", ("JournalError", "RollbackTargetMismatch")))
        for slot in ("A", "B"):
            selected = []
            for written in range(105):
                torn = O.simulate_torn_write(b"", mx_raw, written)
                a, b = (torn, b"") if slot == "A" else (b"", torn)
                rep = O.recover(a, b).decision
                if rep[0] == "BootSelected":
                    selected.append(written)
            self.assertEqual(selected, [104])

    def test_fixed_frames_match_oracle_and_exhaustion_fixture(self):
        frames = load_frames(BASE / "generated/frames.json")
        self.assertEqual(len(frames), 10)
        for name, raw in frames.items():
            rec = O.decode(raw)
            self.assertEqual(len(raw), 104)
            self.assertTrue(rec.status in O.STATUS_CODE, name)
        self.assertEqual(O.decode(frames["COMMITTED_MAXM1_R1"]).sequence, O.U64_MAX - 1)
        self.assertEqual(O.decode(frames["COMMITTED_MAX_R1"]).sequence, O.U64_MAX)
        self.assertEqual(O.decode(frames["PREPARED_MAX_R2"]).status, "Prepared")
        exhaustion = json.loads((FIXTURES / "sequence-exhaustion.json").read_text())
        self.assertEqual(exhaustion["frames_hex"]["max_minus_one_committed_pair1"],
                         frames["COMMITTED_MAXM1_R1"].hex())
        self.assertEqual(exhaustion["frames_hex"]["max_committed_pair1"],
                         frames["COMMITTED_MAX_R1"].hex())
        self.assertEqual(
            [(t["slot"], t["selected_only_at_written"]) for t in exhaustion["torn_max_frame_checks"]],
            [("A", [104]), ("B", [104])],
        )
        self.assertEqual(len(exhaustion["max_head_checks"]), 2)
        self.assertEqual(len(exhaustion["max_minus_one_checks"]), 2)


class DeliberateMutationTests(unittest.TestCase):
    def test_all_16_hidden_boundaries_stale_mutations_detected(self):
        hidden = json.loads((FIXTURES / "hidden-boundaries.json").read_text())["boundaries"]
        frames = load_frames(BASE / "generated/frames.json")
        targets = {
            1: ("COMMITTED_R2", frames["COMMITTED_R1"]),
            4: ("PREPARED_R2", frames["COMMITTED_R2"]),
        }
        for row in hidden:
            new_name, old = targets[row["loop"]]
            new = frames[new_name]
            written = row["written"]
            cleared = bytearray(104)
            cleared[:written] = new[:written]
            self.assertTrue(A.prefix_matches(bytes(cleared), new, written))
            self.assertTrue(A.suffix_zeroed(bytes(cleared), written))
            stale = bytes.fromhex(row["retained_slot_hex"])
            idx = next((i for i in range(written, 104) if stale[i] != cleared[i]), None)
            self.assertIsNotNone(idx, (row["loop"], written))
            mutated = bytearray(cleared)
            mutated[idx] = stale[idx]
            self.assertNotEqual(mutated[idx], cleared[idx])
            self.assertFalse(
                A.prefix_matches(bytes(mutated), new, written)
                and A.suffix_zeroed(bytes(mutated), written),
                (row["loop"], written),
            )
        controls = json.loads((FIXTURES / "fixed-controls.json").read_text())
        self.assertTrue(controls["mutation_summary"]["all_detected"])
        self.assertGreater(controls["mutation_summary"]["deliberate_stale_byte_mutations_tested"], 0)
        self.assertEqual(
            controls["mutation_summary"]["deliberate_stale_byte_mutations_tested"],
            controls["mutation_summary"]["deliberate_stale_byte_mutations_detected"],
        )
        self.assertEqual(sum(c["exposed_count"] for c in controls["hidden_boundary_controls"]), 16)
        for group in controls["failed_operation_snapshot_groups"]:
            self.assertEqual(group["mutations_tested"], group["mutations_detected"])
            self.assertEqual(group["snapshot_bytes"], 208)

    def test_fixed_controls_oracle_and_full_retained_bytes(self):
        controls = json.loads((FIXTURES / "fixed-controls.json").read_text())
        self.assertTrue(controls["ram_only_scope_preserved"])
        self.assertEqual(controls["published_pins_sha256"], C.load_pins(BASE)["files"])
        for loop in controls["loop_results"]:
            self.assertEqual(loop["mutations_tested"], loop["mutations_detected"])
            self.assertTrue(loop["full_104_byte_predicate"])
            self.assertEqual(loop["oracle_expectation_matches"], loop["boundaries"])
        for rel, digest in controls["inputs_sha256"].items():
            origin = (ROOT / rel) if rel.startswith("components/") else (BASE / rel)
            self.assertEqual(sha(origin), digest, rel)

    def test_fixed_guest_source_integrates_reviewed_fixes(self):
        src = (BASE / "source/guest/main.blood").read_text()
        code = "\n".join(
            line for line in src.splitlines() if not line.lstrip().startswith("///")
        )
        for token in (
            "priv fn prefix_matches", "priv fn suffix_zeroed", "priv fn suffix_matches",
            "clear_slot(mut ram, SLOT_A_OFF) == 0u64, 29u8",
            "clear_slot(mut ram, SLOT_B_OFF) == 0u64, 44u8",
            "clear_slot(mut ram, SLOT_B_OFF) == 0u64, 48u8",
            "prefix_matches(ram, SLOT_A_OFF, COMMITTED_R2, written), 45u8",
            "suffix_zeroed(ram, SLOT_A_OFF, written), 45u8",
            "prefix_matches(ram, SLOT_B_OFF, COMMITTED_R2, written), 46u8",
            "suffix_zeroed(ram, SLOT_B_OFF, written), 46u8",
            "prefix_matches(ram, SLOT_A_OFF, COMMITTED_R3, written), 47u8",
            "suffix_matches(ram, SLOT_A_OFF, COMMITTED_R1, written), 47u8",
            "prefix_matches(ram, SLOT_B_OFF, PREPARED_R2, written), 49u8",
            "suffix_zeroed(ram, SLOT_B_OFF, written), 49u8",
            "phase_retained_hidden_boundaries", "phase_sequence_exhaustion",
            "SequenceOverflow", "SEQ_MAX", "SEQ_MAX_M1",
        ):
            self.assertIn(token, src, token)
        self.assertGreaterEqual(code.count("for written in 0..=recovery.RECORD_BYTES"), 8)
        for forbidden in (
            "Vec", "std.bytes", "std.os", "Libc", "std.sys", "syscall",
            "journal.append", "journal.begin", "journal.advance(",
            "journal.rollback(", "recovery.encode(", "recovery.simulate_torn_write(",
            "fsync", "file",
        ):
            self.assertNotIn(forbidden, code)
        self.assertIn("PASS_STATUS: u8 = 90u8", code)
        for phrase in ("only ordinary RAM bytes", "no block", "clearing RAM", "persistence"):
            self.assertIn(phrase, " ".join(
                line.lstrip("/ ").strip() for line in src.splitlines()
                if line.lstrip().startswith("///")
            ))
        codes = []
        i = 0
        while True:
            j = src.find("need(", i)
            if j < 0:
                break
            depth = 0
            k = j + 4
            start = k
            while k < len(src):
                if src[k] == "(":
                    depth += 1
                elif src[k] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            m = re.search(r",\s*(\d+)u8\s*$", src[start:k])
            if m:
                codes.append(int(m.group(1)))
            i = k + 1
        self.assertTrue(codes)
        self.assertTrue(all(1 <= c <= 89 for c in codes), sorted(set(codes)))
        self.assertNotIn(90, codes)
        self.assertNotIn(121, codes)


class StandaloneStagingTamperTests(unittest.TestCase):
    def setUp(self):
        tmp_root = ROOT / ".bloodos" / "tmp"
        tmp_root.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="journal-guest-test-", dir=str(tmp_root)))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_stage(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(BASE / "tools/stage.py"), *args],
            capture_output=True, text=True, check=False,
        )

    def test_staging_manifest_sources_and_no_heavy_outputs(self):
        proc = self.run_stage("--check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        staging = BASE / "staging"
        entries = {}
        for line in (staging / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                digest, rel = line.split(None, 1)
                entries[rel] = digest
        actual = {
            p.relative_to(staging).as_posix()
            for p in staging.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256"
        }
        self.assertEqual(set(entries), actual)
        for rel, digest in entries.items():
            self.assertEqual(sha(staging / rel), digest, rel)
        self.assertFalse((BASE / "evidence/logs").exists())
        self.assertFalse((BASE / "stage-run").exists())
        self.assertFalse(any(staging.rglob("*.elf")))

    def test_clean_tracked_input_staging_and_tamper_rejection(self):
        clean = self.tmp / "clean-root"
        clean.mkdir()
        copy_clean_root(clean)
        stage = self.tmp / "stage-out"
        proc = self.run_stage("--root", str(clean), "--stage-dir", str(stage))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.count("PASS") + proc.stdout.count("wrote"), 1)
        check = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage))
        self.assertEqual(check.returncode, 0, check.stderr)
        # Staged files come from clean tracked inputs and own overlay sources.
        self.assertEqual(
            (stage / "guest/journal.blood").read_bytes(),
            (clean / "components/journal/journal.blood").read_bytes(),
        )
        self.assertEqual(
            (stage / "guest/main.blood").read_bytes(),
            (BASE / "source/guest/main.blood").read_bytes(),
        )
        # Published input tamper rejection (journal, v3 artifact, golden vector).
        for rel in (
            "components/journal/journal.blood",
            "boot/out/v3/kernel-payload.elf",
            "components/recovery/recovery_tests.blood",
            "boot/out/v3/SHA256SUMS",
        ):
            target = clean / rel
            original = target.read_bytes()
            target.write_bytes(original + b"tamper")
            bad = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage))
            self.assertNotEqual(bad.returncode, 0, rel)
            self.assertIn("pin mismatch", bad.stderr, rel)
            target.write_bytes(original)
        # Restore/check staged output, then tamper staged copy, manifest, runner, extras, deletion.
        self.assertEqual(
            self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )
        (stage / "guest/main.blood").write_bytes(b"tampered")
        bad = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("manifest stale", bad.stderr)

        self.assertEqual(
            self.run_stage("--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )
        manifest = stage / "MANIFEST.sha256"
        manifest.write_text(manifest.read_text() + "0" * 64 + "  guest/extra.blood\n")
        self.assertNotEqual(
            self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )

        self.assertEqual(
            self.run_stage("--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )
        (stage / "guest/extra.txt").write_text("extra\n")
        self.assertNotEqual(
            self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )

        self.assertEqual(
            self.run_stage("--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )
        (stage / "run.sh").write_text("#!/bin/bash\necho weakened\n")
        bad = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage))
        self.assertNotEqual(bad.returncode, 0)

        self.assertEqual(
            self.run_stage("--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )
        (stage / "guest/main.blood").unlink()
        bad = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(stage))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("stale", bad.stderr.lower() + bad.stdout.lower())

        # Staging path containment: symlink destinations and paths outside the overlay
        # plus checkout .bloodos scratch are refused without creating files.
        self.assertEqual(
            self.run_stage("--root", str(clean), "--stage-dir", str(stage)).returncode, 0
        )
        link = self.tmp / "stage-link"
        link.symlink_to(stage)
        bad = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(link))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("symlink", bad.stderr.lower())
        outside = ROOT / "boot" / "journal-guest-forbidden-stage"
        self.assertFalse(outside.exists())
        bad = self.run_stage("--check", "--root", str(clean), "--stage-dir", str(outside))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("must stay inside", bad.stderr)
        self.assertFalse(outside.exists())

    def test_runner_and_checker_hash_keys_align_and_reject_tamper(self):
        pins = C.load_pins(BASE)
        specs = C.input_specs(ROOT, BASE)
        self.assertEqual(len(specs), len(C.TRACKED_INPUT_KEYS) + len(C.OVERLAY_INPUT_KEYS))
        self.assertIn("overlay/source/guest/main.blood", specs)
        self.assertIn("components/journal/journal.blood", specs)
        self.assertTrue(all(not k.startswith("/") and ".." not in Path(k).parts for k in specs))
        log = self.tmp / "input-sha256.txt"
        C.write_input_log(ROOT, BASE, log)
        self.assertEqual(C.verify_input_log(log, ROOT, BASE), len(specs))
        runner = (BASE / "tools/run_gated.sh").read_text()
        checker = (BASE / "tools/check_evidence.py").read_text()
        self.assertIn("tools/record_inputs.py", runner)
        self.assertIn("--root \"$ROOT\" --base \"$BASE\"", runner)
        self.assertIn("C.verify_input_log", checker)
        self.assertNotIn("BASE_REL", runner)
        self.assertNotIn("BASE_REL", checker)
        self.assertIn("BLOODOS_WORKSPACE_ROOT", runner)
        self.assertIn(".bloodos/tmp", runner)
        self.assertNotIn("stage-run", runner)
        self.assertIn("\"$BASE/tools/check_evidence.py\" \"$BASE\" \"$WORK\"", runner)
        self.assertIn("runner work directory must stay under checkout .bloodos", checker)
        for forbidden in ("team-journal" + "-fix", "team-journal" + "-review",
                          "../team-journal" + "/", ".bloodos/work/" + "team-journal"):
            self.assertNotIn(forbidden, runner)
            self.assertNotIn(forbidden, checker)
        self.assertIn('overlay/', "".join(f"{k}\n" for k in specs))

        # Tampered digest, renamed/extra/missing key all fail closed.
        lines = log.read_text().splitlines()
        bad = log.parent / "bad-digest.txt"
        parts = lines[0].split(None, 1)
        bad.write_text("\n".join(["0" * 64 + "  " + parts[1], *lines[1:]]) + "\n")
        with self.assertRaises(C.OverlayError):
            C.verify_input_log(bad, ROOT, BASE)
        bad = log.parent / "bad-key.txt"
        changed = list(lines)
        idx = next(i for i, line in enumerate(changed)
                   if line.endswith("  components/journal/journal.blood"))
        changed[idx] = changed[idx].replace(
            "components/journal/journal.blood", "components/journal/x.blood"
        )
        bad.write_text("\n".join(changed) + "\n")
        with self.assertRaises(C.OverlayError):
            C.verify_input_log(bad, ROOT, BASE)
        bad = log.parent / "missing.txt"
        bad.write_text("\n".join(lines[:-1]) + "\n")
        with self.assertRaises(C.OverlayError):
            C.verify_input_log(bad, ROOT, BASE)
        bad = log.parent / "extra.txt"
        bad.write_text("\n".join([*lines, "0" * 64 + "  overlay/extra.blood"]) + "\n")
        with self.assertRaises(C.OverlayError):
            C.verify_input_log(bad, ROOT, BASE)

        # Clean root still produces matching canonical keys via recorder/verifier.
        clean = self.tmp / "clean-hash-root"
        clean.mkdir()
        copy_clean_root(clean)
        out = self.tmp / "clean-input-sha.txt"
        proc = subprocess.run(
            [sys.executable, "-B", str(BASE / "tools/record_inputs.py"),
             "--root", str(clean), "--base", str(BASE), "--out", str(out)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(C.verify_input_log(out, clean, BASE), len(specs))
        self.assertEqual(out.read_text(), log.read_text())

    def test_public_safe_no_private_or_sibling_references(self):
        forbidden = [
            "/" + "home/",
            "srij" + "an",
            "team-journal" + "-fix",
            "team-journal" + "-review",
            "../team-journal" + "/",
            ".bloodos/work/" + "team-journal",
            "baseline" + "/",
        ]
        text_suffixes = {".py", ".sh", ".blood", ".json", ".md", ".txt"}
        bad = []
        for path in sorted(BASE.rglob("*")):
            if not path.is_file() or path.suffix not in text_suffixes:
                continue
            rel = path.relative_to(BASE).as_posix()
            if "__pycache__" in rel:
                continue
            text = path.read_text(errors="replace")
            for token in forbidden:
                if token in text:
                    bad.append((rel, token))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
