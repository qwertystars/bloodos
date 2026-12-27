#!/usr/bin/env python3
"""Permanent merge regressions for boot/vfs-guest-v1.

Covers the reviewed portable overlay/checker reconciliation invariants:
manifest/provenance separation, staging containment, frozen historical
attempt-20 evidence anchors, checker stack/direct-main accounting, and
withheld reservation/loader geometry. Host-side only; scratch stays under
checkout `.bloodos/work/vfs-guest-v1/` and is removed in cleanup.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "scripts"))
import overlay_common as C  # noqa: E402

ROOT = C.find_checkout_root(BASE)
SCRATCH = ROOT / C.SCRATCH_REL
PY = sys.executable

PUBLIC_VFS_SHA = "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184"
ADAPTED_VFS_SHA = "f53ba1ccc932741399f02bbd08af71d04a9c78a3d83809eb4ec7d42ddd655ed3"
PRIOR_MANIFEST_SHA = "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f"
ANCHORS = {
    "source/vfs.blood": ADAPTED_VFS_SHA,
    "source/guest/vfs.blood": "ca2fa5267104ba3085e4039340097a3e881dab4ed5e1e6023b1183d74665684c",
    "source/guest/main.blood": "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192",
    "source/guest/package.blood": "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}
HISTORICAL_ANCHORS = {
    "source/vfs.blood": "41232917001b65da7b9b5b2f11c17f3e7c2f215ba5a1e93ce96bc89486c8e377",
    "source/guest/vfs.blood": "173dc90d91665565d2e20f60b0b31da33936a42c806fcdf2bbedd512783c4d3d",
    "source/guest/main.blood": "2717b5bdeeff95231737aed94d58b0aeb7a11fcd6c371c7df8a5fbcb36b22906",
    "source/guest/package.blood": "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv, cwd=None, env=None, timeout=120):
    e = dict(os.environ)
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        e.update(env)
    return subprocess.run([str(x) for x in argv], cwd=str(cwd) if cwd else None,
                          env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout, check=False)


def load_module(rel: str, name: str):
    p = BASE / rel
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_clean(dest: Path) -> Path:
    dest.mkdir(parents=True)
    shutil.copy2(ROOT / "PROJECT.md", dest / "PROJECT.md")
    for line in (BASE / "provenance/inputs.sha256").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split(None, 1)
        rel = rel.strip()
        src, dst = ROOT / rel, dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if sha(src) != digest:
            raise AssertionError(f"input pin mismatch before copy: {rel}")
        shutil.copy2(src, dst)
    shutil.copytree(BASE, dest / "boot/vfs-guest-v1", symlinks=False)
    return dest / "boot/vfs-guest-v1"


class MergeRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree_before = {
            p.relative_to(BASE).as_posix(): sha(p)
            for p in sorted(BASE.rglob("*")) if p.is_file()
        }

    @classmethod
    def tearDownClass(cls):
        after = {
            p.relative_to(BASE).as_posix(): sha(p)
            for p in sorted(BASE.rglob("*")) if p.is_file()
        }
        if after != cls.tree_before:
            raise AssertionError("audited overlay tree changed during regression run")

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix=f"merge-{os.getpid()}-", dir=str(SCRATCH)))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_manifest_provenance_and_frozen_anchors(self):
        prov = json.loads((BASE / "PROVENANCE.json").read_text(encoding="utf-8"))
        files = prov["overlay_files"]
        actual = {
            p.relative_to(BASE).as_posix(): sha(p)
            for p in sorted(BASE.rglob("*"))
            if p.is_file() and p.relative_to(BASE).as_posix() in files
        }
        self.assertEqual(files, actual)
        self.assertEqual(prov["evidence"]["prior_attempt_manifest_sha256"],
                         PRIOR_MANIFEST_SHA)
        self.assertEqual(sha(BASE / "evidence/prior-attempt-20/MANIFEST.json"),
                         PRIOR_MANIFEST_SHA)
        # Fixture manifest.
        for line in (BASE / "fixtures/MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            self.assertEqual(sha(BASE / "fixtures" / name.strip()), digest, name)
        # Staging manifest: exact 34-file tree (33 staged + MANIFEST).
        staged = sorted(p.relative_to(BASE / "staging").as_posix()
                        for p in (BASE / "staging").rglob("*") if p.is_file())
        self.assertEqual(len(staged), 34)
        self.assertIn("MANIFEST.sha256", staged)
        self.assertIn("scripts/geometry.py", staged)
        for line in (BASE / "staging/MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            parts = line.split()
            self.assertEqual(sha(BASE / "staging" / parts[1]), parts[0], parts[1])
        # Public VFS pin stays distinct from frozen adapted source anchor.
        self.assertNotEqual(PUBLIC_VFS_SHA, ADAPTED_VFS_SHA)
        for rel, want in ANCHORS.items():
            self.assertEqual(sha(BASE / rel), want, rel)
        common_text = (BASE / "scripts/overlay_common.py").read_text(encoding="utf-8")
        prior_text = (BASE / "scripts/check_prior_evidence.py").read_text(encoding="utf-8")
        self.assertIn("FROZEN_SOURCE_ANCHORS", common_text)
        self.assertIn("HISTORICAL_ATTEMPT20_SOURCE_ANCHORS", common_text)
        self.assertIn("candidate source anchor drift vs reviewed integration", prior_text)
        prov = json.loads((BASE / "PROVENANCE.json").read_text(encoding="utf-8"))
        self.assertEqual(prov["source_parity"]["candidate_source_anchors"], ANCHORS)
        self.assertEqual(prov["source_parity"]["historical_attempt20_source_anchors"],
                         HISTORICAL_ANCHORS)
        self.assertIs(prov["source_parity"]["historical_results_transferred_to_candidate"],
                      False)

    def test_staging_containment_and_hygiene(self):
        common_text = (BASE / "scripts/overlay_common.py").read_text(encoding="utf-8")
        m = re.search(r'SCRATCH_REL = "([^"]+)"', common_text)
        self.assertIsNotNone(m)
        scratch_rel = m.group(1)
        self.assertEqual(scratch_rel, ".bloodos/work/vfs-guest-v1")
        old_lane_token = "team-vfs" + "-integration"
        for p in sorted(BASE.rglob("*")):
            rel = p.relative_to(BASE).as_posix()
            self.assertFalse(p.is_symlink(), f"symlink in overlay: {rel}")
            self.assertNotIn("__pycache__", p.parts, f"pycache in overlay: {rel}")
            self.assertNotIn(p.suffix, (".pyc", ".orig", ".rej"), rel)
            if p.is_file():
                self.assertNotIn(old_lane_token, p.read_text(errors="replace"), rel)
        # Containment refusals in an isolated copy preserve sentinels.
        root = self.tmp / "stage-case"
        overlay = build_clean(root)
        scratch = root / scratch_rel
        scratch.mkdir(parents=True, exist_ok=True)
        sentinel = scratch / "OTHER_LANE_KEEP"
        sentinel.write_text("keep\n", encoding="utf-8")
        p_root = run([PY, "-B", "boot/vfs-guest-v1/scripts/stage.py",
                      "--stage-dir", str(scratch)], cwd=root)
        self.assertNotEqual(p_root.returncode, 0, p_root.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")
        nested = overlay / "staging/fixtures"
        before_nested = {x.name: sha(x) for x in sorted(nested.iterdir()) if x.is_file()}
        p_nested = run([PY, "-B", "boot/vfs-guest-v1/scripts/stage.py",
                        "--stage-dir", str(nested)], cwd=root)
        after_nested = {x.name: sha(x) for x in sorted(nested.iterdir()) if x.is_file()}
        self.assertNotEqual(p_nested.returncode, 0, p_nested.stdout)
        self.assertEqual(before_nested, after_nested)
        accepted = run([PY, "-B", "boot/vfs-guest-v1/scripts/stage.py",
                        "--stage-dir", str(scratch / "accepted-stage")], cwd=root)
        self.assertEqual(accepted.returncode, 0, accepted.stdout)
        old_lane = root / ".bloodos/work" / old_lane_token
        old_lane.mkdir(parents=True, exist_ok=True)
        old_keep = old_lane / "OTHER_LANE_KEEP"
        old_keep.write_text("keep\n", encoding="utf-8")
        self.assertEqual(old_keep.read_text(encoding="utf-8"), "keep\n")

    def test_historical_evidence_frozen_and_modified_guest_rejected(self):
        ev = BASE / "evidence/prior-attempt-20"
        manifest = json.loads((ev / "MANIFEST.json").read_text(encoding="utf-8"))
        results = json.loads((ev / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("status"),
                         "prior-implementation-run-not-independent-reproduction")
        self.assertEqual(manifest.get("labels", {}).get("independent_reproduction"), "pending")
        self.assertEqual(manifest.get("labels", {}).get("publication"), "pending")
        self.assertIs(manifest.get("labels", {}).get("booted_os"), False)
        self.assertEqual(results.get("workspace", {}).get("base"), "0x2008000")
        self.assertEqual(results.get("workspace", {}).get("end"), "0x200f000")
        for rel, digest in manifest.get("files", {}).items():
            self.assertEqual(sha(ev / rel), digest, rel)
        log_inputs = {}
        for line in (ev / "logs/input-sha256.txt").read_text(encoding="utf-8").splitlines():
            if line.strip():
                digest, key = line.split(None, 1)
                log_inputs[key.strip()] = digest
        for rel, want in HISTORICAL_ANCHORS.items():
            self.assertEqual(log_inputs.get(f"<frozen-lane-stage>/{rel}"), want, rel)
        for rel, want in ANCHORS.items():
            self.assertEqual(sha(BASE / rel), want, rel)
        for rel in ("source/vfs.blood", "source/guest/vfs.blood", "source/guest/main.blood"):
            self.assertNotEqual(ANCHORS[rel], HISTORICAL_ANCHORS[rel], rel)
        self.assertEqual(results.get("published_vfs_pin"), PUBLIC_VFS_SHA)
        self.assertEqual(results.get("input_hashes", {}).get("components/vfs/vfs.blood"),
                         PUBLIC_VFS_SHA)
        self.assertNotEqual(results.get("published_vfs_pin"), ADAPTED_VFS_SHA)
        # Modified guest cannot inherit frozen attempt-20 results.
        root = self.tmp / "modified-guest"
        overlay = build_clean(root)
        rel = "source/guest/main.blood"
        for p in (overlay / rel, overlay / "staging/guest/main.blood"):
            p.write_bytes(p.read_bytes() + b"\n// merge regression modified guest\n")
        prov_before = sha(overlay / "PROVENANCE.json")
        p_prior = run([PY, "-B", "boot/vfs-guest-v1/scripts/check_prior_evidence.py"],
                      cwd=root)
        self.assertNotEqual(p_prior.returncode, 0, p_prior.stdout)
        self.assertIn("candidate source anchor drift vs reviewed integration: source/guest/main.blood",
                      p_prior.stdout)
        p_prov = run([PY, "-B", "boot/vfs-guest-v1/scripts/write_provenance.py", "--write"],
                     cwd=root)
        self.assertNotEqual(p_prov.returncode, 0, p_prov.stdout)
        self.assertIn("frozen source anchor drift: source/guest/main.blood", p_prov.stdout)
        self.assertEqual(sha(overlay / "PROVENANCE.json"), prov_before)

    def test_checker_stack_direct_main_and_negative_coverage(self):
        oc = load_module("scripts/overlay_common.py", "merge_overlay_common")
        acct = oc.stack_accounting(7744, 8192)
        self.assertEqual((oc.STACK_USABLE_ENTRY_BYTES, oc.STACK_RSP0_SPAN_BYTES,
                          oc.STACK_ENTRY_TO_RSP0_BYTES), (16360, 16368, 8))
        self.assertEqual(acct["static_entry_footprint_bytes"], 7752)
        self.assertEqual(acct["static_stack_top_footprint_bytes"], 7760)
        self.assertEqual(acct["static_headroom_entry_bytes"], 8608)
        self.assertEqual(acct["runtime_bucket_upper_entry_bytes"], 8184)
        self.assertEqual(acct["runtime_headroom_bytes"], 8176)
        self.assertEqual(acct["explicit_usable_minus_rsp0_bucket_bytes"], 8168)
        self.assertEqual(acct["conservative_headroom_bytes"], 8176)
        tests_text = (BASE / "tests/test_overlay.py").read_text(encoding="utf-8")
        check_ev_text = (BASE / "scripts/check_evidence.py").read_text(encoding="utf-8")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        self.assertIn("test_boot_trampoline_direct_main_vs_entry_stub", tests_text)
        self.assertIn("test_historical_results_cannot_certify_modified_guest", tests_text)
        self.assertIn("test_stack_reconciliation_and_checker_tamper_helpers", tests_text)
        self.assertIn("boot trampoline calls payload entry stub instead of main",
                      check_ev_text)
        self.assertIn("boot trampoline does not call main directly", check_ev_text)
        self.assertIn("conservative_headroom_bytes", check_ev_text)
        self.assertEqual(layout.get("stack", {}).get("fixed_entry_root_overhead_bytes"), 8)
        self.assertEqual(layout.get("stack", {}).get("available_bytes"), 16360)

    def test_reservation_and_loader_geometry_integrated(self):
        vfs_src = (BASE / "source/vfs.blood").read_text(encoding="utf-8")
        main_src = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        backend_src = (BASE / "source/guest/vfs.blood").read_text(encoding="utf-8")
        for name, text in (("vfs", vfs_src), ("guest vfs", backend_src)):
            self.assertIn("ReservationLedger", text, name)
            self.assertIn("validate_with_ledger", text, name)
            self.assertIn("ReservationError", text, name)
        self.assertIn("WORKSPACE_BASE: u64 = 0x02020000u64", main_src)
        self.assertIn("WORKSPACE_END: u64 = 0x02027000u64", main_src)
        self.assertIn("METADATA_WINDOW_START: u64 = 0x02014000u64", main_src)
        self.assertIn("METADATA_WINDOW_END: u64 = 0x02015000u64", main_src)
        self.assertIn("HEADER_BOOTSTRAP: u64 = 0x2005098u64", main_src)
        self.assertIn("HEADER_SLICE_BASE: u64 = 0x02014000u64", main_src)
        self.assertNotIn("WORKSPACE_BASE: u64 = 0x02008000u64", main_src)
        self.assertNotIn("HEADER_BOOTSTRAP: u64 = 0x2005088u64", main_src)
        self.assertTrue((BASE / "scripts/geometry.py").is_file())
        geo_text = (BASE / "scripts/geometry.py").read_text(encoding="utf-8")
        self.assertIn("e_phentsize != 32", geo_text)
        self.assertIn('"metadata_tail_page": [metadata_start, write_end]', geo_text)
        self.assertEqual(layout["workspace"]["base"], "0x2020000")
        self.assertEqual(layout["workspace"]["end"], "0x2027000")
        self.assertEqual(layout["workspace"]["cell_base"], "0x2020100")
        self.assertEqual(layout["workspace"]["slice_header"]["addr"], "0x2020000")
        self.assertEqual(layout["metadata_window"]["start"], "0x2014000")
        self.assertEqual(layout["metadata_window"]["end"], "0x2015000")
        self.assertEqual(layout["metadata_window"]["reserved_by_ledger"], True)
        self.assertEqual(layout["metadata_window"]["statically_reserved_by_v3"], False)
        self.assertEqual(layout["reservation_ledger"]["capacity"], 8)
        self.assertEqual(layout["metadata_controls"][0]["start"], "0x2014000")
        self.assertEqual(layout["metadata_controls"][0]["end"], "0x2015000")
        # Read-only preserved stale documentation example remains the classified
        # root cause; it is not live placement.
        doc_lines = (ROOT / "boot/MEMORY-HANDOFF.md").read_text(encoding="utf-8").splitlines()
        self.assertIn("0x02008000", doc_lines[38])
        # Ordering: reservations before first slice-header write, canary before scenario.
        self.assertLess(main_src.index("phase_workspace()?"),
                        main_src.index("phase_reservations()?"))
        self.assertLess(main_src.index("phase_reservations()?"),
                        main_src.index("write_slice_header(WORKSPACE_HEADER"))
        self.assertLess(main_src.index("fill_canary()"),
                        main_src.index("run_scenario()?"))

if __name__ == "__main__":
    unittest.main()
