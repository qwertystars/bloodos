#!/usr/bin/env python3
"""Lightweight, host-side negative/tamper/staging tests for boot/vfs-guest-v1.

No Blood compiler, build, QEMU, heavy scope, network, Git write, or external scratch.
All mutable scratch is created under checkout `.bloodos/work/vfs-guest-v1/`
and removed in cleanup. These tests assert refusals and parity; they do not claim
runtime/booted-OS success.
"""
from __future__ import annotations

import copy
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
NEG = BASE / "tests" / "negative-fixtures"
PY = sys.executable


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(rel: str, name: str):
    p = BASE / rel
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(argv, cwd=None, env=None, timeout=60):
    e = dict(os.environ)
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        e.update(env)
    return subprocess.run(argv, cwd=str(cwd) if cwd else None, env=e,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout, check=False)


def set_path(obj, path, value):
    cur = obj
    for k in path[:-1]:
        cur = cur[int(k)] if isinstance(cur, list) else cur[k]
    last = int(path[-1]) if isinstance(cur, list) else path[-1]
    cur[last] = value


class OverlayTests(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix=f"test-{os.getpid()}-", dir=str(SCRATCH)))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_public_hygiene_pins_provenance_manifests(self):
        self.assertEqual(C.find_checkout_root(BASE), ROOT)
        allowed_top = {
            "README.md", "STATUS.md", "HANDOFF.md", "PROVENANCE.json", "pins.json",
            "source", "fixtures", "patches", "scripts", "tests", "staging",
            "evidence", "provenance",
        }
        self.assertEqual({p.name for p in BASE.iterdir()}, allowed_top)
        forbidden = [
            "/" + "home/",
            "sri" + "jan",
            ".bloodos/" + "private",
            "team-vfs" + "-runtime",
            "team-vfs" + "-storage",
            "team-vfs" + "-fix",
            ".bloodos/work/" + "team-vfs" + "-runtime",
        ]
        for p in sorted(BASE.rglob("*")):
            rel = p.relative_to(BASE).as_posix()
            self.assertFalse(p.is_symlink(), f"symlink in overlay: {rel}")
            self.assertNotIn("__pycache__", p.parts, f"pycache in overlay: {rel}")
            self.assertNotEqual(p.suffix, ".pyc", f"pyc in overlay: {rel}")
            if p.is_file():
                text = p.read_text(encoding="utf-8", errors="replace")
                for bad in forbidden:
                    self.assertNotIn(bad, text, f"forbidden token {bad!r} in {rel}")
        C.verify_preserved_pins(ROOT)
        C.verify_host_parity(ROOT, BASE)
        self.assertFalse((ROOT / "boot" / "out" / "vfs-guest-v1").exists())
        self.assertFalse((ROOT / "boot" / "expected-sha256sums.vfs-guest-v1").exists())
        for rel in ("scripts/write_provenance.py", "scripts/check_prior_evidence.py",
                    "scripts/gen_fixtures.py", "scripts/make_patch.py",
                    "scripts/gen_negative_fixtures.py", "scripts/static_tests.py",
                    "scripts/stage.py"):
            p = run([PY, "-B", str(BASE / rel), "--check"], cwd=ROOT)
            self.assertEqual(p.returncode, 0, f"{rel}: {p.stdout}")
        for p in sorted((BASE / "scripts").glob("*.py")):
            compile(p.read_text(encoding="utf-8"), str(p), "exec")
        bash = run(["bash", "-n", str(BASE / "scripts" / "run_gated.sh")], cwd=ROOT)
        self.assertEqual(bash.returncode, 0, bash.stdout)

    def test_prior_evidence_sanitized_and_anchored(self):
        p = run([PY, "-B", str(BASE / "scripts" / "check_prior_evidence.py")], cwd=self.tmp)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("prior-run=recorded", p.stdout)
        self.assertIn("independent-reproduction=pending", p.stdout)
        ev = BASE / "evidence" / "prior-attempt-20"
        manifest = json.loads((ev / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"],
                         "prior-implementation-run-not-independent-reproduction")
        self.assertEqual(manifest["labels"]["independent_reproduction"], "pending")
        for rel, digest in manifest["files"].items():
            self.assertEqual(sha(ev / rel), digest, rel)
        for rel, want in {
            "source/vfs.blood": "f53ba1ccc932741399f02bbd08af71d04a9c78a3d83809eb4ec7d42ddd655ed3",
            "source/guest/vfs.blood": "ca2fa5267104ba3085e4039340097a3e881dab4ed5e1e6023b1183d74665684c",
            "source/guest/main.blood": "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192",
            "source/guest/package.blood": "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
        }.items():
            self.assertEqual(sha(BASE / rel), want)
        results = json.loads((ev / "results.json").read_text(encoding="utf-8"))
        # Historical attempt-20 log anchors remain distinct from current candidate.
        log_inputs = {}
        for line in (ev / "logs/input-sha256.txt").read_text(encoding="utf-8").splitlines():
            if line.strip():
                digest, key = line.split(None, 1)
                log_inputs[key.strip()] = digest
        self.assertEqual(log_inputs["<frozen-lane-stage>/source/guest/main.blood"],
                         "2717b5bdeeff95231737aed94d58b0aeb7a11fcd6c371c7df8a5fbcb36b22906")
        self.assertNotEqual(log_inputs["<frozen-lane-stage>/source/guest/main.blood"],
                            sha(BASE / "source/guest/main.blood"))
        self.assertEqual(results.get("workspace", {}).get("base"), "0x2008000")

    def test_clean_staging_parity_and_tamper_refusal(self):
        stage = self.tmp / "stage-clean"
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(stage)], cwd=self.tmp)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("files=33", p.stdout)
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(stage), "--check"], cwd=self.tmp)
        self.assertEqual(p.returncode, 0, p.stdout)
        # Staged source parity: overlay mirrors, guest sources, published owners.
        for rel in ("source/vfs.blood", "source/guest/main.blood",
                    "source/guest/vfs.blood", "source/guest/package.blood",
                    "fixtures/layout.json", "fixtures/workspace-cases.json",
                    "fixtures/failure-paths.json", "patches/vfs-inplace.patch",
                    "scripts/geometry.py"):
            self.assertEqual((stage / rel).read_bytes(), (BASE / rel).read_bytes(), rel)
        for owner, staged in (
            ("components/vfs/vfs_tests.blood", stage / "source/host/vfs_tests.blood"),
            ("components/vfs/package.blood", stage / "source/host/package.blood"),
            ("components/vfs/blood-lint.json", stage / "source/host/blood-lint.json"),
            ("components/vfs/demo.blood", stage / "source/host/demo.blood"),
            ("toolchain/boot_emit/main.blood", stage / "emit/main.blood"),
            ("toolchain/boot_emit/package.blood", stage / "emit/package.blood"),
        ):
            self.assertEqual(staged.read_bytes(), (ROOT / owner).read_bytes(), owner)
        # Tamper: staged guest source drift rejected.
        m = stage / "guest/main.blood"
        m.write_bytes(m.read_bytes() + b"\n")
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(stage), "--check"], cwd=self.tmp)
        self.assertNotEqual(p.returncode, 0)
        # Tamper: extra file rejected.
        run([PY, "-B", str(BASE / "scripts" / "stage.py"),
             "--stage-dir", str(stage)], cwd=self.tmp)
        (stage / "extra.txt").write_text("extra\n")
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(stage), "--check"], cwd=self.tmp)
        self.assertNotEqual(p.returncode, 0)
        # Tamper: symlink rejected.
        (stage / "extra.txt").unlink()
        (stage / "source/link").symlink_to(stage / "source/vfs.blood")
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(stage), "--check"], cwd=self.tmp)
        self.assertNotEqual(p.returncode, 0)
        # Refusals: private path, outside path, symlinked destination.
        for bad in (".bloodos/" + "private/vfs-stage", "boot/vfs-guest-v1/scripts/out",
                    "boot/vfs-guest-v1/../outside"):
            p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                     "--stage-dir", bad], cwd=ROOT)
            self.assertNotEqual(p.returncode, 0, bad)
        self.assertFalse((ROOT / ".bloodos" / "private" / "vfs-stage").exists())
        real = self.tmp / "real-stage"
        real.mkdir()
        link = self.tmp / "link-stage"
        link.symlink_to(real)
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(link)], cwd=self.tmp)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse((real / "MANIFEST.sha256").exists())
        # Tracked staging tree check from unrelated cwd.
        p = run([PY, "-B", str(BASE / "scripts" / "stage.py"),
                 "--stage-dir", str(BASE / "staging"), "--check"], cwd=self.tmp)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_warm_only_refusal_readonly(self):
        def fail_closed(text):
            self.assertIn("check_warm_cache: FAIL:", text)
            self.assertTrue(any(msg in text for msg in (
                "missing pinned toolchain directory",
                "missing pinned input:",
                "missing verified warm freestanding cache",
                "invalid BLOODOS")), text)
        real = run([PY, "-B", str(BASE / "scripts" / "check_warm_cache.py")], cwd=self.tmp)
        self.assertIn(real.returncode, (0, 2), real.stdout)
        if real.returncode == 0:
            self.assertIn("check_warm_cache: PASS", real.stdout)
        else:
            fail_closed(real.stdout)
        warm_ready = real.returncode == 0
        self.assertNotIn(str(ROOT), real.stdout)
        self.assertNotIn("/" + "home/", real.stdout)
        # Missing patched cache: fails closed before write/staging, no path created.
        missing = self.tmp / "missing-cache"
        p = run([PY, "-B", str(BASE / "scripts" / "check_warm_cache.py")], cwd=self.tmp,
                env={"BLOODOS_PATCHED_TOOLCHAIN": str(missing)})
        self.assertEqual(p.returncode, 2, p.stdout)
        if warm_ready:
            self.assertIn("missing verified warm freestanding cache", p.stdout)
        else:
            fail_closed(p.stdout)
        self.assertFalse(missing.exists())
        self.assertNotIn(str(ROOT), p.stdout)
        # Invalid/missing toolchain inputs fail closed path-safely.
        fake_tool = self.tmp / "fake-tool"
        fake_tool.mkdir()
        p = run([PY, "-B", str(BASE / "scripts" / "check_warm_cache.py")], cwd=self.tmp,
                env={"BLOODOS_TOOLCHAIN": str(fake_tool)})
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("missing pinned input", p.stdout)
        self.assertEqual(list(fake_tool.iterdir()), [])
        # Fake/corrupt cache is refused and not mutated.
        pinned = (BASE / "scripts" / "check_warm_cache.py").read_text(encoding="utf-8")
        def const(name):
            m = re.search(rf'^{name} = "([0-9a-f]{{64}})"$', pinned, re.M)
            self.assertIsNotNone(m, name)
            return m.group(1)
        key = f"{const('PINNED_PATCH_SHA')[:16]}-{const('PINNED_TARBALL_SHA')[:16]}"
        warm = self.tmp / "fake-warm"
        cand = warm / key
        (cand / "std-store").mkdir(parents=True)
        (cand / "blood").write_text("not a compiler\n")
        (cand / "std-store" / "sysroot.k2").write_text("not a store\n")
        (cand / "stamp").write_text(
            f"patch_sha256={const('PINNED_PATCH_SHA')}\n"
            f"source_tarball_sha256={const('PINNED_TARBALL_SHA')}\n"
            f"seed_archive_sha256={const('PINNED_SEED_ARCHIVE_SHA')}\n"
            f"seed_compiler_sha256={const('PINNED_SEED_COMPILER_SHA')}\n"
            f"compiler_sha256={const('PINNED_COMPILER_SHA')}\n"
            f"std_store_sysroot_sha256={const('PINNED_STD_STORE_SHA')}\n")
        before = {p.name: sha(p) for p in cand.rglob("*") if p.is_file()}
        p = run([PY, "-B", str(BASE / "scripts" / "check_warm_cache.py")], cwd=self.tmp,
                env={"BLOODOS_PATCHED_TOOLCHAIN": str(warm)})
        self.assertEqual(p.returncode, 2, p.stdout)
        if warm_ready:
            self.assertIn("missing verified warm freestanding cache", p.stdout)
        else:
            fail_closed(p.stdout)
        after = {p.name: sha(p) for p in cand.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        # Symlinked cache/out-base path rejected path-safely.
        link = self.tmp / "link-warm"
        link.symlink_to(warm)
        p = run([PY, "-B", str(BASE / "scripts" / "check_warm_cache.py")], cwd=self.tmp,
                env={"BLOODOS_PATCHED_TOOLCHAIN": str(link)})
        self.assertEqual(p.returncode, 2, p.stdout)
        # Unit-level validator: real warm cache passes, fake/symlink fail, no writes.
        mod = load_module("scripts/check_warm_cache.py", "ce_warm")
        real_cache = ROOT / ".bloodos" / "toolchains" / "bloodos-toolchain" / \
            "freestanding-toolchain" / key
        if real_cache.is_dir():
            self.assertEqual(mod.validate_cache_dir(real_cache), warm_ready)
        self.assertFalse(mod.validate_cache_dir(cand))
        self.assertFalse(mod.validate_cache_dir(link))
        self.assertFalse(mod.validate_cache_dir(self.tmp / "absent"))

    def test_layout_copy_bitmap_guard_negative_fixtures(self):
        ce = load_module("scripts/check_evidence.py", "ce_layout")
        geom = load_module("scripts/geometry.py", "geom_layout")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        actual = ce.derive_actual_v3(ROOT)
        guest = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        ce.validate_layout(layout, actual, guest)  # positive control
        # Derived per-image geometry invariants: pinned v3 and candidate source.
        self.assertEqual((actual["elf_low"], actual["elf_high"]),
                         (0x00100000, 0x02014000))
        self.assertEqual(actual["metadata_window"], [0x02014000, 0x02015000])
        self.assertEqual(actual["metadata_window_statically_reserved"], False)
        self.assertTrue(any(lo <= 0x02014000 and 0x02015000 <= hi
                            for lo, hi in actual["metadata_window_mapped_present"]))
        gconsts = geom.parse_guest_source_constants(guest)
        self.assertEqual((gconsts["WORKSPACE_BASE"], gconsts["WORKSPACE_END"]),
                         (0x02020000, 0x02027000))
        self.assertEqual((gconsts["METADATA_WINDOW_START"],
                          gconsts["METADATA_WINDOW_END"]),
                         (0x02014000, 0x02015000))
        v3_bytes = (ROOT / "boot/out/v3/boot-image.elf").read_bytes()
        res = geom.validate_image_layout(v3_bytes, gconsts, kernel_filename_len=64)
        self.assertTrue(res["ok"], res["problems"])
        # Filename boundary: <=4089 stays one page; 4090 spills to two pages.
        for flen in (1, 100, 4088, 4089):
            d = geom.derive_qemu(v3_bytes, kernel_filename_len=flen)
            self.assertEqual(d["metadata_tail_page"], [0x02014000, 0x02015000])
            self.assertEqual(d["content_end"], 0x02014000 + flen + 7)
        d = geom.derive_qemu(v3_bytes, kernel_filename_len=4090)
        self.assertEqual(d["metadata_tail_page"], [0x02014000, 0x02016000])
        # Historical stale/fixed workspace contrasts against actual metadata.
        meta = (0x02014000, 0x02015000)
        self.assertFalse(geom.overlaps((0x02008000, 0x0200F000), meta))
        self.assertTrue(geom.overlaps((0x02014000, 0x0201B000), meta))
        self.assertFalse(geom.overlaps((0x02020000, 0x02027000), meta))
        spec = json.loads((NEG / "layout-mutations.json").read_text(encoding="utf-8"))
        manifest = {}
        for line in (NEG / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            if line.strip():
                d, n = line.split(None, 1)
                manifest[n.strip()] = d
        for name in ("layout-mutations.json", "disassembly-mutations.json"):
            self.assertEqual(manifest.get(name), sha(NEG / name))
        for m in spec["mutations"]:
            lay = copy.deepcopy(layout)
            act = copy.deepcopy(actual)
            g = guest
            for dotted, val in m.get("set", {}).items():
                set_path(lay, dotted.split("."), val)
            op = m.get("mutate")
            if op == "append_reserved_on_workspace":
                a, b = m["range"]
                lay["reserved_controls"].append(
                    {"start": a, "end": b, "note": "injected negative reserved"})
                act["reserved_ranges"].append(
                    (int(a, 16), int(b, 16)))
            elif op == "append_guard_on_workspace":
                a, b = m["range"]
                lay["guard_pages"].append(
                    {"start": a, "end": b, "note": "injected negative guard"})
                act["guard_pages"].append((int(a, 16), int(b, 16)))
            elif op == "guest_constant_replace":
                self.assertIn("WORKSPACE_BASE: u64 = 0x02020000u64", g)
                g = g.replace("WORKSPACE_BASE: u64 = 0x02020000u64",
                              "WORKSPACE_BASE: u64 = 0x02021000u64", 1)
            elif op == "guest_metadata_constant_replace":
                self.assertIn("METADATA_WINDOW_END: u64 = 0x02015000u64", g)
                g = g.replace("METADATA_WINDOW_END: u64 = 0x02015000u64",
                              "METADATA_WINDOW_END: u64 = 0x02016000u64", 1)
            elif op == "guest_remove_reservation_phase":
                self.assertIn("phase_reservations()?", g)
                g = g.replace("    phase_reservations()?\n", "", 1)
            elif op == "guest_slice_header_callsite_replace":
                g = g.replace("write_slice_header(WORKSPACE_HEADER, CELL_BASE, 1u64)",
                              "write_slice_header(0x2006000, CELL_BASE, 1u64)", 1)
            elif op == "guest_remove_cells_decl":
                g = g.replace("let cells: [vfs.Vfs]", "let cells: [u8]", 1)
            elif op == "guest_remove_control_entry":
                self.assertIn("start: 0x00100000u64", g)
                g = g.replace("start: 0x00100000u64", "start: 0x00990000u64", 1)
            elif op == "guard_pages_drift":
                lay["guard_pages"][0]["start"] = "0x1ff0000"
            try:
                ce.validate_layout(lay, act, g)
            except AssertionError as exc:
                if m.get("expected_error"):
                    self.assertIn(m["expected_error"], str(exc), m["id"])
            else:
                self.fail(f"layout mutation was not rejected: {m['id']}")

        # Disassembly/copy-loop negative mutations.
        dis = json.loads((BASE / "evidence/prior-attempt-20/disassembly.json").read_text(encoding="utf-8"))
        ce.validate_disassembly(dis, layout, dis["payload_sha256"])  # positive control
        dspec = json.loads((NEG / "disassembly-mutations.json").read_text(encoding="utf-8"))
        for m in dspec["mutations"]:
            d = copy.deepcopy(dis)
            op = m["op"]
            if op == "set":
                set_path(d, m["path"], m["value"])
            elif op == "append_copy_loop":
                d["copy_loops"].append({
                    "function": sorted(d["frames"])[0], "reachable": True,
                    "at": "0x0", "count": max(1, m["bytes"] // 8),
                    "bytes": m["bytes"], "kind": "constant_loop"})
                d["max_reachable_copy_loop_bytes"] = max(
                    [c["bytes"] for c in d["copy_loops"] if c["reachable"]] or [0])
                d["max_all_copy_loop_bytes"] = max(
                    [c["bytes"] for c in d["copy_loops"]] or [0])
            elif op == "bump_frame":
                fn = m["function"]
                delta = m["delta"]
                d["frames"][fn] += delta
                d["reachable_frames"][fn] += delta
                d["frame_details"][fn]["frame_bytes"] += delta
                d["max_frame_bytes"] = max(d["frames"].values())
                d["max_reachable_frame_bytes"] = max(d["reachable_frames"].values())
                if fn in d["reachable_stack_path"]:
                    d["reachable_stack_path_frames"] = [
                        d["frames"][x] for x in d["reachable_stack_path"]]
                    d["reachable_stack_sum_upper_bound_bytes"] = (
                        sum(d["reachable_stack_path_frames"])
                        + d["estimated_call_overhead_bytes"])
            else:
                self.fail(f"unknown mutation op {op}")
            try:
                ce.validate_disassembly(d, layout, d["payload_sha256"])
            except AssertionError as exc:
                if m.get("expected_error"):
                    self.assertIn(m["expected_error"], str(exc), m["id"])
            else:
                self.fail(f"disassembly mutation was not rejected: {m['id']}")

        # Inspection negative fixtures: build a synthetic new-geometry inspection
        # document (not historical attempt-20 evidence) and mutate it.
        def make_inspection():
            upper = dis["reachable_stack_sum_upper_bound_bytes"]
            acct = C.stack_accounting(upper, 8192)
            return {
                "schema": 1,
                "pass": True,
                "payload_sha256": sha(BASE / "evidence/prior-attempt-20/disassembly.json")[:64],
                "image_sha256": "a" * 64,
                "disassembly_sha256": "b" * 64,
                "decoded_syscall_instructions": 0,
                "generated_copies": {
                    "reachable_copy_loops": [
                        {k: c[k] for k in ("function", "at", "count", "bytes", "kind")}
                        for c in dis["copy_loops"] if c["reachable"]],
                    "max_reachable_copy_loop_bytes": dis["max_reachable_copy_loop_bytes"],
                    "whole_vfs_scale_reachable": [],
                },
                "slice_and_header": {
                    "workspace_header": "0x2020000",
                    "cell_base": "0x2020100",
                    "header_write_sites": [{"at": "0x0", "asm": "mov"}],
                    "cell_base_ref_sites": [{"at": "0x1", "asm": "mov"}],
                    "bitmap_base_refs": [],
                    "handoff_refs": [],
                    "metadata_window_refs": [],
                    "workspace_end_refs": [],
                    "direct_bitmap_writes": 0,
                    "source_write_slice_header_literal": True,
                },
                "workspace_reservations": {
                    "workspace": ["0x2020000", "0x2027000"],
                    "header": ["0x2020000", "0x2020010"],
                    "v3_reserved_ranges": [[hex(a), hex(b)] for a, b in actual["reserved_ranges"]],
                    "guest_reserved_ranges": [[hex(a), hex(b)] for a, b in actual["reserved_ranges"]],
                    "v3_absent_ground_guards": [[hex(a), hex(b)] for a, b in actual["guard_pages"]],
                    "guest_absent_ground_guards": [[hex(a), hex(b)] for a, b in actual["guard_pages"]],
                    "metadata_window": ["0x2014000", "0x2015000"],
                    "metadata_tail_page": ["0x2014000", "0x2015000"],
                    "metadata_geometry": {
                        "source": "synthetic test fixture",
                        "guest_elf_low": "0x100000",
                        "guest_elf_high": "0x2014000",
                        "v3_elf_low": "0x100000",
                        "v3_elf_high": "0x2014000",
                        "qemu_kernel_filename_len": 64,
                        "guest_metadata_tail": ["0x2014000", "0x2015000"],
                        "v3_metadata_tail_page": ["0x2014000", "0x2015000"],
                    },
                    "metadata_window_statically_reserved": False,
                    "workspace_overlaps_reserved": False,
                    "workspace_overlaps_guards": False,
                    "workspace_overlaps_metadata_window": False,
                    "guest_controls_equal_actual": True,
                    "reservation_ledger": {
                        "capacity": 8,
                        "collision_error": "Overlap",
                        "rollback_error": "RollbackMismatch",
                        "workspace_collision_error": "OverlapsReserved",
                    },
                },
                "stack": {
                    "function_count": dis["function_count"],
                    "reachable_function_count": dis["reachable_function_count"],
                    "max_frame_bytes": dis["max_frame_bytes"],
                    "max_reachable_frame_bytes": dis["max_reachable_frame_bytes"],
                    "max_outgoing_stack_bytes": dis["max_outgoing_stack_bytes"],
                    "reachable_stack_sum_upper_bound_bytes": upper,
                    "static_entry_footprint_bytes": acct["static_entry_footprint_bytes"],
                    "static_stack_top_footprint_bytes": acct["static_stack_top_footprint_bytes"],
                    "reachable_stack_path": dis["reachable_stack_path"],
                    "reachable_stack_path_frames": dis["reachable_stack_path_frames"],
                    "estimated_call_overhead_bytes": dis["estimated_call_overhead_bytes"],
                    "v3_stack_usable_entry_bytes": 16360,
                    "v3_stack_rsp0_span_bytes": 16368,
                    "v3_stack_available_bytes": 16360,
                    "entry_to_rsp0_bytes": 8,
                    "static_headroom_bytes": acct["static_headroom_entry_bytes"],
                    "static_headroom_entry_bytes": acct["static_headroom_entry_bytes"],
                    "static_headroom_rsp0_bytes": acct["static_headroom_rsp0_bytes"],
                    "conservative_headroom_bytes": acct["conservative_headroom_bytes"],
                    "runtime_bucket_uncertainty_bytes": 512,
                    "runtime_budget_bucket_upper_rsp0_bytes": 8192,
                    "runtime_budget_bucket_upper_entry_bytes": 8184,
                    "explicit_usable_minus_rsp0_bucket_bytes": 8168,
                    "runtime_budget_headroom_bytes": 8176,
                    "frames_ge_256": [],
                },
            }
        insp = make_inspection()
        payload_sha = insp["payload_sha256"]
        image_sha = insp["image_sha256"]
        dis_sha = insp["disassembly_sha256"]
        ce.validate_inspection(insp, layout, actual, payload_sha, image_sha, dis_sha)
        ce.validate_inspection_output(
            insp, image_sha, payload_sha, dis_sha,
            {"workspace": [0x2020000, 0x2027000],
             "header": [0x2020000, 0x2020010],
             "metadata_tail": [0x2014000, 0x2015000],
             "metadata_tail_page": [0x2014000, 0x2015000],
             "handoff_ranges": actual["reserved_ranges"],
             "elf_low": 0x100000, "elf_high": 0x2014000,
             "qemu_kernel_filename_len": 64})
        for mutate_rel, err in (
            (lambda x: x["slice_and_header"].__setitem__("direct_bitmap_writes", 1),
             "direct bitmap writes"),
            (lambda x: x["workspace_reservations"].__setitem__("workspace_overlaps_guards", True),
             "workspace overlaps v3 absent guard"),
            (lambda x: x["workspace_reservations"].__setitem__(
                "workspace_overlaps_metadata_window", True),
             "workspace overlaps actual QEMU multiboot metadata window"),
            (lambda x: x["generated_copies"].__setitem__(
                "whole_vfs_scale_reachable", [{"bytes": 17856}]), "whole-Vfs"),
            (lambda x: x["stack"].__setitem__("static_headroom_bytes", 0), "headroom"),
            (lambda x: x["workspace_reservations"].__setitem__(
                "metadata_window", ["0x2014000", "0x2016000"]),
             "inspection metadata window drift"),
        ):
            bad = copy.deepcopy(insp)
            mutate_rel(bad)
            with self.assertRaises(AssertionError) as ctx:
                ce.validate_inspection(bad, layout, actual, payload_sha,
                                       image_sha, dis_sha)
            self.assertIn(err, str(ctx.exception))
        # Historical attempt-20 inspection has old workspace and must NOT be
        # accepted as current candidate geometry evidence.
        prior_insp = json.loads((BASE / "evidence/prior-attempt-20/inspection-before-qemu.json").read_text(encoding="utf-8"))
        with self.assertRaises(AssertionError):
            ce.validate_inspection(
                prior_insp, layout, actual, prior_insp["payload_sha256"],
                prior_insp["image_sha256"], prior_insp["disassembly_sha256"])

    def test_portable_containment_provenance_warm_invariants(self):
        # D2/D3: warm-only preflight has no sibling fallback; validated CLANG_BIN
        # is emitted and propagated by the gated runner.
        warm = (BASE / "scripts/check_warm_cache.py").read_text(encoding="utf-8")
        runner = (BASE / "scripts/run_gated.sh").read_text(encoding="utf-8")
        self.assertNotIn("bloodos-research", warm)
        self.assertNotIn(".bloodos/work/", warm)
        self.assertIn("CLANG_BIN=", warm)
        self.assertIn('CLANG_BIN="$(printf', runner)
        self.assertIn('export PATH="$CLANG_BIN:$PATH"', runner)
        self.assertNotIn("bloodos-toolchain/temp-deps", runner)
        self.assertIn('[ -d "$CLANG_BIN" ]', runner)
        # D4: frozen prior manifest digest and public/adapted pin separation.
        public_sha = "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184"
        adapted_sha = "41232917001b65da7b9b5b2f11c17f3e7c2f215ba5a1e93ce96bc89486c8e377"
        manifest_sha = "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f"
        cp = (BASE / "scripts/check_prior_evidence.py").read_text(encoding="utf-8")
        self.assertIn(f'EXPECTED_PRIOR_MANIFEST_SHA = "{manifest_sha}"', cp)
        self.assertIn(f'PUBLIC_VFS_SHA = "{public_sha}"', cp)
        ev = BASE / "evidence/prior-attempt-20"
        self.assertEqual(sha(ev / "MANIFEST.json"), manifest_sha)
        results = json.loads((ev / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(results["published_vfs_pin"], public_sha)
        self.assertEqual(results["input_hashes"]["components/vfs/vfs.blood"], public_sha)
        self.assertEqual(results["input_hashes"]["<frozen-lane-stage>/source/vfs.blood"],
                         adapted_sha)
        # D5: exact overlay staging or scratch subdirectory only (no destructive call).
        st = load_module("scripts/stage.py", "stage_dest_guard")
        with self.assertRaises(C.OverlayError):
            st.resolve_stage_dir(str(SCRATCH))
        with self.assertRaises(C.OverlayError):
            st.resolve_stage_dir(str(BASE / "staging" / "fixtures"))
        self.assertEqual(st.resolve_stage_dir(str(self.tmp / "stage-ok")),
                         self.tmp / "stage-ok")
        # D6: isolated scratch path; no historical lane path retained.
        self.assertEqual(C.SCRATCH_REL, ".bloodos/work/vfs-guest-v1")
        old_lane_token = "team-vfs" + "-integration"
        for p in sorted(BASE.rglob("*")):
            if p.is_file():
                self.assertNotIn(old_lane_token, p.read_text(errors="replace"),
                                 p.relative_to(BASE).as_posix())

    def test_boot_trampoline_direct_main_vs_entry_stub(self):
        import struct
        ce = load_module("scripts/check_evidence.py", "ce_tramp")
        def tramp(target):
            return (bytes.fromhex("fcdbe3") + b"\x48\xbc"
                    + struct.pack("<Q", 0x2004FF0) + b"\x48\xb8"
                    + struct.pack("<Q", target) + b"\xff\xd0")
        layout = {"stack": {"rsp0": "0x02004ff0"}}
        dis = {"main": "0x415570", "entry": "0x403000"}
        rsp0, target = ce.parse_trampoline_bytes(tramp(0x415570))
        self.assertEqual((rsp0, target), (0x2004FF0, 0x415570))
        got = ce.validate_boot_trampoline(rsp0, target, layout, dis)
        self.assertTrue(got["calls_main_directly"])
        self.assertTrue(got["payload_entry_stub_bypassed"])
        rsp0e, targete = ce.parse_trampoline_bytes(tramp(0x403000))
        with self.assertRaises(AssertionError) as ctx:
            ce.validate_boot_trampoline(rsp0e, targete, layout, dis)
        self.assertIn("does not call main directly", str(ctx.exception))
        # The bypassed entry stub's alignment gap + call must not be charged.
        acct = ce.C.stack_accounting(7744, 8192)
        self.assertEqual(acct["static_entry_footprint_bytes"], 7744 + 8)
        self.assertEqual(acct["static_stack_top_footprint_bytes"], 7744 + 16)
        self.assertNotEqual(acct["static_entry_footprint_bytes"], 7744 + 24)
        self.assertNotEqual(acct["static_stack_top_footprint_bytes"], 7744 + 32)

    def test_negative_layout_and_evidence_tamper(self):
        # Tracked provenance tamper is rejected in a copied lockfile scenario without writes.
        ce = load_module("scripts/check_evidence.py", "ce_neg")
        # A malformed layout without workspace keys must fail closed.
        with self.assertRaises((AssertionError, KeyError, TypeError)):
            ce.validate_layout({}, {"reserved_ranges": [], "guard_pages": [],
                                    "stack": {}}, "")
        # Guest sources with direct bitmap/header alias tokens or nested cells are rejected.
        guest = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        self.assertNotIn("BITMAP_VADDR", guest)
        self.assertNotIn("HANDOFF_SLICE_HEADER", guest)
        self.assertNotIn("GuestCell", guest)
        self.assertIn("write_slice_header(WORKSPACE_HEADER, CELL_BASE, 1u64)", guest)
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        actual = ce.derive_actual_v3(ROOT)
        bad_guest = guest.replace("write_slice_header(WORKSPACE_HEADER, CELL_BASE, 1u64)",
                                  "write_slice_header(0x2006000, CELL_BASE, 1u64)", 1)
        with self.assertRaises(AssertionError):
            ce.validate_layout(layout, actual, bad_guest)
        bad_guest2 = guest.replace("let cells: [vfs.Vfs]", "let cells: [u8]", 1)
        with self.assertRaises(AssertionError):
            ce.validate_layout(layout, actual, bad_guest2)


    def test_stack_reconciliation_and_checker_tamper_helpers(self):
        ce = load_module("scripts/check_evidence.py", "ce_helpers")
        acct = ce.C.stack_accounting(7744, 8192)
        self.assertEqual(acct["usable_entry_bytes"], 16360)
        self.assertEqual(acct["rsp0_span_bytes"], 16368)
        self.assertEqual(acct["entry_to_rsp0_bytes"], 8)
        self.assertEqual(acct["static_entry_footprint_bytes"], 7752)
        self.assertEqual(acct["static_stack_top_footprint_bytes"], 7760)
        self.assertEqual(acct["static_headroom_entry_bytes"], 8608)
        self.assertEqual(acct["static_headroom_rsp0_bytes"], 8608)
        self.assertEqual(acct["reported_prior_static_headroom_bytes"], 8624)
        self.assertEqual(acct["reported_prior_static_headroom_error_bytes"], 16)
        self.assertEqual(acct["checker_patch_claimed_static_headroom_bytes"], 8592)
        self.assertEqual(acct["checker_patch_static_headroom_error_bytes"], -16)
        self.assertEqual(acct["conservative_headroom_bytes"], 8176)
        self.assertEqual(acct["explicit_usable_minus_rsp0_bucket_bytes"],
                         16360 - 8192)
        self.assertEqual(acct["explicit_usable_minus_rsp0_bucket_bytes"], 8168)
        self.assertEqual(acct["runtime_bucket_upper_entry_bytes"], 8192 - 8)
        self.assertEqual(acct["runtime_bucket_upper_entry_bytes"], 8184)
        self.assertEqual(acct["runtime_headroom_bytes"], 8176)
        self.assertEqual(acct["runtime_headroom_rsp0_bytes"], 16368 - 8192)
        self.assertEqual(acct["runtime_headroom_bytes"],
                         16360 - (8192 - 8))
        self.assertTrue(acct["static_bucket_contains_footprint"])
        self.assertTrue(acct["raw_bound_numerically_inside_bucket"])

        pre = "\n".join(f"{k}=PASS" for k in ce.PRE_FINAL_STAGES) + "\n"
        self.assertEqual(ce.parse_stage_markers(pre, pre_final=True)["qemu"], "PASS")
        with self.assertRaises(AssertionError):
            ce.parse_stage_markers(pre, pre_final=False)
        full = pre + "check_evidence=PASS\n"
        self.assertEqual(ce.parse_stage_markers(full)["check_evidence"], "PASS")
        miss = pre + "check_evidence=FAIL\n"
        with self.assertRaises(AssertionError):
            ce.parse_stage_markers(miss)

        with self.assertRaises(AssertionError):
            ce.validate_wx_log("emitted_wx_static_ok: FAIL\n")
        ce.validate_wx_log(ce.WX_SUCCESS_LINE + "\n")
        with self.assertRaises(AssertionError):
            ce.validate_host_test_log(
                "ok listed=0 picked=10 executed=10 passed=0 failed=10 skipped=0 refused=0\n")
        ce.validate_host_test_log(ce.HOST_TEST_SUCCESS_LINE + "\n")

        d = json.loads((BASE / "evidence/prior-attempt-20/disassembly.json").read_text(encoding="utf-8"))
        forged = copy.deepcopy(d)
        forged["max_reachable_copy_loop_bytes"] = 0
        forged["copy_loops"] = []
        with self.assertRaises(AssertionError):
            ce.validate_disassembly_recomputed(forged, d)
        ce.validate_disassembly_recomputed(copy.deepcopy(d), d)

        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        actual = ce.derive_actual_v3(ROOT)
        with self.assertRaises(AssertionError):
            ce.validate_qemu_stack(65, layout, actual, d)

        insp = json.loads((BASE / "evidence/prior-attempt-20/inspection-before-qemu.json").read_text(encoding="utf-8"))
        wrong = copy.deepcopy(insp)
        wrong["generated_copies"]["max_reachable_copy_loop_bytes"] = 0
        with self.assertRaises(AssertionError):
            ce.validate_inspection(
                insp, layout, actual, insp["payload_sha256"],
                insp["image_sha256"], insp["disassembly_sha256"], expected=wrong)
        for rel, want in ce.C.FROZEN_SOURCE_ANCHORS.items():
            self.assertEqual(sha(BASE / rel), want, rel)

    def test_historical_results_cannot_certify_modified_guest(self):
        # Frozen attempt-20 results are source-anchored: a modified guest must
        # not inherit the historical PASS, and provenance regeneration must fail
        # closed instead of re-blessing it.
        root = self.tmp / "historical-guest-root"
        dst = root / "boot" / "vfs-guest-v1"
        shutil.copytree(BASE, dst)
        shutil.copy2(ROOT / "PROJECT.md", root / "PROJECT.md")
        for line in (dst / "provenance/inputs.sha256").read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            _digest, rel = line.split(None, 1)
            rel = rel.strip()
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, target)
        # Positive control: unmodified copy accepts the frozen prior results.
        p = run([PY, "-B", str(dst / "scripts/check_prior_evidence.py")], cwd=self.tmp)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("prior-run=recorded", p.stdout)
        guest = dst / "source/guest/main.blood"
        original = guest.read_bytes()
        guest.write_bytes(original + b"\n// modified guest must not inherit prior PASS\n")
        p = run([PY, "-B", str(dst / "scripts/check_prior_evidence.py")], cwd=self.tmp)
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("candidate source anchor drift vs reviewed integration: source/guest/main.blood",
                      p.stdout)
        before_prov = sha(dst / "PROVENANCE.json")
        p = run([PY, "-B", str(dst / "scripts/write_provenance.py"), "--write"], cwd=self.tmp)
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("frozen source anchor drift: source/guest/main.blood", p.stdout)
        self.assertEqual(sha(dst / "PROVENANCE.json"), before_prov)
        self.assertEqual(sha(BASE / "source/guest/main.blood"),
                         "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192")
        self.assertNotEqual(sha(guest), sha(BASE / "source/guest/main.blood"))

if __name__ == "__main__":
    unittest.main()
