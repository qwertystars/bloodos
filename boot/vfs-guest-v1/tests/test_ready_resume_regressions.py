#!/usr/bin/env python3
"""Independent ready-review regressions for boot/vfs-guest-v1.

Covers shifted-ELF paddr/vaddr mismatch, tampered guest handoff/PT_STACK,
non-regular staging entries, runtime stack status acceptance below worst-case
bucket, private-cache symlink components, frozen historical-evidence write
protection, and runner refusal using inert fixtures. No compiler/build/QEMU/
heavy scope/Git/external scratch.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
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
V3_IMAGE = ROOT / "boot/out/v3/boot-image.elf"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, BASE / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(argv, cwd=None, env=None, replace_env=False):
    e = {} if replace_env else dict(os.environ)
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        e.update(env)
    return subprocess.run([str(x) for x in argv], cwd=str(cwd) if cwd else None,
                          env=e, capture_output=True, text=True, timeout=120,
                          check=False)


def build_clean_root(dest: Path) -> Path:
    dest.mkdir(parents=True)
    shutil.copy2(ROOT / "PROJECT.md", dest / "PROJECT.md")
    for line in (BASE / "provenance/inputs.sha256").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split(None, 1)
        rel = rel.strip()
        src, target = ROOT / rel, dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if sha(src) != digest:
            raise AssertionError(f"input pin mismatch before copy: {rel}")
        shutil.copy2(src, target)
    shutil.copytree(BASE, dest / "boot/vfs-guest-v1", symlinks=False)
    return dest / "boot/vfs-guest-v1"


def add_pt_load(image: bytes, paddr: int, filesz: int = 0x100) -> bytes:
    data = bytearray(image)
    phoff = struct.unpack_from("<I", data, 28)[0]
    phent, phnum = struct.unpack_from("<HH", data, 42)
    assert phent == 32 and phoff + (phnum + 1) * phent <= 0x1000
    struct.pack_into("<H", data, 44, phnum + 1)
    struct.pack_into("<IIIIIIII", data, phoff + phnum * phent,
                     1, 0, paddr, paddr, filesz, filesz, 6, 0x1000)
    return bytes(data)


def va_file_offset(image: bytes, va: int) -> int:
    phoff = struct.unpack_from("<I", image, 28)[0]
    phent, phnum = struct.unpack_from("<HH", image, 42)
    for i in range(phnum):
        p_type, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
            "<IIIII", image, phoff + i * phent)
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    raise AssertionError(f"VA {va:#x} not mapped")


class ReadyResumeTests(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix=f"ready-{os.getpid()}-", dir=str(SCRATCH)))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_shifted_elf_paddr_mismatch_and_tampered_handoff_fail_closed(self):
        geom = load_module("scripts/geometry.py", "ready_geom")
        check = load_module("scripts/check_evidence.py", "ready_check")
        inspect = load_module("scripts/inspect_generated.py", "ready_inspect")
        v3 = V3_IMAGE.read_bytes()
        guest_text = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        consts = geom.parse_guest_source_constants(guest_text)

        # Shift one internal PT_LOAD p_paddr while keeping elf_low/high identical.
        phoff = struct.unpack_from("<I", v3, 28)[0]
        phnum = struct.unpack_from("<H", v3, 44)[0]
        shifted = bytearray(v3)
        found = False
        for i in range(phnum):
            off = phoff + i * 32
            p_type, _po, _va, paddr = struct.unpack_from("<IIII", shifted, off)
            if p_type == 1 and paddr == 0x2001000:
                struct.pack_into("<I", shifted, off + 12, 0x2002000)
                found = True
                break
        self.assertTrue(found)
        shifted = bytes(shifted)
        self.assertEqual(
            (geom.derive_qemu(shifted)["elf_low"], geom.derive_qemu(shifted)["elf_high"]),
            (0x100000, 0x2014000))
        res = geom.validate_image_layout(shifted, consts, kernel_filename_len=64)
        self.assertFalse(res["ok"])
        self.assertIn("segment_paddr_vaddr_mismatch",
                      {p["kind"] for p in res["problems"]})
        # Shifted artifact may derive bounds, but pre-QEMU checks reject it.
        p = self.tmp / "shifted.elf"
        p.write_bytes(shifted)
        with self.assertRaises(AssertionError):
            check.derive_actual_guest(ROOT, p, guest_text)

        # Tamper guest ELF handoff reserved table (range0 end 0x103000 -> 0x102000).
        tampered = bytearray(v3)
        tampered[0xf049] = 0x20
        tampered = bytes(tampered)
        tp = self.tmp / "tampered-handoff.elf"
        tp.write_bytes(tampered)
        ga = check.derive_actual_guest(ROOT, tp, guest_text)
        self.assertEqual(ga["handoff_ranges"][0], [0x100000, 0x102000])
        actual = check.derive_actual_v3(ROOT)
        with self.assertRaisesRegex(AssertionError, "handoff reserved ranges differ"):
            check.validate_layout(layout, actual, guest_text, ga)
        v3_parsed = geom.parse_elf32(v3)
        t_parsed = geom.parse_elf32(tampered)
        with self.assertRaisesRegex(AssertionError, "reserved ranges differ from v3"):
            inspect.validate_cross_image_static(
                geom.derive_handoff(tampered, t_parsed),
                geom.derive_pt_stack(tampered, t_parsed),
                geom.derive_handoff(v3, v3_parsed),
                geom.derive_pt_stack(v3, v3_parsed))

        # Tamper the guest ELF bootstrap pair/range6 boundary via its file bytes:
        # detected by per-image handoff/payload consistency before layout.
        bp = bytearray(v3)
        struct.pack_into("<Q", bp, va_file_offset(v3, 0x20050a0), 0x500000)
        bp = bytes(bp)
        bpp = self.tmp / "tampered-bootstrap.elf"
        bpp.write_bytes(bp)
        with self.assertRaisesRegex(AssertionError, "handoff_payload_range_mismatch"):
            check.derive_actual_guest(ROOT, bpp, guest_text)
        v3_handoff = geom.derive_handoff(v3, v3_parsed)
        v3_pt = geom.derive_pt_stack(v3, v3_parsed)
        bad_pair = dict(v3_handoff)
        bad_pair["qwords_at_0x2005098"] = [v3_handoff["qwords_at_0x2005098"][0], 0]
        with self.assertRaisesRegex(AssertionError, "bootstrap pair differs from v3"):
            inspect.validate_cross_image_static(bad_pair, v3_pt, v3_handoff, v3_pt)

        # Tamper the guest ELF PT_STACK absent-guard table.
        guard = bytearray(v3)
        struct.pack_into("<Q", guard, va_file_offset(v3, 0x1003000), 0x2000001)
        guard = bytes(guard)
        gp = self.tmp / "tampered-guard.elf"
        gp.write_bytes(guard)
        gga = check.derive_actual_guest(ROOT, gp, guest_text)
        with self.assertRaisesRegex(AssertionError, "absent guards differ"):
            check.validate_layout(layout, actual, guest_text, gga)
        g_parsed = geom.parse_elf32(guard)
        with self.assertRaisesRegex(AssertionError, "absent guards differ from v3"):
            inspect.validate_cross_image_static(
                geom.derive_handoff(guard, g_parsed),
                geom.derive_pt_stack(guard, g_parsed),
                v3_handoff, v3_pt)

    def test_adapted_source_array_lengths_literal_and_capacity_match(self):
        st = load_module("scripts/static_tests.py", "ready_source_syntax")
        rels = ("source/vfs.blood", "source/guest/vfs.blood",
                "source/guest/main.blood", "source/guest/package.blood")
        texts = {rel: (BASE / rel).read_text(encoding="utf-8") for rel in rels}
        for rel, text in texts.items():
            self.assertEqual(st.array_length_issues(text), [], rel)
            scode = st.strip_code(text)
            self.assertIsNone(re.search(r"(?<![\w.])(?:Some|None)\b", scode), rel)
            self.assertIsNone(re.search(r"\blet\s+mut\b", scode), rel)
        for rel in ("source/vfs.blood", "source/guest/vfs.blood"):
            text = texts[rel]
            cap = int(re.search(
                r"pub const VFS_RESERVATION_CAPACITY: u64 = (\d+)u64;",
                text).group(1))
            self.assertEqual(cap, 8, rel)
            self.assertIn("pub ranges: [ReservedRange; 8],", text, rel)
            self.assertIn(
                "ranges: [ReservedRange { start: 0u64, end: 0u64 }; 8],",
                text, rel)
            self.assertNotIn("ReservedRange; VFS_RESERVATION_CAPACITY", text, rel)
            self.assertNotIn("}; VFS_RESERVATION_CAPACITY]", text, rel)
            self.assertIn("if v.count >= VFS_RESERVATION_CAPACITY", text, rel)
            blocks = st.fn_blocks(text)
            self.assertIn("mut v: ReservationLedger",
                          blocks["ReservationLedger.reserve"]["params"], rel)
            self.assertIn("mut v: ReservationLedger",
                          blocks["ReservationLedger.rollback_to"]["params"], rel)
            self.assertNotIn("mut",
                             blocks["ReservationLedger.overlaps"]["params"], rel)
            self.assertNotIn(
                "mut",
                blocks["WorkspaceSpec.validate_with_ledger"]["params"], rel)
        main_text = texts["source/guest/main.blood"]
        self.assertIn(
            "ranges: [vfs.ReservedRange { start: 0u64, end: 0u64 }; 8],",
            main_text)
        self.assertNotIn("}; vfs.VFS_RESERVATION_CAPACITY]", main_text)
        # Exhaustive check: every adapted source array type/repeat length is a
        # written-out number; the reservation ledger literal equals capacity 8.
        self.assertTrue(all(not st.array_length_issues(text)
                            for text in texts.values()))

    def test_phase_reservations_order_preserves_collision_and_rollback_assertions(self):
        st = load_module("scripts/static_tests.py", "ready_res_order")
        main_text = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        self.assertEqual(st.reservation_ordering_issues(main_text), [])
        old_bug = main_text.replace(
            "    let after_static_collision = ledger.count\n"
            "    let ok_static_rollback",
            "    let ok_static_rollback", 1).replace(
            "        && after_static_collision == before_static_collision\n",
            "        && ledger.count == before_static_collision\n", 1)
        self.assertNotEqual(old_bug, main_text)
        issues = st.reservation_ordering_issues(old_bug)
        self.assertIn("forbidden post-rollback ledger.count == before_static_collision comparison",
                      issues)
        self.assertEqual(sorted(st.need_codes(main_text)), list(range(1, 68)))
        self.assertNotIn("68u8", main_text)

    def test_workspace_control_and_ledger_capacity_literals_and_guards(self):
        st = load_module("scripts/static_tests.py", "ready_res_capacity")
        vfs = (BASE / "source/vfs.blood").read_text(encoding="utf-8")
        guest_vfs = (BASE / "source/guest/vfs.blood").read_text(encoding="utf-8")
        main_text = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        self.assertEqual(st.workspace_capacity_issues(vfs, guest_vfs, main_text), [])
        bad_wc = vfs.replace(
            "pub const VFS_WORKSPACE_CONTROLS: u64 = 8u64;",
            "pub const VFS_WORKSPACE_CONTROLS: u64 = 7u64;", 1)
        self.assertNotEqual(bad_wc, vfs)
        self.assertTrue(st.workspace_capacity_issues(bad_wc, guest_vfs, main_text))
        bad_controls = main_text.replace(
            "priv fn reserved_controls() -> [vfs.ReservedRange; 8]",
            "priv fn reserved_controls() -> [vfs.ReservedRange; 7]", 1)
        self.assertNotEqual(bad_controls, main_text)
        self.assertTrue(st.workspace_capacity_issues(vfs, guest_vfs, bad_controls))
        bad_cap_guard = vfs.replace(
            "if v.count >= VFS_RESERVATION_CAPACITY",
            "if v.count >= 0u64", 1)
        self.assertNotEqual(bad_cap_guard, vfs)
        self.assertTrue(st.workspace_capacity_issues(bad_cap_guard, guest_vfs, main_text))

    def test_staging_rejects_non_regular_entry(self):
        dest = SCRATCH / f"stage-fifo-{os.getpid()}"
        self.addCleanup(shutil.rmtree, dest, True)
        p = run([PY, "-B", str(BASE / "scripts/stage.py"), "--stage-dir", str(dest)])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        os.mkfifo(dest / "extra.fifo")
        p = run([PY, "-B", str(BASE / "scripts/stage.py"),
                 "--stage-dir", str(dest), "--check"])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("non-regular entry in staged tree", p.stdout + p.stderr)

    def test_warm_cache_rejects_internal_symlink_components_readonly(self):
        warm = load_module("scripts/check_warm_cache.py", "ready_warm")
        real_store = self.tmp / "real-store"
        real_store.mkdir()
        store_bytes = b"inert std store\n"
        (real_store / "sysroot.k2").write_bytes(store_bytes)
        blood = self.tmp / "blood-fixture"
        blood.write_bytes(b"#!/bin/sh\n")
        blood.chmod(0o755)
        # Bind verification hashes to inert fixtures in memory only.
        warm.PINNED_COMPILER_SHA = hashlib.sha256(blood.read_bytes()).hexdigest()
        warm.PINNED_STD_STORE_SHA = hashlib.sha256(store_bytes).hexdigest()
        cand = self.tmp / "cache" / "cand"
        cand.mkdir(parents=True)
        (cand / "blood").write_bytes(blood.read_bytes())
        (cand / "blood").chmod(0o755)
        (cand / "stamp").write_text(
            f"patch_sha256={warm.PINNED_PATCH_SHA}\n"
            f"source_tarball_sha256={warm.PINNED_TARBALL_SHA}\n"
            f"seed_archive_sha256={warm.PINNED_SEED_ARCHIVE_SHA}\n"
            f"seed_compiler_sha256={warm.PINNED_SEED_COMPILER_SHA}\n"
            f"compiler_sha256={warm.PINNED_COMPILER_SHA}\n",
            encoding="utf-8")
        (cand / "std-store").symlink_to(real_store, target_is_directory=True)
        before = {p.name: sha(p) for p in cand.rglob("*") if p.is_file()}
        self.assertFalse(warm.validate_cache_dir(cand))
        self.assertFalse(warm.validate_cache_dir(cand, hash_files=False))
        after = {p.name: sha(p) for p in cand.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        # Non-symlink control passes once the cache layout is regular.
        (cand / "std-store").unlink()
        (cand / "std-store").mkdir()
        (cand / "std-store" / "sysroot.k2").write_bytes(store_bytes)
        self.assertTrue(warm.validate_cache_dir(cand))

    def test_warm_cache_inputs_reject_path_symlinks_and_wrong_lld(self):
        warm = load_module("scripts/check_warm_cache.py", "ready_warm_inputs")
        root = self.tmp / "warm-root"
        tool = root / ".bloodos" / "toolchains" / "fake-tool"
        tool.mkdir(parents=True)
        patch = root / "toolchain" / "patches" / "blood-freestanding.patch"
        patch.parent.mkdir(parents=True)
        patch.write_bytes(b"inert patch\n")
        tarball = tool / "source" / "blood-main-full.tar.gz"
        tarball.parent.mkdir(parents=True)
        tarball.write_bytes(b"inert tarball\n")
        seed_archive = tool / "blood-0.0.23-linux-x86_64.tar.gz"
        seed_archive.write_bytes(b"inert seed archive\n")
        seed_dir = tool / "v0.0.23"
        seed_dir.mkdir()
        seed_compiler = seed_dir / "blood"
        seed_compiler.write_bytes(b"inert seed compiler\n")
        seed_compiler.chmod(0o755)
        clang_bin = tool / "temp-deps" / "root" / "usr" / "lib" / "llvm-21" / "bin"
        clang_bin.mkdir(parents=True)
        clang = clang_bin / "clang"
        clang.write_bytes(b"inert clang\n")
        clang.chmod(0o755)
        lld = clang_bin / "lld"
        lld.write_bytes(b"inert lld\n")
        lld.chmod(0o755)
        lld_link = clang_bin / "ld.lld"
        lld_link.symlink_to("lld")
        debs = tool / "temp-deps" / "debs"
        debs.mkdir()
        clang_deb = debs / warm.CLANG_DEB
        clang_deb.write_bytes(b"inert clang deb\n")
        lld_deb = debs / warm.LLD_DEB
        lld_deb.write_bytes(b"inert lld deb\n")
        # Bind all pinned input hashes to inert fixtures in memory only.
        warm.PINNED_PATCH_SHA = sha(patch)
        warm.PINNED_TARBALL_SHA = sha(tarball)
        warm.PINNED_SEED_ARCHIVE_SHA = sha(seed_archive)
        warm.PINNED_SEED_COMPILER_SHA = sha(seed_compiler)
        warm.PINNED_CLANG_SHA = sha(clang)
        warm.PINNED_LLD_SHA = sha(lld)
        warm.PINNED_CLANG_DEB_SHA = sha(clang_deb)
        warm.PINNED_LLD_DEB_SHA = sha(lld_deb)
        env_before = os.environ.pop("BLOOD_SOURCE_TARBALL", None)
        try:
            warm.check_inputs(root, tool)
            lld_link.unlink()
            lld_link.symlink_to("clang")
            with self.assertRaisesRegex(
                    warm.PreflightError,
                    "invalid pinned input: temporary ld.lld target"):
                warm.check_inputs(root, tool)
            lld_link.unlink()
            lld_link.symlink_to("lld")
            seed_dir.rename(tool / "seed-real")
            (tool / "v0.0.23").symlink_to("seed-real", target_is_directory=True)
            with self.assertRaisesRegex(
                    warm.PreflightError,
                    "symlink in pinned input path: Blood v0.0.23 seed compiler"):
                warm.check_inputs(root, tool)
            (tool / "v0.0.23").unlink()
            (tool / "seed-real").rename(seed_dir)
            debs.rename(tool / "temp-deps" / "debs-real")
            debs.symlink_to("debs-real", target_is_directory=True)
            with self.assertRaisesRegex(
                    warm.PreflightError,
                    "symlink in pinned input path: temporary deb"):
                warm.check_inputs(root, tool)
            debs.unlink()
            (tool / "temp-deps" / "debs-real").rename(debs)
            warm.check_inputs(root, tool)
        finally:
            if env_before is not None:
                os.environ["BLOOD_SOURCE_TARBALL"] = env_before

    def test_qemu_status_below_worst_bucket_accepted_with_headroom(self):
        check = load_module("scripts/check_evidence.py", "ready_stack")
        geom = load_module("scripts/geometry.py", "ready_stack_geom")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        actual = check.derive_actual_v3(ROOT)
        dis = json.loads((BASE / "evidence/prior-attempt-20/disassembly.json")
                         .read_text(encoding="utf-8"))
        guest = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        failures = geom.parse_guest_failure_codes(guest)
        self.assertEqual(failures["need_codes"], list(range(1, 68)))
        self.assertEqual(max(failures["all"]), 67)
        rtb = layout["runtime_stack_bucket"]
        self.assertEqual(rtb["min_status"], 74)
        self.assertEqual(rtb["canary_min_status"], 68)
        self.assertEqual(rtb["guest_failure_max_status"], 67)
        self.assertEqual(rtb["guest_failure_codes"], failures["all"])
        self.assertEqual(rtb["fault_alias_statuses"], actual["fault_alias_statuses"])
        self.assertEqual(rtb["fault_alias_max_status"], 73)
        self.assertGreater(rtb["min_status"], rtb["guest_failure_max_status"])
        self.assertTrue(all(s < rtb["min_status"]
                            for s in rtb["fault_alias_statuses"]))
        for status in range(65, 74):
            with self.assertRaisesRegex(AssertionError, "cannot be accepted"):
                check.validate_qemu_stack(status, layout, actual, dis)
        for status, hi, headroom in ((74, 5120, 11248), (79, 7680, 8688),
                                     (80, 8192, 8176)):
            got = check.validate_qemu_stack(status, layout, actual, dis)
            self.assertEqual(got["measured_hi"], hi)
            self.assertEqual(got["runtime_headroom_bytes"], headroom)
            self.assertGreaterEqual(got["runtime_headroom_bytes"],
                                    rtb["headroom_min_bytes"])
        # Even a synthetic tiny static frame cannot turn alias statuses into passes.
        tiny = {"max_reachable_frame_bytes": 100,
                "reachable_stack_sum_upper_bound_bytes": 100}
        for status in range(65, 74):
            with self.assertRaisesRegex(AssertionError, "cannot be accepted"):
                check.validate_qemu_stack(status, layout, actual, tiny)
        for status in range(74, 81):
            got = check.validate_qemu_stack(status, layout, actual, tiny)
            self.assertEqual(got["measured_hi"], (status - 64) * 512)
        # Bucket upper below max static frame still fails closed.
        with self.assertRaises(AssertionError):
            check.validate_qemu_stack(68, layout, actual, dis)
        # Canary source drift is rejected by validate_layout.
        drifted = guest.replace("CANARY_END: u64 = 0x2004800u64",
                                "CANARY_END: u64 = 0x2004f00u64", 1)
        with self.assertRaisesRegex(AssertionError, "canary"):
            check.validate_layout(layout, actual, drifted)

    def test_exact_qemu_exit_token_handling(self):
        check = load_module("scripts/check_evidence.py", "ready_exit")

        def doc(token="exit:161",
                version="QEMU emulator version 10.2.1 (test)"):
            return (f"qemu_version {version}\n"
                    f"guest64a {token}\nguest64b {token}\n"
                    f"guest96 {token}\nguest128 {token}\n")

        self.assertEqual(check.parse_qemu_status(doc("exit:161"))[2], 80)
        self.assertEqual(check.parse_qemu_status(doc("exit:149"))[2], 74)
        for token in ("exit:160", "exit:0", "exit:161x", "exit:0161",
                      "exit:+161", "signal:11", "timeout"):
            with self.subTest(token=token):
                with self.assertRaises(AssertionError):
                    check.parse_qemu_status(doc(token))
        with self.assertRaisesRegex(AssertionError, "ambiguous guest status 67"):
            check.parse_qemu_status(doc("exit:135"))
        for version in ("QEMU emulator version 10.2.10 (test)",
                        "QEMU emulator version 10.2.1.1 (test)"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(AssertionError, "unexpected QEMU version"):
                    check.parse_qemu_status(doc("exit:161", version=version))
        self.assertEqual(check.parse_qemu_status(
            doc("exit:161", version="QEMU emulator version 10.2.1"))[2], 80)
        self.assertEqual(check.parse_qemu_status(
            doc("exit:161", version="QEMU emulator version 10.2.1 (test)"))[2], 80)
        runner = (BASE / "scripts/run_gated.sh").read_text(encoding="utf-8")
        self.assertNotIn('"QEMU emulator version 10.2.1"*)', runner)
        self.assertIn('"QEMU emulator version 10.2.1"|'
                      '"QEMU emulator version 10.2.1 "*|'
                      '"QEMU emulator version 10.2.1("*)', runner)
        with self.assertRaisesRegex(AssertionError, "guest runs differ"):
            check.parse_qemu_status(
                doc("exit:161").replace("guest64b exit:161", "guest64b exit:159", 1))
        with self.assertRaisesRegex(AssertionError, "unexpected guest status keys"):
            check.parse_qemu_status(doc("exit:161") + "guest256 exit:161\n")
        with self.assertRaisesRegex(AssertionError, "unexpected QEMU version line"):
            check.parse_qemu_status(
                doc("exit:161", version="QEMU emulator version 10.1.0"))

    def test_image_specific_metadata_placement_derives_per_elf(self):
        geom = load_module("scripts/geometry.py", "ready_placement_geom")
        check = load_module("scripts/check_evidence.py", "ready_placement_check")
        v3 = V3_IMAGE.read_bytes()
        guest_text = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        changed = add_pt_load(v3, 0x0201C000)
        p = self.tmp / "guest-vfs-image.elf"
        p.write_bytes(changed)
        cg = geom.derive_qemu(
            changed, kernel_filename_len=len(str(p.resolve())))
        self.assertEqual(cg["elf_high"], 0x0201C100)
        self.assertEqual(cg["metadata_tail"], [0x0201D000, 0x0201E000])
        self.assertNotEqual(cg["metadata_tail_page"], [0x02014000, 0x02015000])
        with self.assertRaisesRegex(AssertionError, "geometry check failed"):
            check.derive_actual_guest(ROOT, p, guest_text)
        adapted = guest_text.replace(
            "priv const METADATA_WINDOW_START: u64 = 0x02014000u64;",
            f"priv const METADATA_WINDOW_START: u64 = {cg['metadata_start']:#010x}u64;",
            1).replace(
            "priv const METADATA_WINDOW_END: u64 = 0x02015000u64;",
            f"priv const METADATA_WINDOW_END: u64 = {cg['metadata_tail'][1]:#010x}u64;",
            1)
        ga = check.derive_actual_guest(ROOT, p, adapted)
        self.assertEqual(ga["metadata_tail"], cg["metadata_tail"])
        actual = check.derive_actual_v3(ROOT)
        self.assertEqual(actual["metadata_window"], [0x02014000, 0x02015000])
        with self.assertRaisesRegex(AssertionError, "metadata bounds differ"):
            check.validate_layout(layout, actual, adapted, ga)

    def test_guest_handoff_payload_ranges_are_payload_specific(self):
        geom = load_module("scripts/geometry.py", "ready_payload_geom")
        check = load_module("scripts/check_evidence.py", "ready_payload_check")
        inspect = load_module("scripts/inspect_generated.py", "ready_payload_inspect")
        v3 = V3_IMAGE.read_bytes()
        guest_text = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        actual = check.derive_actual_v3(ROOT)
        consts = geom.parse_guest_source_constants(guest_text)
        # Build a guest image with payload-specific PT_LOAD ends while the shared
        # six system handoff ranges, bootstrap pair, guards, and geometry stay v3.
        img = bytearray(v3)
        phoff = struct.unpack_from("<I", img, 28)[0]
        phnum = struct.unpack_from("<H", img, 44)[0]
        new_end = 0x402000 + 0x10000
        for i in range(phnum):
            off = phoff + i * 32
            p_type, _po, p_vaddr, _pp, p_filesz, p_memsz = struct.unpack_from(
                "<IIIIII", img, off)
            if p_type == 1 and p_vaddr == 0x402000:
                struct.pack_into("<II", img, off + 16, 0x10000, 0x10000)
                break
        else:
            self.fail("payload PT_LOAD not found")
        struct.pack_into("<Q", img, va_file_offset(v3, 0x20050b8), new_end)
        changed = bytes(img)
        res = geom.validate_image_layout(changed, consts, kernel_filename_len=64)
        self.assertTrue(res["ok"], res["problems"])
        self.assertEqual(res["payload_ranges"],
                         [(0x400000, 0x4012F0), (0x402000, new_end)])
        # Guest source controls reserve the full payload window, not v3 payload
        # tails; reverting to v3 payload tails must fail closed.
        controls = check.parse_guest_controls(guest_text)
        self.assertEqual(len(controls), 8)
        self.assertTrue(geom.payload_window_controls_valid(controls[6:]))
        self.assertFalse(geom.payload_window_controls_valid(
            [(0x400000, 0x4012F0), (0x402000, 0x415D09)]))
        legacy_guest = guest_text.replace(
            "vfs.ReservedRange { start: 0x00400000u64, end: 0x00500000u64 }",
            "vfs.ReservedRange { start: 0x00400000u64, end: 0x004012f0u64 }",
            1).replace(
            "vfs.ReservedRange { start: 0x00500000u64, end: 0x00600000u64 }",
            "vfs.ReservedRange { start: 0x00402000u64, end: 0x00415d09u64 }",
            1)
        with self.assertRaisesRegex(AssertionError, "full payload window"):
            check.validate_layout(layout, actual, legacy_guest)
        # Strict tracked emitter source pin blocks local raw-scan relaxation:
        # runner must not contain the old staged-patch path, and raw noninstruction
        # 0f05 offsets are forbidden in disassembly validation.
        dis = json.loads((BASE / "evidence/prior-attempt-20/disassembly.json")
                         .read_text(encoding="utf-8"))
        check.validate_disassembly(dis, layout, dis["payload_sha256"])
        bad_dis = json.loads(json.dumps(dis))
        bad_dis["raw_0f05_noninstruction_offsets"] = ["0x403001"]
        with self.assertRaisesRegex(AssertionError, "strict emitter raw scan"):
            check.validate_disassembly(bad_dis, layout, bad_dis["payload_sha256"])
        runner = (BASE / "scripts/run_gated.sh").read_text(encoding="utf-8")
        self.assertNotIn("emitter-relaxation.patch", runner)
        self.assertNotIn("raw 0f05 byte scan disabled", runner)
        self.assertIn("emitter-source-sha256.txt", runner)
        path = self.tmp / "payload-specific-guest.elf"
        path.write_bytes(changed)
        ga = check.derive_actual_guest(ROOT, path, guest_text)
        self.assertEqual(ga["handoff_ranges"][6:],
                         [[0x400000, 0x4012F0], [0x402000, new_end]])
        check.validate_layout(layout, actual, guest_text, ga)
        cparsed = geom.parse_elf32(changed)
        v3_parsed = geom.parse_elf32(v3)
        inspect.validate_cross_image_static(
            geom.derive_handoff(changed, cparsed),
            geom.derive_pt_stack(changed, cparsed),
            geom.derive_handoff(v3, v3_parsed),
            geom.derive_pt_stack(v3, v3_parsed))
        # Handoff payload tail tamper without matching PT_LOAD is rejected.
        bad = bytearray(changed)
        struct.pack_into("<Q", bad, va_file_offset(changed, 0x20050b8), 0x415D09)
        badp = self.tmp / "bad-payload-tail.elf"
        badp.write_bytes(bytes(bad))
        with self.assertRaisesRegex(AssertionError, "handoff_payload_range_mismatch"):
            check.derive_actual_guest(ROOT, badp, guest_text)
        # PT_LOAD end tamper without matching handoff tail is rejected.
        bad2 = bytearray(changed)
        for i in range(phnum):
            off = phoff + i * 32
            p_type, _po, p_vaddr = struct.unpack_from("<III", bad2, off)
            if p_type == 1 and p_vaddr == 0x402000:
                struct.pack_into("<II", bad2, off + 16, 0x8000, 0x8000)
                break
        res2 = geom.validate_image_layout(
            bytes(bad2), consts, kernel_filename_len=64)
        self.assertFalse(res2["ok"])
        self.assertIn("handoff_payload_range_mismatch",
                      {p["kind"] for p in res2["problems"]})
        # Fixed-range tamper remains rejected against pinned v3.
        bad3 = bytearray(v3)
        bad3[0xF049] = 0x20
        p3 = self.tmp / "bad-fixed-range.elf"
        p3.write_bytes(bytes(bad3))
        ga3 = check.derive_actual_guest(ROOT, p3, guest_text)
        with self.assertRaisesRegex(AssertionError, "fixed handoff reserved ranges differ"):
            check.validate_layout(layout, actual, guest_text, ga3)

    def test_inspection_static_headroom_derives_from_actual_upper(self):
        check = load_module("scripts/check_evidence.py", "ready_static_headroom")
        layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        actual = check.derive_actual_v3(ROOT)

        def make(upper, static_headroom=None):
            acct = check.C.stack_accounting(
                upper, layout["runtime_stack_bucket"]["max_used_bytes"])
            if static_headroom is None:
                static_headroom = acct["static_headroom_entry_bytes"]
            sha_a = "a" * 64
            return {
                "schema": 1, "pass": True,
                "payload_sha256": sha_a, "image_sha256": sha_a,
                "disassembly_sha256": sha_a,
                "decoded_syscall_instructions": 0,
                "generated_copies": {
                    "reachable_copy_loops": [],
                    "max_reachable_copy_loop_bytes": 0,
                    "whole_vfs_scale_reachable": [],
                },
                "slice_and_header": {
                    "workspace_header": "0x2020000", "cell_base": "0x2020100",
                    "direct_bitmap_writes": 0,
                    "source_write_slice_header_literal": True,
                },
                "workspace_reservations": {
                    "workspace": ["0x2020000", "0x2027000"],
                    "header": ["0x2020000", "0x2020010"],
                    "metadata_window": ["0x2014000", "0x2015000"],
                    "metadata_tail_page": ["0x2014000", "0x2015000"],
                    "workspace_overlaps_reserved": False,
                    "workspace_overlaps_guards": False,
                    "workspace_overlaps_metadata_window": False,
                    "metadata_window_statically_reserved": False,
                    "guest_controls_equal_actual": True,
                    "v3_reserved_ranges": [
                        [hex(a), hex(b)] for a, b in actual["reserved_ranges"]],
                    "guest_reserved_ranges": [
                        [hex(a), hex(b)] for a, b in actual["reserved_ranges"]],
                    "v3_absent_ground_guards": [
                        [hex(a), hex(b)] for a, b in actual["guard_pages"]],
                },
                "stack": {
                    "reachable_stack_sum_upper_bound_bytes": upper,
                    "max_reachable_frame_bytes": 100,
                    "static_entry_footprint_bytes":
                        acct["static_entry_footprint_bytes"],
                    "static_stack_top_footprint_bytes":
                        acct["static_stack_top_footprint_bytes"],
                    "static_headroom_bytes": static_headroom,
                    "v3_stack_usable_entry_bytes": 16360,
                    "v3_stack_rsp0_span_bytes": 16368,
                    "v3_stack_available_bytes": 16360,
                    "runtime_budget_bucket_upper_rsp0_bytes": 8192,
                    "runtime_budget_bucket_upper_entry_bytes":
                        acct["runtime_bucket_upper_entry_bytes"],
                    "explicit_usable_minus_rsp0_bucket_bytes":
                        acct["explicit_usable_minus_rsp0_bucket_bytes"],
                    "runtime_budget_headroom_bytes": acct["runtime_headroom_bytes"],
                    "conservative_headroom_bytes": acct["conservative_headroom_bytes"],
                },
            }

        got = check.validate_inspection(
            make(8000), layout, actual, "a" * 64, "a" * 64, "a" * 64)
        self.assertEqual(got["static_headroom"], 8352)
        got = check.validate_inspection(
            make(8176), layout, actual, "a" * 64, "a" * 64, "a" * 64)
        self.assertEqual(got["static_headroom"], 8176)
        for upper in (8177, 8192):
            with self.assertRaisesRegex(AssertionError, "conservative headroom"):
                check.validate_inspection(
                    make(upper), layout, actual, "a" * 64, "a" * 64, "a" * 64)
        with self.assertRaisesRegex(AssertionError, "static headroom"):
            check.validate_inspection(
                make(8000, static_headroom=8608), layout, actual,
                "a" * 64, "a" * 64, "a" * 64)

    def test_historical_evidence_symlink_dir_and_nonregular_rejected(self):
        root = self.tmp / "hist-guard-root"
        overlay = build_clean_root(root)
        ev = overlay / "evidence/prior-attempt-20"
        prov_before = (overlay / "PROVENANCE.json").read_bytes()
        outside = self.tmp / "ev-outside"
        shutil.move(str(ev), str(outside))
        ev.symlink_to(outside, target_is_directory=True)
        for script, args, needle in (
                ("write_provenance.py", ["--check"], "directory missing/symlink"),
                ("write_provenance.py", ["--write"], "directory missing/symlink"),
                ("check_prior_evidence.py", [], "symlink")):
            p = run([PY, "-B", overlay / "scripts" / script, *args], cwd=root)
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn(needle, p.stdout + p.stderr)
        self.assertEqual((overlay / "PROVENANCE.json").read_bytes(), prov_before)
        ev.unlink()
        shutil.move(str(outside), str(ev))
        fifo = ev / "logs/extra.fifo"
        os.mkfifo(fifo)
        for script, args, needle in (
                ("write_provenance.py", ["--check"], "non-regular entry"),
                ("check_prior_evidence.py", [], "non-regular entry")):
            p = run([PY, "-B", overlay / "scripts" / script, *args], cwd=root)
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn(needle, p.stdout + p.stderr)
        fifo.unlink()

    def test_evidence_binds_live_gate_pin_and_rejects_drift(self):
        check = load_module("scripts/check_evidence.py", "ready_live_pin")
        root = self.tmp / "pin-root"
        overlay = build_clean_root(root)
        manifest = check.verify_overlay_provenance(root, overlay)
        self.assertEqual(manifest, json.loads(
            (overlay / "PROVENANCE.json").read_text(encoding="utf-8"))["overlay_files"])
        rec = check.heavy_gate_pin_record(root)
        expected = C.SUPPORT_PINS["coordination/scripts/heavy_job.py"]
        self.assertEqual(rec["path"], "coordination/scripts/heavy_job.py")
        self.assertEqual(rec["sha256"], expected)
        self.assertEqual(rec["sha256"], sha(root / "coordination/scripts/heavy_job.py"))
        self.assertEqual(rec["pinned_sha256"], expected)
        self.assertTrue(rec["matches_pinned_input"])
        # pins.json drift is also bound and rejected.
        pins_path = overlay / "pins.json"
        original_pins = pins_path.read_bytes()
        pins_obj = json.loads(original_pins.decode("utf-8"))
        pins_obj["files"]["coordination/scripts/heavy_job.py"]["sha256"] = "0" * 64
        pins_path.write_text(json.dumps(pins_obj, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "pins.json files drift"):
            check.verify_overlay_provenance(root, overlay)
        pins_path.write_bytes(original_pins)
        gate = root / "coordination/scripts/heavy_job.py"
        gate.write_bytes(gate.read_bytes() + b"\n# drift regression\n")
        with self.assertRaisesRegex(
                AssertionError,
                "pinned live input drift: coordination/scripts/heavy_job.py"):
            check.verify_overlay_provenance(root, overlay)
        with self.assertRaisesRegex(
                AssertionError,
                "pinned live input drift: coordination/scripts/heavy_job.py"):
            check.heavy_gate_pin_record(root)
        ce_text = (BASE / "scripts/check_evidence.py").read_text(encoding="utf-8")
        self.assertIn('result["heavy_gate_pin"] = heavy_gate_pin_record(root)',
                      ce_text)
        self.assertIn('result["pinned_live_inputs_verified"] = len(C.INPUT_PINS)',
                      ce_text)
        self.assertIn("verify_live_input_pins(root, overlay, prov)", ce_text)

    def test_workspace_fixture_and_failure_paths_model_payload_window_gap(self):
        geom = load_module("scripts/geometry.py", "ready_gap_geom")
        check = load_module("scripts/check_evidence.py", "ready_gap_check")
        genf = load_module("scripts/gen_fixtures.py", "ready_gap_genf")
        wc = json.loads((BASE / "fixtures/workspace-cases.json").read_text(encoding="utf-8"))
        fp = json.loads((BASE / "fixtures/failure-paths.json").read_text(encoding="utf-8"))
        guest = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        src_controls = check.parse_guest_controls(guest)
        self.assertTrue(geom.payload_window_controls_valid(src_controls[6:]))
        case = next((c for c in wc["cases"]
                     if c["id"] == "guest_source_full_window_payload_gap"), None)
        self.assertIsNotNone(case)
        self.assertEqual(case["expected"], {"ok": False, "error": "OverlapsReserved"})
        controls = [(int(a, 16), int(b, 16), n)
                    for a, b, n in case["controls_override"]]
        self.assertEqual(
            [(a, b) for a, b, _ in controls[6:]], src_controls[6:])
        metadata = [(int(c["start"], 16), int(c["end"], 16), c.get("note", ""))
                    for c in wc["metadata_controls"]]
        self.assertEqual(genf.validate(case["spec"], controls, metadata),
                         "OverlapsReserved")
        v3_controls = [(int(c["start"], 16), int(c["end"], 16), c.get("note", ""))
                       for c in wc["controls"]]
        self.assertIsNone(genf.validate(case["spec"], v3_controls, metadata))
        rule = fp["aliasing_rules"][0]
        self.assertIn("full payload window [0x400000,0x600000)", rule)
        self.assertNotIn("payload PT_LOAD ranges", rule)

    def test_docs_copy_and_status_claims_reconciled(self):
        readme = (BASE / "README.md").read_text(encoding="utf-8")
        handoff = (BASE / "HANDOFF.md").read_text(encoding="utf-8")
        status = (BASE / "STATUS.md").read_text(encoding="utf-8")
        dis = (BASE / "scripts/check_disassembly.py").read_text(encoding="utf-8")
        for text, label in ((readme, "README"), (handoff, "HANDOFF"),
                            (dis, "check_disassembly")):
            self.assertNotIn("296 B", text, label)
        self.assertNotIn("296 B max on prior artifact", readme)
        self.assertNotIn("team-vfs-geometry-integration", status)
        self.assertIn("74..80", readme)
        self.assertIn("74..80", handoff)
        self.assertIn("74..80", status)

    def test_historical_evidence_tamper_cannot_be_reblessed(self):
        root = self.tmp / "hist-root"
        overlay = build_clean_root(root)
        ev = overlay / "evidence/prior-attempt-20"
        manifest = ev / "MANIFEST.json"
        original_manifest = manifest.read_bytes()
        prov_before = (overlay / "PROVENANCE.json").read_bytes()
        manifest.write_bytes(original_manifest + b"\n")
        p = run([PY, "-B", overlay / "scripts/write_provenance.py", "--write"], cwd=root)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("frozen prior evidence manifest drift", p.stdout + p.stderr)
        self.assertEqual((overlay / "PROVENANCE.json").read_bytes(), prov_before)
        manifest.write_bytes(original_manifest)
        log = ev / "logs/qemu-status.txt"
        original_log = log.read_bytes()
        log.write_bytes(original_log + b"# tamper\n")
        p = run([PY, "-B", overlay / "scripts/write_provenance.py", "--write"], cwd=root)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("frozen prior evidence drift: logs/qemu-status.txt",
                      p.stdout + p.stderr)
        self.assertEqual((overlay / "PROVENANCE.json").read_bytes(), prov_before)
        log.write_bytes(original_log)
        extra = ev / "extra.txt"
        extra.write_text("extra\n", encoding="utf-8")
        p = run([PY, "-B", overlay / "scripts/write_provenance.py", "--write"], cwd=root)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("frozen prior evidence file set drift", p.stdout + p.stderr)
        self.assertEqual((overlay / "PROVENANCE.json").read_bytes(), prov_before)
        extra.unlink()
        link = ev / "extra-link"
        link.symlink_to("missing")
        p = run([PY, "-B", overlay / "scripts/write_provenance.py", "--write"], cwd=root)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("frozen prior evidence symlink: extra-link",
                      p.stdout + p.stderr)
        self.assertEqual((overlay / "PROVENANCE.json").read_bytes(), prov_before)
        link.unlink()

    def test_runner_inert_refusals_leave_no_scratch_or_symlink_writes(self):
        root = self.tmp / "runner-root"
        build_clean_root(root)
        script = root / "boot/vfs-guest-v1/scripts/run_gated.sh"
        scratch = root / ".bloodos/work/vfs-guest-v1"
        env = {k: v for k, v in os.environ.items() if not k.startswith("BLOODOS_")}
        p = run(["bash", script], cwd=root, env=env, replace_env=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("must run under heavy_job.py serial scope", p.stdout + p.stderr)
        self.assertFalse(scratch.exists())
        p = run(["bash", script], cwd=root,
                env=dict(env, BLOODOS_HEAVY_SERIAL="1", BLOODOS_BUILD_JOBS="1"),
                replace_env=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("warm-only toolchain precondition failed", p.stdout + p.stderr)
        self.assertFalse(scratch.exists())

        # Inert fake warm result + symlink refusal; no compiler/QEMU invoked.
        fake = self.tmp / "inert-runner"
        (fake / "bin").mkdir(parents=True)
        (fake / "clang").mkdir()
        (fake / "std-store").mkdir()
        wrapper = fake / "bin/python3"
        wrapper.write_text(
            "#!/bin/bash\n"
            "for a in \"$@\"; do case \"$a\" in *check_warm_cache.py*) "
            f"printf 'BLOOD={fake}/blood\\nBLOOD_STD_STORE={fake}/std-store\\n"
            f"CLANG_BIN={fake}/clang\\n'; exit 0;; esac; done\n"
            f"exec {PY} \"$@\"\n", encoding="utf-8")
        wrapper.chmod(0o755)
        (fake / "blood").write_text("#!/bin/sh\nexit 0\n")
        (fake / "blood").chmod(0o755)
        (fake / "std-store/sysroot.k2").write_text("inert\n")
        for name in ("clang", "lld"):
            (fake / "clang" / name).write_text("#!/bin/sh\nexit 0\n")
            (fake / "clang" / name).chmod(0o755)
        (fake / "clang/ld.lld").symlink_to("lld")
        sentinel = fake / "sentinel"
        sentinel.mkdir()
        (sentinel / "KEEP").write_text("keep\n")
        (root / ".bloodos/work").mkdir(parents=True, exist_ok=True)
        scratch.symlink_to(sentinel, target_is_directory=True)
        env3 = dict(env, BLOODOS_HEAVY_SERIAL="1", BLOODOS_BUILD_JOBS="1",
                    PATH=f"{fake}/bin:{os.environ.get('PATH', '')}")
        p = run(["bash", script], cwd=root, env=env3, replace_env=True)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("refusing symlinked scratch path", p.stdout + p.stderr)
        self.assertTrue(scratch.is_symlink())
        self.assertEqual((sentinel / "KEEP").read_text(encoding="utf-8"), "keep\n")
        self.assertEqual(sorted(x.name for x in sentinel.iterdir()), ["KEEP"])
        scratch.unlink()
        scratch.mkdir()
        runlink = scratch / "run"
        runlink.symlink_to(sentinel, target_is_directory=True)
        p = run(["bash", script], cwd=root, env=env3, replace_env=True)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("refusing symlinked run directory", p.stdout + p.stderr)
        self.assertTrue(runlink.is_symlink())
        self.assertEqual(sorted(x.name for x in sentinel.iterdir()), ["KEEP"])

    def test_subprocess_environment_inheritance_and_replacement(self):
        # Permanent regression: inherited serial-gate variables must not leak
        # into explicitly stripped runner subprocess environments, while normal
        # helper subprocesses keep default environment inheritance.
        saved = {k: os.environ.get(k) for k in (
            "BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS", "BLOODOS_ENV_PROBE")}
        os.environ["BLOODOS_HEAVY_SERIAL"] = "1"
        os.environ["BLOODOS_BUILD_JOBS"] = "1"
        os.environ["BLOODOS_ENV_PROBE"] = "ambient"
        probe = (
            "import json, os; print(json.dumps({k: os.environ.get(k) for k in "
            "('BLOODOS_HEAVY_SERIAL','BLOODOS_BUILD_JOBS','BLOODOS_ENV_PROBE','EXPLICIT')}))")
        try:
            p = run([PY, "-c", probe], env={"EXPLICIT": "explicit"},
                    replace_env=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            seen = json.loads(p.stdout)
            self.assertIsNone(seen["BLOODOS_HEAVY_SERIAL"])
            self.assertIsNone(seen["BLOODOS_BUILD_JOBS"])
            self.assertIsNone(seen["BLOODOS_ENV_PROBE"])
            self.assertEqual(seen["EXPLICIT"], "explicit")
            p = run([PY, "-c", probe], env={"EXPLICIT": "explicit"})
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            seen = json.loads(p.stdout)
            self.assertEqual(seen["BLOODOS_HEAVY_SERIAL"], "1")
            self.assertEqual(seen["BLOODOS_BUILD_JOBS"], "1")
            self.assertEqual(seen["BLOODOS_ENV_PROBE"], "ambient")
            self.assertEqual(seen["EXPLICIT"], "explicit")
            # Real runner gate enforcement remains intact: ambient parent gate
            # variables cannot satisfy the serial-scope check when stripped.
            root = self.tmp / "env-inherit-root"
            build_clean_root(root)
            script = root / "boot/vfs-guest-v1/scripts/run_gated.sh"
            scratch = root / ".bloodos/work/vfs-guest-v1"
            clean_env = {k: v for k, v in os.environ.items()
                         if not k.startswith("BLOODOS_")}
            p = run(["bash", script], cwd=root, env=clean_env, replace_env=True)
            self.assertEqual(p.returncode, 2)
            self.assertIn("must run under heavy_job.py serial scope",
                          p.stdout + p.stderr)
            self.assertFalse(scratch.exists())
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


if __name__ == "__main__":
    unittest.main()
