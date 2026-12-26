#!/usr/bin/env python3
"""Static/staging/provenance/capture tests for the boot/task-trace-v1 opt-in overlay.

No compiler, build, QEMU, GDB, heavy scope, external scratch, network, Git write, delegation,
or real wait is used. All fixtures/scratch live under checkout
`.bloodos/work/team-trace-integration/` and are removed.
"""
from __future__ import annotations

import copy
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
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
TOOLS = LANE / "tools"
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(LANE))
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)
import capture_trace  # noqa: E402
import compare_oracle  # noqa: E402
import make_pins  # noqa: E402
import preserve  # noqa: E402
import reservation_check  # noqa: E402
import source_audit  # noqa: E402
import stage as stage_mod  # noqa: E402
import trace_lib  # noqa: E402
import warm_preflight  # noqa: E402


def pack_words(words):
    return struct.pack(f"<{len(words)}Q", *words)


def copy_published_tree(dst: Path):
    dst.mkdir(parents=True, exist_ok=True)
    for rel in list(make_pins.PUBLISHED_FIXED) + list(make_pins.PRESERVED_ARCHIVE):
        src = ROOT / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)


def copy_frozen_task_guest(dst: Path):
    base = ROOT / "boot/task-guest-v1"
    rels = [
        "overlay/guest/artifacts/guest-tasks-payload.elf",
        "overlay/guest/artifacts/guest-tasks-image.elf",
        "overlay/guest/artifacts/guest-guard-payload.elf",
        "overlay/guest/artifacts/guest-guard-image.elf",
        "overlay/guest/evidence/logs/qemu-status.txt",
        "overlay/guest/evidence/logs/qemu-guard64.err",
        "overlay/guest/evidence/logs/qemu-guest128.err",
        "overlay/guest/evidence/logs/qemu-guest64a.err",
        "overlay/guest/evidence/logs/qemu-guest64b.err",
        "overlay/guest/evidence/logs/wx-check.log",
        "evidence/runtime/stack.json",
    ]
    for rel in rels:
        out = dst / "boot/task-guest-v1" / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(base / rel, out)


class TracePublicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env_tmp = os.environ.get("TMPDIR")
        base = Path(env_tmp) if env_tmp else (trace_paths.scratch_root(ROOT) / "tmp")
        base.mkdir(parents=True, exist_ok=True)
        cls.tmp_root = base
        cls.created_tmp = env_tmp is None
        cls.pins = json.loads((LANE / "pins.json").read_text())
        cls.abi = trace_lib.load_abi()
        cls.codec = trace_lib.TraceCodec(cls.abi)
        cls.oracle = trace_lib.load_release_oracle(ROOT, cls.pins)
        cls.events = cls.oracle["events"]
        cls.blob = cls.codec.encode_trace(cls.events)
        cls.gdb_log = (
            "CAPTURE_RIP=0x100320\n"
            "CAPTURE_RAX=0x59\n"
            "CAPTURE_RDX=0x501\n"
            "CAPTURE_RSP=0x2004ff0\n"
        )
        cls.raw_token = "exit:179"
        cls.main_text = (LANE / "overlay/guest/source/guest/main.blood").read_text()
        cls.trace_text = (LANE / "overlay/guest/source/guest/trace.blood").read_text()
        cls.emitter_text = (LANE / "overlay/toolchain/boot_emit/main.blood").read_text()

    @classmethod
    def tearDownClass(cls):
        # Only remove scratch tmp created here; the runner manages its own scratch.
        if cls.created_tmp:
            shutil.rmtree(cls.tmp_root, ignore_errors=True)
        for p in (LANE / "__pycache__", LANE / "tools/__pycache__",
                  LANE / "tests/__pycache__"):
            shutil.rmtree(p, ignore_errors=True)

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(dir=self.tmp_root, prefix="audit-")
        self.td = Path(self._td.name)
        self.words = list(self.words_snapshot())

    def tearDown(self):
        self._td.cleanup()

    def words_snapshot(self):
        return struct.unpack(f"<{self.codec.words_count}Q", self.blob)

    def recompute_header(self):
        self.words[7] = trace_lib.fnv_words(self.words[0:7])

    def recompute_record(self, index):
        at = 8 + index * 16
        self.words[at + 15] = trace_lib.fnv_words(self.words[at:at + 15])

    def assert_kind(self, kind, fn):
        with self.assertRaises(trace_lib.TraceError) as cm:
            fn()
        self.assertEqual(cm.exception.kind, kind, str(cm.exception))

    def ordered_calls(self, main_text):
        run = source_audit.extract_function_body(main_text, "run_scenario")
        return (
            [c for c in source_audit.extract_trace_calls(run)
             if c["name"] in ("init_sched", "init_ipc")]
            + source_audit.extract_trace_calls(
                source_audit.extract_function_body(main_text, "phase_setup"))
            + source_audit.extract_trace_calls(
                source_audit.extract_function_body(main_text, "phase_comm"))
            + source_audit.extract_trace_calls(
                source_audit.extract_function_body(main_text, "phase_close"))
        )

    # ---- clean staging from published task guest + decoder ----
    def test_clean_staging_and_base_provenance(self):
        stage_dir = self.td / "stage-clean"
        info = stage_mod.build(ROOT, LANE, stage_dir)
        self.assertEqual(info["entries"], 19)
        verified = stage_mod.verify_stage(ROOT, LANE, stage_dir)
        self.assertEqual(verified["entries"], 19)
        staged = json.loads((stage_dir / "stage.json").read_text())
        prov = staged["source_provenance"]
        self.assertEqual(prov["guest/main.blood"]["origin"], "lane")
        self.assertEqual(prov["guest/package.blood"]["origin"], "task_guest")
        self.assertEqual(prov["toolchain/boot_emit/x86.blood"]["origin"], "decoder")
        self.assertEqual(prov["reservation/guest/memory.blood"]["origin"], "support")
        self.assertEqual(
            (stage_dir / "guest/package.blood").read_bytes(),
            (ROOT / "boot/task-guest-v1/overlay/guest/source/guest/package.blood").read_bytes())
        self.assertEqual(
            (stage_dir / "toolchain/boot_emit/x86.blood").read_bytes(),
            (ROOT / "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86.blood").read_bytes())
        self.assertEqual(
            (stage_dir / "guest/main.blood").read_bytes(),
            (LANE / "overlay/guest/source/guest/main.blood").read_bytes())
        self.assertEqual(
            (stage_dir / "toolchain/boot_emit/main.blood").read_bytes(),
            (LANE / "overlay/toolchain/boot_emit/main.blood").read_bytes())

        # Clean rebuild over a marked stage succeeds; unmarked preexisting dir refused.
        stage_mod.build(ROOT, LANE, stage_dir)
        stage_mod.verify_stage(ROOT, LANE, stage_dir)
        unmarked = self.td / "unmarked"
        unmarked.mkdir()
        (unmarked / "keep.txt").write_text("user data\n")
        with self.assertRaises(AssertionError):
            stage_mod.build(ROOT, LANE, unmarked)
        self.assertTrue((unmarked / "keep.txt").is_file())

        # Staged artifact/source substitution and extra/symlink files refused.
        target = stage_dir / "guest/main.blood"
        original = target.read_bytes()
        target.write_bytes(original + b"\n// substituted\n")
        with self.assertRaises(AssertionError):
            stage_mod.verify_stage(ROOT, LANE, stage_dir)
        target.write_bytes(original)
        extra = stage_dir / "guest/extra.blood"
        extra.write_text("// extra\n")
        with self.assertRaises(AssertionError):
            stage_mod.verify_stage(ROOT, LANE, stage_dir)
        extra.unlink()
        (stage_dir / "guest/symlink.blood").symlink_to(target)
        with self.assertRaises(AssertionError):
            stage_mod.verify_stage(ROOT, LANE, stage_dir)
        (stage_dir / "guest/symlink.blood").unlink()
        stage_mod.verify_stage(ROOT, LANE, stage_dir)

    def test_base_substitution_and_missing_input_refusal(self):
        temp_root = self.td / "root"
        copy_published_tree(temp_root)
        self.assertEqual(make_pins.build(temp_root, LANE), self.pins)
        # Substituting published decoder base fails fixed-base verification.
        dec_x86 = temp_root / "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86.blood"
        good = dec_x86.read_bytes()
        dec_x86.write_bytes(good + b"\n// substituted\n")
        with self.assertRaisesRegex(AssertionError, "stale or substituted"):
            make_pins.build(temp_root, LANE)
        with self.assertRaisesRegex(AssertionError, "stale or substituted"):
            stage_mod.build(temp_root, LANE, self.td / "stage-bad")
        self.assertFalse((self.td / "stage-bad").exists())
        dec_x86.write_bytes(good)
        # Substituting published task-guest base fails.
        tg_main = temp_root / "boot/task-guest-v1/overlay/guest/source/guest/main.blood"
        tg_good = tg_main.read_bytes()
        tg_main.write_bytes(tg_good + b"\n// substituted\n")
        with self.assertRaisesRegex(AssertionError, "stale or substituted"):
            make_pins.build(temp_root, LANE)
        tg_main.write_bytes(tg_good)
        # Missing decoder manifest/published support input fails closed.
        manifest = temp_root / "toolchain/guest-decoder-v1/manifest.json"
        manifest_bytes = manifest.read_bytes()
        manifest.unlink()
        with self.assertRaisesRegex(AssertionError, "missing source"):
            make_pins.build(temp_root, LANE)
        manifest.write_bytes(manifest_bytes)
        self.assertEqual(make_pins.build(temp_root, LANE), self.pins)

    # ---- warm-only missing-input refusal ----
    def test_warm_only_preflight_and_runner_missing_input_refusal(self):
        root = self.td / "root"
        anchor = self.td / "anchor"
        tool = root / ".bloodos/toolchains/fake-tool"
        out_base = tool / "freestanding-toolchain"
        (root / "toolchain/patches").mkdir(parents=True)
        shutil.copy2(ROOT / "toolchain/patches/blood-freestanding.patch",
                     root / "toolchain/patches/blood-freestanding.patch")
        (root / ".bloodos").mkdir(parents=True)
        (anchor / ".bloodos").mkdir(parents=True)
        (out_base).mkdir(parents=True)
        constants = warm_preflight.default_constants()
        constants["tarball"] = "1" * 64
        constants["seed_archive"] = "2" * 64
        constants["seed_compiler"] = "3" * 64
        key = (f"{constants['patch'][:16]}-{constants['tarball'][:16]}-"
               f"{constants['seed_compiler'][:16]}")
        cache = out_base / key
        (cache / "std-store").mkdir(parents=True)
        blood = cache / "blood"
        blood.write_text("fake warm compiler\n")
        blood.chmod(0o755)
        store = cache / "std-store/sysroot.k2"
        store.write_text("fake warm std store\n")
        constants["compiler"] = warm_preflight.sha256_file(blood)
        constants["std_store"] = warm_preflight.sha256_file(store)
        stamp = cache / "stamp"
        stamp.write_text("\n".join([
            f"patch_sha256={constants['patch']}",
            f"source_tarball_sha256={constants['tarball']}",
            f"seed_archive_sha256={constants['seed_archive']}",
            f"seed_compiler_sha256={constants['seed_compiler']}",
            f"compiler_sha256={constants['compiler']}",
            f"std_store_sysroot_sha256={constants['std_store']}",
        ]) + "\n")
        env = {}
        snapshot = lambda: {p.relative_to(self.td).as_posix(): p.read_bytes()
                            for p in self.td.rglob("*") if p.is_file()}
        before = snapshot()
        ok = warm_preflight.verify_warm(root, anchor, tool, env, constants, out_base)
        self.assertEqual(Path(ok["blood"]), blood)
        self.assertEqual(Path(ok["std_store"]), store.parent)
        self.assertTrue(ok["read_only"] and not ok["cold_provisioning"])
        self.assertEqual(snapshot(), before)

        # Missing cache / stale stamp / tampered hash all refuse with no writes.
        valid_stamp = stamp.read_text()
        valid_compiler = constants["compiler"]
        shutil.rmtree(cache)
        after_delete = snapshot()
        with self.assertRaisesRegex(warm_preflight.PreflightError, "missing verified warm"):
            warm_preflight.verify_warm(root, anchor, tool, env, constants, out_base)
        self.assertEqual(snapshot(), after_delete)
        # Restore then tamper stamp field.
        self._restore_warm_cache(cache, blood, store, stamp, valid_stamp,
                                 constants, valid_compiler)
        stamp.write_text(valid_stamp.replace(
            f"patch_sha256={constants['patch']}", "patch_sha256=" + "0" * 64))
        with self.assertRaisesRegex(warm_preflight.PreflightError, "missing verified warm"):
            warm_preflight.verify_warm(root, anchor, tool, env, constants, out_base)
        # Restore then tamper compiler hash.
        self._restore_warm_cache(cache, blood, store, stamp, valid_stamp,
                                 constants, valid_compiler)
        blood.write_text("tampered warm compiler\n")
        with self.assertRaisesRegex(warm_preflight.PreflightError, "missing verified warm"):
            warm_preflight.verify_warm(root, anchor, tool, env, constants, out_base)
        # Missing patch input refuses.
        shutil.copy2(ROOT / "toolchain/patches/blood-freestanding.patch",
                     root / "toolchain/patches/blood-freestanding.patch")
        (root / "toolchain/patches/blood-freestanding.patch").unlink()
        with self.assertRaisesRegex(warm_preflight.PreflightError, "missing pinned input"):
            warm_preflight.verify_warm(root, anchor, tool, env, constants, out_base)
        # External/private/symlink overrides refused.
        outside = self.td / "outside"
        outside.mkdir()
        with self.assertRaises(warm_preflight.PreflightError):
            warm_preflight.resolve_allowed(outside, [root / ".bloodos"], "BLOODOS_TOOLCHAIN", anchor)
        with self.assertRaises(warm_preflight.PreflightError):
            warm_preflight.resolve_allowed(root / ".bloodos/private/x",
                                           [root / ".bloodos"], "BLOODOS_TOOLCHAIN", anchor)
        (root / ".bloodos/link").symlink_to(root / ".bloodos")
        with self.assertRaises(warm_preflight.PreflightError):
            warm_preflight.resolve_allowed(root / ".bloodos/link", [root / ".bloodos"],
                                           "BLOODOS_TOOLCHAIN", anchor)

        # Real checkout preflight is read-only PASS; runner refuses direct invocation.
        real = warm_preflight.verify_warm(
            ROOT, ROOT, ROOT / ".bloodos/toolchains/bloodos-toolchain", {})
        self.assertTrue(real["stamp_verified"] and real["read_only"])
        runner = LANE / "runner/gated_run.sh"
        runner_text = runner.read_text()
        self.assertNotIn("provision_patched_toolchain.sh", runner_text)
        self.assertIn("warm_preflight.py", runner_text)
        env2 = {k: v for k, v in os.environ.items()
                if k not in ("BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS")}
        proc = subprocess.run([str(runner), "refusal-probe"], cwd=ROOT, env=env2,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("heavy_job.py preflight", proc.stderr)
        self.assertIn("heavy_job.py run --", proc.stderr)
        self.assertFalse((LANE / "run-refusal-probe").exists())
        self.assertFalse((LANE / "evidence/refusal-probe").exists())

    @staticmethod
    def _restore_warm_cache(cache, blood, store, stamp, valid_stamp, constants, valid_compiler):
        shutil.rmtree(cache, ignore_errors=True)
        (cache / "std-store").mkdir(parents=True)
        blood.write_text("fake warm compiler\n")
        blood.chmod(0o755)
        store.write_text("fake warm std store\n")
        constants["compiler"] = valid_compiler
        stamp.write_text(valid_stamp)

    # ---- memory reservation both scratch and trace before first use ----
    def test_reservation_both_windows_before_first_use_and_mutations(self):
        results = reservation_check.run_all(ROOT, LANE)
        self.assertEqual(results["old_layout_gap"]["old_layout_allocated_scratch"], "0x2008000")
        self.assertEqual(results["trace_gap"]["scratch_allocated_but_trace_gap_allocated"],
                         "0x200c000")
        full = results["patched_full_window_exclusion"]
        self.assertEqual(full["first"], "0x103000")
        self.assertEqual(full["scratch_allocated"], 0)
        self.assertEqual(full["trace_allocated"], 0)
        self.assertEqual(full["guest_reserved_pages"], 6)
        self.assertEqual(full["allocated_frames"], full["free_after_reserve"])
        small = results["small_window_allocation_exclusion"]
        self.assertEqual(small["first_alloc"], "0x200e000")
        self.assertEqual(small["realloc"], "0x200e000")
        self.assertEqual((small["scratch_allocated"], small["trace_allocated"]), (0, 0))
        self.assertEqual(results["collision"]["collision_error"], "AlreadyAllocated")
        self.assertEqual(results["exhaustion"]["exhaustion_error"], "OutOfMemory")
        self.assertTrue(results["partial_rollback"]["rollback_mixed_range_unchanged"])
        emitter = results["integrated_emitter_source"]
        self.assertEqual(emitter["guards"], [0, 15])
        self.assertEqual(emitter["scratch_pt_stack_entries"], [8, 9, 10, 11])
        self.assertEqual(emitter["trace_pt_stack_entries"], [12, 13])
        self.assertTrue(emitter["handoff_order_bitmap_scratch_trace_guard"])
        self.assertEqual(emitter["handoff_actual_fixed_order"], [
            "BOOT_VADDR", "PT_VADDR", "STACK_GUARD_VADDR", "HANDOFF_VADDR",
            "BITMAP_VADDR", "GUEST_SCRATCH_VADDR", "GUEST_TRACE_VADDR", "EXC_GUARD_VADDR"])
        gate = results["integrated_guest_gate"]
        self.assertTrue(gate["handoff_check_before_first_scratch_and_trace_use"])
        self.assertEqual(gate["startup_gate_status"], 101)
        self.assertEqual(results["reservation_fixture"]["reserved_windows"], ["scratch", "trace"])
        self.assertEqual(results["archive_scope"]["published_task_guest_and_decoder_bases_unchanged"],
                         len(reservation_check.FROZEN_TASK_GUEST))

        # Emitter/source reservation mutations refused.
        bad_emitter = self.emitter_text.replace(
            "    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_TRACE_VADDR, "
            "size: GUEST_TRACE_BYTES, flags: 0u32 });\n", "")
        with self.assertRaises(source_audit.AuditError):
            source_audit.audit_emitter_reservation(bad_emitter, self.abi)
        reordered = self.emitter_text.replace(
            "    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_SCRATCH_VADDR, "
            "size: GUEST_SCRATCH_BYTES, flags: 0u32 });\n"
            "    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_TRACE_VADDR, "
            "size: GUEST_TRACE_BYTES, flags: 0u32 });\n",
            "    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_TRACE_VADDR, "
            "size: GUEST_TRACE_BYTES, flags: 0u32 });\n"
            "    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_SCRATCH_VADDR, "
            "size: GUEST_SCRATCH_BYTES, flags: 0u32 });\n")
        with self.assertRaises(source_audit.AuditError):
            source_audit.audit_emitter_reservation(reordered, self.abi)

        # Guest gate mutations: drop trace exact check, or run after first use.
        bad_main = self.main_text.replace(
            "        if start == TRACE_VADDR && end == TRACE_END {\n"
            "            exact_trace = true\n"
            "        } else if start < TRACE_END && TRACE_VADDR < end {\n"
            "            return false\n"
            "        }\n", "")
        with self.assertRaises(source_audit.AuditError):
            source_audit.audit_guest_reservation(bad_main, self.abi)
        moved = self.main_text.replace(
            "    let gate: u8 = provide { std.Unsafe } { startup_gate() }\n"
            "    if gate != 0u8 {\n"
            "        return gate\n"
            "    }\n"
            "    // Fill the bounded lower stack window before entering the large scenario frame.\n"
            "    provide { std.Unsafe } { fill_canary() }",
            "    provide { std.Unsafe } { fill_canary() }\n"
            "    let gate: u8 = provide { std.Unsafe } { startup_gate() }\n"
            "    if gate != 0u8 {\n"
            "        return gate\n"
            "    }")
        with self.assertRaises(source_audit.AuditError):
            source_audit.audit_guest_reservation(moved, self.abi)

        # ABI must cover both handoff windows and invariants.
        for key, value in (
            ("guest_check_before_first_trace_use", False),
            ("guest_check_before_first_scratch_use", False),
            ("required_exact_entries", False),
            ("handoff_order", ["bitmap", "trace", "scratch", "exception_guard"]),
        ):
            bad = copy.deepcopy(self.abi)
            bad["handoff_reservations"][key] = value
            with self.assertRaises(trace_lib.TraceError, msg=key):
                trace_lib._validate_abi_invariants(bad)
        bad = copy.deepcopy(self.abi)
        bad["handoff_reservations"]["trace"]["base"] = "0x200d000"
        with self.assertRaises(trace_lib.TraceError):
            trace_lib._validate_abi_invariants(bad)
        bad = copy.deepcopy(self.abi)
        del bad["handoff_reservations"]["trace"]
        with self.assertRaises(trace_lib.TraceError):
            trace_lib._validate_abi_invariants(bad)
        bad = copy.deepcopy(self.abi)
        bad["reserved_memory"]["disjoint_ranges"].append(
            ["0x200c000", "0x200d000", "injected trace overlap"])
        with self.assertRaises(trace_lib.TraceError):
            trace_lib._validate_abi_invariants(bad)

    # ---- all 50 state-derived events ----
    def test_all_50_state_derived_events_and_provenance_mutations(self):
        result = source_audit.audit_integrated_sources(
            ROOT, self.pins, self.abi, self.events)
        self.assertEqual(result["helper_sequence_counts"]["total"], 50)
        self.assertEqual(result["provenance_records_checked"], 50)
        self.assertTrue(result["trace_calls_reference_actual_ops_and_state"])
        self.assertTrue(result["guest_reservation"]["both_exact_ranges_and_partial_overlap_refusal"])
        self.assertEqual(result["emitter_reservation"]["trace_mapped_entries"], [12, 13])

        calls = self.ordered_calls(self.main_text)
        expected = [source_audit.event_helper(e) for e in self.events]
        self.assertEqual([c["name"] for c in calls], expected)
        provenance = source_audit.audit_call_provenance(self.main_text, calls)
        self.assertEqual(provenance["records_checked"], 50)
        self.assertNotIn("guest.trace.block(blocked_c.slot, 77u64)", self.main_text)
        self.assertNotIn("guest.trace.block(blocked_b.slot, 88u64)", self.main_text)
        self.assertIn("let wait_key_c = blocked_wait_key(", self.main_text)
        self.assertIn("let wait_key_b = blocked_wait_key(", self.main_text)

        mutations = [
            ("guest.trace.pick(first.slot, first.generation)",
             "guest.trace.pick(0u64, 1u64)"),
            ("guest.trace.spawn(a.slot, a.generation)",
             "guest.trace.spawn(0u64, 1u64)"),
            ("guest.trace.cancel_wait_error(err is ipc.Failure.AlreadyCancelled)",
             "guest.trace.cancel_wait_error(true)"),
            ("guest.trace.send_error(err is ipc.Failure.RevokedHandle)",
             "guest.trace.send_error(true)"),
            ("guest.trace.cancel_error(err is scheduler.SchedulerError.StaleHandle)",
             "guest.trace.cancel_error(true)"),
            ("guest.trace.pick_error(err is scheduler.SchedulerError.Busy)",
             "guest.trace.pick_error(true)"),
            ("guest.trace.close_error(err is ipc.Failure.TeardownIncomplete)",
             "guest.trace.close_error(true)"),
            ("guest.trace.audit(clean)", "guest.trace.audit(true)"),
            ("guest.trace.block(blocked_c.slot, wait_key_c)",
             "guest.trace.block(blocked_c.slot, 77u64)"),
            ("guest.trace.wake(id.slot, id.generation, wake_key_c)",
             "guest.trace.wake(id.slot, id.generation, 77u64)"),
            ("created.endpoint.id(),\n        created.endpoint.generation(),\n"
             "        created.handle.id(),\n        created.handle.generation(),",
             "1u64,\n        1u64,\n        1u64,\n        1u64,"),
            ("guest.trace.receive(msg.sender.raw(), msg.payload.len, "
             "msg.payload.words[0], msg.payload.words[1])",
             "guest.trace.receive(258u64, 2u64, 4369u64, 8738u64)"),
            ("first_send.id() != 0u64", "true"),
            ("first_payload.len", "2u64"),
            ("let clean = cells[0].sched.audit_ok() && "
             "cells[0].realm.audit().count == 0u64", "let clean = true"),
            (".Some(scheduler.TaskState.Blocked { wait_key }) => wait_key",
             ".Some(scheduler.TaskState.Blocked { wait_key }) => 77u64"),
            ("let sc = cells[0].sched.config()", "let sc_other = cells[0].sched.config()"),
            ("need(err is ipc.Failure.AlreadyCancelled, 55u8)?",
             "need(true, 55u8)?"),
        ]
        for old, new in mutations:
            self.assertIn(old, self.main_text, old)
            text = self.main_text.replace(old, new)
            with self.assertRaises(source_audit.AuditError, msg=old):
                source_audit.audit_call_provenance(text, self.ordered_calls(text))
        bad = self.main_text.replace(
            ".Waiting => guest.trace.wait_status_waiting(),",
            ".Waiting => {}\n        guest.trace.wait_status_waiting(),")
        with self.assertRaises(source_audit.AuditError):
            source_audit.audit_call_provenance(bad, self.ordered_calls(bad))

    # ---- GDB capture sequencing / stale output / breakpoint ----
    def test_gdb_capture_sequence_breakpoint_and_stale_output_refusal(self):
        script = trace_lib.build_gdb_script(45561, Path("/lane/trace.bin"))
        order = [
            script.index("target remote 127.0.0.1:45561"),
            script.index("hbreak *0x100320"),
            script.index("continue"),
            script.index("CAPTURE_RIP=%#lx"),
            script.index("CAPTURE_RAX=%#lx"),
            script.index("CAPTURE_RDX=%#lx"),
            script.index("CAPTURE_RSP=%#lx"),
            script.index("dump binary memory /lane/trace.bin 0x200c000 0x200e000"),
            script.index("detach"),
            script.index("quit"),
        ]
        self.assertEqual(order, sorted(order))
        self.assertEqual(script.count("continue"), 1)
        self.assertLess(script.index("dump binary memory"), script.index("detach"))
        src = (TOOLS / "capture_trace.py").read_text()
        self.assertNotIn("create_connection", src)
        self.assertIn("_port_is_listening", src)
        self.assertIn("/proc/net/tcp", src)
        self.assertIn("reject_stale_capture_artifacts(out_dir)", src)
        self.assertIn("stale trace/capture artifact refused before launch", src)
        self.assertIn("validate_capture_image", src)
        self.assertIn("artifact substitution refused", src)
        self.assertIn("captured image changed during run", src)

        # Independently confirm fixed out breakpoint 0x100320 in the published v3 image.
        img = (ROOT / "boot/out/v3/boot-image.elf").read_bytes()
        phoff = struct.unpack_from("<I", img, 28)[0]
        phent, phnum = struct.unpack_from("<HH", img, 42)
        at = None
        for i in range(phnum):
            p_type, p_off, p_va, _pa, p_filesz, _ms, _fl, _al = struct.unpack_from(
                "<IIIIIIII", img, phoff + i * phent)
            if p_type == 1 and p_va <= 0x100320 < p_va + p_filesz:
                at = p_off + (0x100320 - p_va)
        self.assertIsNotNone(at)
        self.assertEqual(img[at], 0xef, "0x100320 must be out dx,eax")
        self.assertEqual(img[at - 7:at + 1], bytes.fromhex("0fb6c066ba0105ef"))
        # Emitter overlay source retains the same call -> movzx -> mov dx,0x501 -> out bytes.
        for seq in ("push_bytes([0xffu8, 0xd0u8]);",
                    "push_bytes([0x0fu8, 0xb6u8, 0xc0u8]);",
                    "push_bytes([0x66u8, 0xbau8, 0x01u8, 0x05u8]);",
                    "push_byte(0xefu8);"):
            self.assertIn(seq, self.emitter_text)
        call_idx = self.emitter_text.index("push_bytes([0xffu8, 0xd0u8]);")
        self.assertLess(call_idx, self.emitter_text.index("push_byte(0xefu8);", call_idx))

        out = self.td / "capture-out"
        out.mkdir()
        stale = out / "trace.bin"
        stale.write_bytes(self.blob)
        before = stale.read_bytes()
        with self.assertRaises(trace_lib.TraceError) as cm:
            capture_trace.reject_stale_capture_artifacts(out)
        self.assertEqual(cm.exception.kind, "stale_capture")
        self.assertEqual(stale.read_bytes(), before)
        stale.unlink()
        (out / "gdb.log").symlink_to(out)
        with self.assertRaises(trace_lib.TraceError):
            capture_trace.reject_stale_capture_artifacts(out)
        (out / "gdb.log").unlink()
        (out / "trace.bin").mkdir()
        with self.assertRaises(trace_lib.TraceError):
            capture_trace.reject_stale_capture_artifacts(out)
        (out / "trace.bin").rmdir()

        # Stale file refuses before QEMU launch/Popen.
        stale.write_bytes(self.blob)
        image = self.td / "fresh-image.elf"
        image.write_bytes(b"fresh image fixture\n")
        fake_ver = subprocess.CompletedProcess(
            ["qemu"], 0, stdout="QEMU emulator version 10.2.1 test\n", stderr="")
        with mock.patch.object(capture_trace.subprocess, "run", return_value=fake_ver), \
                mock.patch.object(capture_trace.shutil, "which", return_value="/bin/gdb"), \
                mock.patch.object(capture_trace.subprocess, "Popen",
                                  side_effect=AssertionError("Popen must not run")):
            with self.assertRaises(trace_lib.TraceError) as cm:
                capture_trace.run_capture(ROOT, LANE / "pins.json", image, out)
            self.assertEqual(cm.exception.kind, "stale_capture")

        # Mocked end-to-end sequencing (no QEMU/GDB/wait executed).
        fresh_out = self.td / "fresh-out"
        events = []

        class FakeProc:
            def __init__(self):
                self.rc = None

            def poll(self):
                return self.rc

            def wait(self, timeout=None):
                events.append("qemu_wait")
                self.rc = 179
                return 179

            def terminate(self):
                pass

            def kill(self):
                pass

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                events.append("qemu_version")
                return fake_ver
            events.append("gdb_run")
            (fresh_out / "trace.bin").write_bytes(self.blob)
            return subprocess.CompletedProcess(cmd, 0, stdout=self.gdb_log, stderr="")

        def fake_popen(cmd, **kwargs):
            events.append("popen")
            return FakeProc()

        def fake_wait(port, timeout, proc=None):
            events.append("wait_for_port")
            return True

        image_sha = capture_trace.file_sha256(image)
        with mock.patch.object(capture_trace.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(capture_trace.shutil, "which", return_value="/bin/gdb"), \
                mock.patch.object(capture_trace.subprocess, "Popen", side_effect=fake_popen), \
                mock.patch.object(capture_trace, "wait_for_port", side_effect=fake_wait):
            report = capture_trace.run_capture(
                ROOT, LANE / "pins.json", image, fresh_out,
                expect_image_sha256=image_sha)
        self.assertEqual(events[0], "qemu_version")
        self.assertEqual(events[1:], ["popen", "wait_for_port", "gdb_run", "qemu_wait"])
        self.assertEqual(report["raw_qemu_exit"], 179)
        self.assertEqual(report["guest_status"], 89)
        self.assertEqual(report["trace"]["observed_events"], 50)
        self.assertEqual(report["artifact"]["image_sha256"], image_sha)
        self.assertTrue(report["preservation"]["static_stack"]["status"] == "UNKNOWN")
        self.assertTrue((fresh_out / "capture.json").is_file())

        # Artifact substitution: mismatch or frozen published artifact refused before launch.
        with self.assertRaises(trace_lib.TraceError) as cm:
            capture_trace.validate_capture_image(image, "0" * 64)
        self.assertEqual(cm.exception.kind, "artifact")
        frozen_img = ROOT / "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-image.elf"
        with self.assertRaises(trace_lib.TraceError) as cm:
            capture_trace.validate_capture_image(frozen_img)
        self.assertEqual(cm.exception.kind, "artifact")
        self.assertIn("artifact substitution refused", str(cm.exception))

    # ---- artifact substitution + frozen task guest ----
    def test_artifact_substitution_in_comparison_and_frozen_artifacts(self):
        temp_root = self.td / "frozen-root"
        copy_frozen_task_guest(temp_root)
        good = preserve.verify_frozen_task_guest(temp_root, self.abi)
        self.assertEqual(good["static_stack"]["status"], "UNKNOWN")
        payload = temp_root / "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-payload.elf"
        good_bytes = payload.read_bytes()
        payload.write_bytes(good_bytes + b"\x00")
        with self.assertRaises(preserve.CheckError):
            preserve.verify_frozen_task_guest(temp_root, self.abi)
        payload.write_bytes(good_bytes)
        # Swapping published artifacts is rejected by fixed hash.
        guard_payload = temp_root / (
            "boot/task-guest-v1/overlay/guest/artifacts/guest-guard-payload.elf")
        guard_bytes = guard_payload.read_bytes()
        payload.write_bytes(guard_bytes)
        with self.assertRaises(preserve.CheckError):
            preserve.verify_frozen_task_guest(temp_root, self.abi)
        payload.write_bytes(good_bytes)
        qemu_log = temp_root / "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-status.txt"
        qemu_log.unlink()
        with self.assertRaises(preserve.CheckError):
            preserve.verify_frozen_task_guest(temp_root, self.abi)
        qemu_log.write_text((ROOT / "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-status.txt").read_text())

        ghost = b"non-frozen image fixture\n"
        sha = trace_lib.sha256_bytes(ghost)
        report = compare_oracle.run_comparison(
            ROOT, self.pins, self.blob, self.gdb_log, self.raw_token,
            scope="synthetic fixture comparison", qemu_executed=False,
            gdb_executed=False, instrumentation_built=False,
            artifact={"image_sha256": sha, "basename": "fixture.elf"},
            expected_image_sha256=sha)
        self.assertEqual(report["artifact"]["image_sha256"], sha)
        self.assertTrue(report["artifact_substitution_refused"])
        with self.assertRaises(trace_lib.TraceError) as cm:
            compare_oracle.run_comparison(
                ROOT, self.pins, self.blob, self.gdb_log, self.raw_token,
                scope="synthetic fixture comparison", qemu_executed=False,
                gdb_executed=False, instrumentation_built=False,
                artifact={"image_sha256": sha, "basename": "fixture.elf"},
                expected_image_sha256="f" * 64)
        self.assertEqual(cm.exception.kind, "artifact")
        frozen_sha = preserve.EXPECTED_FROZEN_ARTIFACTS["guest-tasks-image.elf"]
        with self.assertRaises(trace_lib.TraceError) as cm:
            compare_oracle.run_comparison(
                ROOT, self.pins, self.blob, self.gdb_log, self.raw_token,
                scope="synthetic fixture comparison", qemu_executed=False,
                gdb_executed=False, instrumentation_built=False,
                artifact={"image_sha256": frozen_sha, "basename": "guest-tasks-image.elf"})
        self.assertEqual(cm.exception.kind, "artifact")
        with self.assertRaises(trace_lib.TraceError) as cm:
            compare_oracle.run_comparison(
                ROOT, self.pins, self.blob, self.gdb_log, self.raw_token,
                scope="synthetic fixture comparison", qemu_executed=False,
                gdb_executed=False, instrumentation_built=False,
                expected_image_sha256=sha)
        self.assertEqual(cm.exception.kind, "artifact")

    # ---- stale trace blob / codec rejection ----
    def test_stale_trace_rejection_and_codec_mutations(self):
        # Stale/unfinalized trace with valid header checksum is refused.
        self.words[4] = 0
        self.recompute_header()
        self.assert_kind("missing", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        # Nonzero stale unused slot or padding refused.
        self.words[3] = 49
        self.recompute_header()
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        self.words[self.codec.max_used_words + 3] = 0xdeadbeef
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        # Event omission tail/middle/unfinalized.
        self.assert_kind("missing", lambda: trace_lib.compare_capture(
            self.codec.encode_trace(self.events[:49]), self.gdb_log,
            self.raw_token, self.events, self.abi))
        middle = self.events[:24] + self.events[25:]
        self.assert_kind("missing", lambda: trace_lib.compare_capture(
            self.codec.encode_trace(middle), self.gdb_log, self.raw_token,
            self.events, self.abi))
        # Ordering swaps/duplicates/rotation.
        self.words = list(self.words_snapshot())
        self.words[8 + 5 * 16:8 + 6 * 16], self.words[8 + 6 * 16:8 + 7 * 16] = (
            self.words[8 + 6 * 16:8 + 7 * 16], self.words[8 + 5 * 16:8 + 6 * 16])
        self.assert_kind("reordered", lambda: self.codec.decode_trace(pack_words(self.words)))
        rotated = self.events[1:] + self.events[:1]
        self.assert_kind("reordered", lambda: self.codec.compare_events(
            self.codec.decode_trace(self.codec.encode_trace(rotated))["events"],
            self.events))
        self.words = list(self.words_snapshot())
        self.words[8 + 6 * 16 + 1] = 5
        self.recompute_record(6)
        self.assert_kind("reordered", lambda: self.codec.decode_trace(pack_words(self.words)))
        # Incomplete/truncated/torn digest/uncommitted count/missing magic.
        self.assert_kind("malformed", lambda: self.codec.decode_trace(self.blob[:-8]))
        self.words = list(self.words_snapshot())
        self.words[8 + 49 * 16 + 15] = 0
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        self.words[8 + 24 * 16] = 0
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        # Checksum/header/reserved/fabricated semantic record.
        self.words = list(self.words_snapshot())
        self.words[7] ^= 1
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        self.words[8 + 10 * 16 + 15] ^= 1
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        self.words[8 + 10 * 16 + 12] = 1
        self.recompute_record(10)
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        self.words[6] = 1
        self.recompute_header()
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        self.words = list(self.words_snapshot())
        self.words[8 + 3 * 16] ^= 1
        self.recompute_record(3)
        self.assert_kind("fabricated", lambda: self.codec.decode_trace(pack_words(self.words)))
        fabricated = [list(e) for e in self.events]
        fabricated[7] = ["grant", "send", 2, 1, 258]
        fabricated[8] = ["grant", "receive", 3, 1, 258]
        self.assert_kind("fabricated", lambda: self.codec.compare_events(
            self.codec.decode_trace(self.codec.encode_trace(fabricated))["events"],
            self.events))

    # ---- GDB log / raw status decoding ----
    def test_gdb_log_and_raw_status_decode_refusals(self):
        parsed = trace_lib.parse_gdb_capture_log(self.gdb_log)
        self.assertEqual(parsed, {"rip": 0x100320, "rax": 89, "rdx": 0x501,
                                  "rsp": 0x2004ff0})
        with self.assertRaises(trace_lib.TraceError):
            trace_lib.parse_gdb_capture_log(
                self.gdb_log.replace("CAPTURE_RSP=0x2004ff0\n", ""))
        with self.assertRaises(trace_lib.TraceError):
            trace_lib.parse_gdb_capture_log(self.gdb_log + "CAPTURE_RAX=0x59\n")
        bad_rip = self.gdb_log.replace("CAPTURE_RIP=0x100320", "CAPTURE_RIP=0x100321")
        self.assert_kind("exit", lambda: trace_lib.compare_capture(
            self.blob, bad_rip, self.raw_token, self.events, self.abi))
        raw_rax = self.gdb_log.replace("CAPTURE_RAX=0x59", "CAPTURE_RAX=0xb3")
        self.assert_kind("exit", lambda: trace_lib.compare_capture(
            self.blob, raw_rax, self.raw_token, self.events, self.abi))
        bad_rdx = self.gdb_log.replace("CAPTURE_RDX=0x501", "CAPTURE_RDX=0x502")
        self.assert_kind("exit", lambda: trace_lib.compare_capture(
            self.blob, bad_rdx, self.raw_token, self.events, self.abi))

        passing = trace_lib.decode_qemu_exit(179, gdb_rax=89, gdb_rdx=0x501)
        self.assertEqual((passing["raw_qemu_exit"], passing["guest_status"]), (179, 89))
        self.assertEqual(passing["stack_bucket_bytes"], 12800)
        self.assertEqual(passing["stack_measured_bounds"], [12289, 12800])
        self.assertEqual(trace_lib.decode_qemu_exit(89)["guest_status"], 44)
        guard = trace_lib.decode_qemu_exit(135)
        self.assertEqual((guard["raw_qemu_exit"], guard["guest_status"]), (135, 67))
        failure = trace_lib.decode_qemu_exit(129)
        self.assertEqual((failure["raw_qemu_exit"], failure["guest_status"]), (129, 64))
        self.assertNotEqual(failure["raw_qemu_exit"], failure["guest_status"])
        with self.assertRaises(trace_lib.TraceError):
            trace_lib.decode_qemu_exit(129, gdb_rax=129, gdb_rdx=0x501)
        for raw in (0, 2, 178, 180, 256, -1, True):
            with self.assertRaises(trace_lib.TraceError):
                trace_lib.decode_qemu_exit(raw)
        for token in ("signal:9", "timeout", "exit:180", "exit:", "garbage"):
            with self.assertRaises(trace_lib.TraceError):
                trace_lib.parse_status_token(token)
        self.assertEqual(trace_lib.parse_status_token(
            "exit:179", expected_raw=179, expected_status=89)["guest_status"], 89)
        with self.assertRaises(trace_lib.TraceError):
            trace_lib.parse_status_token("exit:89", expected_raw=179)

    # ---- static stack UNKNOWN / report / status / public safety ----
    def test_static_stack_unknown_and_gated_command_docs(self):
        preserved = preserve.verify_preserved(ROOT, abi=self.abi)
        self.assertEqual(preserved["status"], "PASS")
        self.assertTrue(preserved["trace_reservation"]["overlap_free"])
        self.assertTrue(preserved["trace_reservation"]["scratch_and_trace_handoff_reserved"])
        self.assertEqual(preserved["trace_reservation"]["disjoint_ranges_checked"], 7)
        self.assertEqual(preserved["static_stack"]["status"], "UNKNOWN")
        self.assertFalse(preserved["static_stack"]["full_stack_safety_pass"])
        self.assertFalse(preserved["static_stack"]["runtime_trace_resolves_static_unknown"])
        self.assertEqual(preserved["frozen_qemu_evidence"]["guest_raw_qemu_exit"], 179)
        self.assertEqual(preserved["frozen_qemu_evidence"]["guest_status"], 89)

        payload = ROOT / "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-payload.elf"
        layout = LANE / "overlay/stack/v3-guest.json"
        stackcheck = ROOT / "boot/task-guest-v1/tools/stackcheck.py"
        out_json = self.td / "stack.json"
        env = dict(os.environ)
        env.update({"TMPDIR": str(self.td), "TMP": str(self.td), "TEMP": str(self.td),
                    "PYTHONDONTWRITEBYTECODE": "1"})
        env.pop("BLOOD_CACHE_DIR", None)
        env.pop("BLOOD_PKG_CACHE", None)
        proc = subprocess.run(
            [sys.executable, "-B", str(stackcheck), str(payload),
             "--layout", str(layout), "--expect-sha256",
             "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2",
             "--json", str(out_json)],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=120)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        stack = json.loads(out_json.read_text())
        self.assertEqual(stack["status"], "UNKNOWN")
        self.assertIs(stack.get("full_stack_safety_pass", False), False)
        self.assertIn("unresolved_reachable_stack_or_call_unknown", str(stack))
        # Forged PASS stack JSON refused for built-artifact verification.
        forged = self.td / "forged-stack.json"
        stack["status"] = "PASS"
        forged.write_text(json.dumps(stack))
        arts = ROOT / "boot/task-guest-v1/overlay/guest/artifacts"
        with self.assertRaises(preserve.CheckError):
            preserve.verify_built_artifacts(
                self.abi, arts / "guest-tasks-image.elf",
                arts / "guest-tasks-payload.elf", arts / "guest-guard-image.elf",
                arts / "guest-guard-payload.elf", forged)

        runner = (LANE / "runner/gated_run.sh").read_text()
        for needle in (
            "heavy_job.py preflight",
            "heavy_job.py run --",
            "heavy_gate_verified",
            "warm_preflight.py",
            "reject",
            "capture_trace.py\" capture",
            "--expect-image-sha256",
            "scratch_and_trace_handoff_reserved",
            "exit:179",
            "UNKNOWN",
            "STACK_RC\" -eq 2",
            "reservation-image.elf\" 201",
            "guest-guard-image.elf\" 135",
        ):
            self.assertIn(needle, runner)
        self.assertNotIn("provision_patched_toolchain.sh", runner)
        syntax = subprocess.run(["bash", "-n", str(LANE / "runner/gated_run.sh")],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        status = (LANE / "STATUS.md").read_text()
        exact = (
            "python3 -B coordination/scripts/heavy_job.py preflight\n"
            "python3 -B coordination/scripts/heavy_job.py run -- \\\n"
            "  ./boot/task-trace-v1/runner/gated_run.sh <label>"
        )
        self.assertIn(exact, status)
        report_words = (LANE / "REPORT.md").read_text().split()
        self.assertLessEqual(len(report_words), 85)
        self.assertIn("UNKNOWN", (LANE / "REPORT.md").read_text())

        # Public-safe host path and binary scan. Frozen historical evidence preserves
        # `.bloodos/work` references from its original manifest; live files must never
        # reference sibling lanes or any scratch path outside team-trace-integration.
        sensitive = re.compile(
            r"(?<![A-Za-z0-9._-])/(?:home/[A-Za-z0-9._-]+|Users/|root/)")
        work_ref = re.compile(r"\.bloodos/work/([A-Za-z0-9_.-]+)")
        forbidden = ("team-trace-" + "ready", "team-trace-" + "review",
                     "team-task-" + "trace")
        for path in sorted(LANE.rglob("*")):
            if not path.is_file() or path.is_symlink() or path.suffix in (".bin", ".elf"):
                continue
            rel = path.relative_to(LANE)
            if any(part in ("tmp", "stage", "__pycache__") for part in rel.parts):
                continue
            if rel.parts[:2] == ("evidence", "frozen-team-trace-public"):
                self.assertIsNone(sensitive.search(path.read_text(errors="replace")),
                                  f"private host path in historical {rel}")
                continue
            text = path.read_text(errors="replace")
            self.assertIsNone(sensitive.search(text), f"private host path in {rel}")
            for token in forbidden:
                self.assertNotIn(token, text, f"private sibling token {token} in {rel}")
            for match in work_ref.finditer(text):
                self.assertEqual(match.group(1), "team-trace-integration",
                                 f"unapproved scratch work reference in {rel}")


if __name__ == "__main__":
    unittest.main()
