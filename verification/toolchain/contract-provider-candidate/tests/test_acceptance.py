#!/usr/bin/env python3
"""Synthetic failure-path tests for the contract acceptance harness.

No compiler, build, QEMU, heavy scope, Git write, provisioning, network, or
external scratch is used. The current blocked candidate must be refused; all
other cases are disposable synthetic refusal paths under lane scratch.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LANE = Path(__file__).resolve().parent.parent
ROOT = LANE.parents[2]
SCRATCH_BASE = Path(
    os.environ.get(
        "BLOODOS_CONTRACT_TEST_SCRATCH",
        str(ROOT / ".bloodos/tmp/contract-provider-acceptance-tests"),
    )
)
sys.path.insert(0, str(LANE))
import acceptance as A  # noqa: E402
import fixtures as F  # noqa: E402

CANDIDATE = ROOT / "toolchain/contract-provider-candidate"
JOURNAL = ROOT / "boot/journal-guest-v1"
WX_SUCCESS_LINE = (
    "emitted_wx_static_ok: full no-W+X, effective permissions, page tables, "
    "GDT/TSS/IDT, handoff v2 ranges (real/fixture mode)"
)


def scratch_temp(prefix: str) -> tempfile.TemporaryDirectory:
    if not SCRATCH_BASE.is_absolute():
        raise RuntimeError("test scratch base must be absolute")
    text = os.path.normpath(str(SCRATCH_BASE))
    if text != str(SCRATCH_BASE) or os.path.realpath(text) != text:
        raise RuntimeError("test scratch base must be canonical without symlinks")
    try:
        rel = Path(text).relative_to(ROOT / ".bloodos")
    except ValueError as exc:
        raise RuntimeError("test scratch base must stay under checkout .bloodos") from exc
    if len(rel.parts) < 2 or rel.parts[0] not in ("tmp", "work") or "private" in rel.parts:
        raise RuntimeError("test scratch base must stay under checkout .bloodos/{tmp,work}")
    if SCRATCH_BASE.is_symlink():
        raise RuntimeError("test scratch base must not be a symlink")
    SCRATCH_BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    if SCRATCH_BASE.is_symlink() or not SCRATCH_BASE.is_dir():
        raise RuntimeError("invalid test scratch base")
    return tempfile.TemporaryDirectory(prefix=prefix, dir=str(SCRATCH_BASE))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_file(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha(data)


def make_synthetic_accepted_copy(dest: Path) -> Path:
    """Create a disposable synthetic accepted-package copy for refusal probes."""
    dest.mkdir(parents=True, exist_ok=True)
    pkg = dest / "candidate"
    shutil.copytree(CANDIDATE, pkg)
    mc = "a1" * 32
    ms = "b2" * 32
    evidence = pkg / "evidence/synthetic-contract-log.txt"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text("synthetic failure-path probe, not validation evidence\n")
    receipt_rel = "evidence/synthetic-gated-receipt.json"
    receipt = {
        "schema": A.WANT_GATED_SCHEMA,
        "status": "passed",
        "heavy_job_gated": True,
        "package_version": A.WANT_PACKAGE_VERSION,
        "candidate_delta_sha256": A.WANT_DELTA,
        "source_tarball_sha256": A.WANT_TARBALL,
        "tracked_baseline_patch_sha256": A.WANT_BASELINE_PATCH,
        "measured_compiler_sha256": mc,
        "measured_std_store_sha256": ms,
        "evidence": [
            {"path": "evidence/synthetic-contract-log.txt", "sha256": sha(evidence.read_bytes())}
        ],
    }
    receipt_path = pkg / receipt_rel
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
    manifest_path = pkg / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["acceptance"] = {
        "status": "accepted_with_measured_hashes_and_gated_validation",
        "active_toolchain_modified": False,
        "owner_activation_performed": False,
        "requires_new_measured_compiler_std": True,
        "requires_gated_validation": True,
        "measured_compiler_sha256": mc,
        "measured_std_store_sha256": ms,
        "warm_compiler_sha256_rejected": A.WANT_WARM_COMPILER,
        "warm_std_store_sha256_rejected": A.WANT_WARM_STD,
        "gated_validation": {
            "status": "passed",
            "evidence_path": receipt_rel,
            "evidence_sha256": sha(receipt_path.read_bytes()),
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return pkg


def fake_elf(*, elf_ok: bool = True, trap: bool = True, blame: bool = True, libc: bool = False) -> bytes:
    data = bytearray(64)
    if elf_ok:
        data[:5] = b"\x7fELF\x02"
        data[5] = 1
        data[16:18] = (2).to_bytes(2, "little")
    if libc:
        data.extend(b"libc.so.6")
    if trap:
        data.extend(A.TRAP_STUB_REQUIRES)
    if blame:
        data.extend(A.BLAME_STUB)
    return bytes(data)


def disassemblable_elf(code: bytes) -> bytes:
    """Build a minimal ELF64 ET_EXEC with a .text section for objdump checks."""
    text_off = 0x100
    shstr_off = 0x200
    shoff = 0x300
    names = b"\x00.text\x00.shstrtab\x00"
    if text_off + len(code) > shstr_off or shstr_off + len(names) > shoff:
        raise ValueError("synthetic ELF code too large")
    buf = bytearray(shoff + 3 * 64)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        2,
        62,
        1,
        0x400100,
        0,
        shoff,
        0,
        64,
        56,
        0,
        64,
        3,
        2,
    )
    buf[text_off:text_off + len(code)] = code
    buf[shstr_off:shstr_off + len(names)] = names
    struct.pack_into(
        "<IIQQQQIIQQ", buf, shoff + 64, 1, 1, 6, 0x400100, text_off, len(code), 0, 0, 16, 0
    )
    struct.pack_into(
        "<IIQQQQIIQQ", buf, shoff + 128, 7, 3, 0, 0, shstr_off, len(names), 0, 0, 1, 0
    )
    return bytes(buf)


def make_bound_acceptance_result(work: Path):
    """Create a fully bound synthetic positive result for refusal mutations."""
    if work.exists():
        shutil.rmtree(work)
    artifacts = work / "artifacts"
    logs = work / "logs"
    artifacts.mkdir(parents=True)
    logs.mkdir(parents=True)
    recovery = (ROOT / "components/recovery/recovery.blood").read_bytes()
    tests = (ROOT / "components/recovery/recovery_tests.blood").read_bytes()
    pins = json.loads((JOURNAL / "pins.json").read_text())
    manifest = json.loads((CANDIDATE / "manifest.json").read_text())
    files, fixture_manifest = F.build_files(recovery, tests, pins, manifest)
    identity = F.fixture_identity(files)
    mc = "a1" * 32
    ms = "b2" * 32
    entries = {}
    tokens = {"valid": "exit:181", "invalid_short": "exit:11", "invalid_long": "exit:11"}
    for idx, name in enumerate(("valid", "invalid_short", "invalid_long")):
        token = tokens[name]
        payload_path = artifacts / f"{name}-payload.elf"
        image_path = artifacts / f"{name}-image.elf"
        payload_path.write_bytes(
            disassemblable_elf(A.TRAP_STUB_REQUIRES + A.BLAME_STUB + b"\x90" * (idx + 1))
        )
        image_path.write_bytes(f"synthetic-image-{name}\n".encode())
        qlog = logs / f"qemu-wrapper-{name}.log"
        qlog.write_text(f"rc=0\n{token}\n")
        wxlog = logs / f"wx-{name}.log"
        wxlog.write_text(f"rc=0\n{WX_SUCCESS_LINE}\n")
        evaluated = A.evaluate_contract_status(name, token)
        meta = fixture_manifest["fixtures"][name]
        entries[name] = {
            **evaluated,
            "fixture_identity_sha256": identity["identity_sha256"],
            "fixture_files": meta["files"],
            "body_sha256": meta["body_sha256"],
            "payload_sha256": sha(payload_path.read_bytes()),
            "image_sha256": sha(image_path.read_bytes()),
            "qemu_log_sha256": sha(qlog.read_bytes()),
            "wx_log_sha256": sha(wxlog.read_bytes()),
            "payload_static": dict(A.PAYLOAD_STATIC_OK),
        }
    result = {
        "schema": A.RESULT_SCHEMA,
        "scope": "gated-contract-toolchain-acceptance",
        "status": "passed",
        "candidate_acceptance": "accepted_with_measured_hashes_and_gated_validation",
        "compiler_sha256": mc,
        "std_store_sha256": ms,
        "journal_pins_verified": True,
        "fixture_identity": identity,
        "fixture_identity_sha256": identity["identity_sha256"],
        "fixture_manifest_sha256": identity["manifest_sha256"],
        "fixtures_verified": 3,
        "activation_performed": False,
        "harness_cold_provisioning_performed": False,
        "toolchain_from_cold_provisioning": False,
        "fixtures": entries,
        "trap_contract": {
            "requires_violation_trap_code": F.REQUIRES_VIOLATION_TRAP_CODE,
            "invalid_short": "exit:11",
            "invalid_long": "exit:11",
            "valid": "exit:181",
        },
    }
    return result, fixture_manifest, identity, artifacts, logs


def validate_bound_result(result, fixture_manifest, identity, artifacts, logs) -> None:
    A.validate_acceptance_result(
        result,
        fixture_manifest=fixture_manifest,
        fixture_identity=identity,
        artifacts_dir=artifacts,
        logs_dir=logs,
    )


class CurrentCandidateRefusalTests(unittest.TestCase):
    def test_current_candidate_is_refused_by_identity_gate(self):
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_candidate_package(CANDIDATE)
        self.assertIn("blocked_pending_cold_build_and_gated_validation", str(ctx.exception))
        self.assertIn("measured hashes null", str(ctx.exception))

    def test_current_candidate_cli_refuses_without_scratch_or_pass(self):
        scratch = SCRATCH_BASE / "refusal-must-not-exist"
        if scratch.exists():
            shutil.rmtree(scratch)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for extra in (
            [],
            ["--preflight-only"],
            ["--preflight-only", "--toolchain-cache", ".bloodos/toolchains/not-provisioned"],
        ):
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LANE / "acceptance.py"),
                    "--root",
                    str(ROOT),
                    "--scratch",
                    str(scratch),
                    *extra,
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=extra)
            self.assertIn("acceptance: REFUSED:", proc.stderr)
            self.assertIn("blocked_pending_cold_build_and_gated_validation", proc.stderr)
            self.assertIn("measured hashes null", proc.stderr)
            self.assertNotIn("acceptance: PASS", proc.stdout)
            self.assertFalse(scratch.exists(), msg=extra)


class CandidateIdentityFailureTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = scratch_temp(".probe-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_missing_measured_hashes_rejected(self):
        pkg = make_synthetic_accepted_copy(self.tmp)
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["measured_compiler_sha256"] = None
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_candidate_package(pkg)
        self.assertIn("compiler hash missing or invalid", str(ctx.exception))

    def test_warm_baseline_hash_rejected(self):
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_measured_pair(A.WANT_WARM_COMPILER, "b2" * 32)
        self.assertIn("old warm baseline pin", str(ctx.exception))
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_measured_pair("a1" * 32, A.WANT_WARM_STD)
        self.assertIn("old warm baseline pin", str(ctx.exception))

    def test_equal_or_warm_receipt_hashes_rejected(self):
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_measured_pair("a1" * 32, "a1" * 32)
        self.assertIn("not distinct", str(ctx.exception))
        pkg = make_synthetic_accepted_copy(self.tmp)
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["measured_compiler_sha256"] = A.WANT_WARM_COMPILER
        manifest["acceptance"]["measured_std_store_sha256"] = "b2" * 32
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_candidate_package(pkg)
        self.assertIn("old warm baseline pin", str(ctx.exception))

    def test_gated_receipt_binding_schema_and_evidence_failures_rejected(self):
        cases = []

        # Legacy v1 schema.
        pkg = make_synthetic_accepted_copy(self.tmp / "schema")
        receipt = pkg / "evidence/synthetic-gated-receipt.json"
        data = json.loads(receipt.read_text())
        data["schema"] = "bloodos.contract-provider-candidate.gated-validation.v1"
        receipt.write_text(json.dumps(data, indent=2) + "\n")
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["gated_validation"]["evidence_sha256"] = sha(receipt.read_bytes())
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        cases.append((pkg, "schema"))

        # Stale delta binding.
        pkg = make_synthetic_accepted_copy(self.tmp / "binding")
        receipt = pkg / "evidence/synthetic-gated-receipt.json"
        data = json.loads(receipt.read_text())
        data["candidate_delta_sha256"] = "0" * 64
        receipt.write_text(json.dumps(data, indent=2) + "\n")
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["gated_validation"]["evidence_sha256"] = sha(receipt.read_bytes())
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        cases.append((pkg, "candidate_delta_sha256 binding"))

        # Missing evidence file reference.
        pkg = make_synthetic_accepted_copy(self.tmp / "missing-evidence")
        receipt = pkg / "evidence/synthetic-gated-receipt.json"
        data = json.loads(receipt.read_text())
        data["evidence"] = []
        receipt.write_text(json.dumps(data, indent=2) + "\n")
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["gated_validation"]["evidence_sha256"] = sha(receipt.read_bytes())
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        cases.append((pkg, "evidence references must be non-empty"))

        # Evidence hash mismatch.
        pkg = make_synthetic_accepted_copy(self.tmp / "mismatch-evidence")
        receipt = pkg / "evidence/synthetic-gated-receipt.json"
        data = json.loads(receipt.read_text())
        data["evidence"][0]["sha256"] = "0" * 64
        receipt.write_text(json.dumps(data, indent=2) + "\n")
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["gated_validation"]["evidence_sha256"] = sha(receipt.read_bytes())
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        cases.append((pkg, "hash mismatch"))

        # Self-referential receipt evidence.
        pkg = make_synthetic_accepted_copy(self.tmp / "self-ref")
        receipt = pkg / "evidence/synthetic-gated-receipt.json"
        data = json.loads(receipt.read_text())
        data["evidence"] = [
            {
                "path": "evidence/synthetic-gated-receipt.json",
                "sha256": sha(receipt.read_bytes()),
            }
        ]
        receipt.write_text(json.dumps(data, indent=2) + "\n")
        manifest_path = pkg / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["acceptance"]["gated_validation"]["evidence_sha256"] = sha(receipt.read_bytes())
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        cases.append((pkg, "self-referential"))

        for pkg, needle in cases:
            with self.assertRaises(A.AcceptanceRefusal, msg=needle) as ctx:
                A.validate_candidate_package(pkg)
            self.assertIn(needle, str(ctx.exception))

    def test_package_delta_and_provisioner_tamper_rejected(self):
        pkg = make_synthetic_accepted_copy(self.tmp)
        delta = pkg / "patches/candidate-delta.patch"
        delta.write_bytes(delta.read_bytes() + b"\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_candidate_package(pkg)
        self.assertIn("delta patch hash mismatch", str(ctx.exception))

        pkg2 = make_synthetic_accepted_copy(self.tmp / "prov")
        manifest_path = pkg2 / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["production_provisioner"]["sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_candidate_package(pkg2)
        self.assertIn("production provisioner identity mismatch", str(ctx.exception))


class JournalIdentityFailureTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = scratch_temp(".journal-")
        self.tmp = Path(self.tmp_obj.name)
        self.manifest = json.loads((CANDIDATE / "manifest.json").read_text())

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_published_blocked_journal_identity_validates_read_only(self):
        pins = A.validate_journal_package(ROOT, JOURNAL, self.manifest)
        self.assertEqual(pins["layout"]["expected_qemu_exit"], 181)

    def test_tampered_journal_staging_pins_and_blocker_record_rejected(self):
        journal = self.tmp / "journal"
        shutil.copytree(JOURNAL, journal)

        staged = journal / "staging/guest/recovery.blood"
        staged.write_bytes(staged.read_bytes() + b"\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_journal_package(ROOT, journal, self.manifest)
        self.assertIn("differs from published source", str(ctx.exception))

        journal2 = self.tmp / "journal2"
        shutil.copytree(JOURNAL, journal2)
        pins_path = journal2 / "pins.json"
        pins = json.loads(pins_path.read_text())
        pins["files"]["components/recovery/recovery.blood"]["sha256"] = "0" * 64
        pins_path.write_text(json.dumps(pins, indent=2) + "\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_journal_package(ROOT, journal2, self.manifest)
        self.assertIn("journal pin mismatch", str(ctx.exception))

        journal3 = self.tmp / "journal3"
        shutil.copytree(JOURNAL, journal3)
        failed = journal3 / "evidence/failed-attempt.txt"
        failed.write_text("no blocker mention\n")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_journal_package(ROOT, journal3, self.manifest)
        self.assertIn("failed-attempt record identity mismatch", str(ctx.exception))

    def test_stale_failed_attempt_record_with_blame_token_rejected(self):
        journal = self.tmp / "journal-stale-blame"
        shutil.copytree(JOURNAL, journal)
        failed = journal / "evidence/failed-attempt.txt"
        failed.write_text(
            "# stale unrelated record\n__blood_blame mentioned but not the published blocker\n"
        )
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_journal_package(ROOT, journal, self.manifest)
        self.assertIn("failed-attempt record identity mismatch", str(ctx.exception))


class ToolchainIdentityAndNoFallbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = scratch_temp(".toolchain-")
        self.tmp = Path(self.tmp_obj.name)
        self.root = self.tmp / "root"
        (self.root / ".bloodos/toolchains").mkdir(parents=True)
        self.identity = {
            "measured_compiler_sha256": "c1" * 32,
            "measured_std_store_sha256": "d2" * 32,
        }

    def tearDown(self):
        self.tmp_obj.cleanup()

    def make_cache(self, blood: bytes, std: bytes, stamp: str) -> Path:
        cache = self.root / ".bloodos/toolchains/candidate-cache"
        (cache / "std-store").mkdir(parents=True)
        (cache / "blood").write_bytes(blood)
        (cache / "blood").chmod(0o755)
        (cache / "std-store/sysroot.k2").write_bytes(std)
        (cache / "stamp").write_text(stamp)
        return cache

    def test_missing_toolchain_argument_or_cache_forbids_cold_fallback(self):
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_toolchain_identity(self.root, "", self.identity)
        self.assertIn("cold provisioning", str(ctx.exception))
        self.assertIn("forbidden", str(ctx.exception))

        # A warm baseline-looking sibling and a provisioner sentinel exist, but the
        # harness must refuse missing explicit cache and never execute provisioning.
        warm = self.root / ".bloodos/toolchains/warm-fallback"
        (warm / "std-store").mkdir(parents=True)
        (warm / "blood").write_bytes(b"warm")
        (warm / "std-store/sysroot.k2").write_bytes(b"warm")
        sentinel = self.tmp / "provisioner-called"
        provider = self.root / "toolchain/scripts/provision_patched_toolchain.sh"
        provider.parent.mkdir(parents=True)
        provider.write_text(f"#!/bin/sh\ntouch {sentinel}\nexit 0\n")
        provider.chmod(0o755)
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_toolchain_identity(
                self.root, ".bloodos/toolchains/missing-candidate", self.identity
            )
        self.assertIn("missing or symlinked candidate toolchain cache", str(ctx.exception))
        self.assertFalse(sentinel.exists())

    def test_identity_mismatch_and_stamp_mismatch_rejected(self):
        cache = self.make_cache(
            b"compiler-bytes",
            b"std-bytes",
            "compiler_sha256=wrong\nstd_store_sysroot_sha256=wrong\n",
        )
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_toolchain_identity(self.root, str(cache), self.identity)
        self.assertIn("compiler binary hash does not match", str(ctx.exception))

        cache2 = self.root / ".bloodos/toolchains/candidate-cache2"
        (cache2 / "std-store").mkdir(parents=True)
        blood = b"new-compiler-bytes"
        std = b"new-std-bytes"
        (cache2 / "blood").write_bytes(blood)
        (cache2 / "blood").chmod(0o755)
        (cache2 / "std-store/sysroot.k2").write_bytes(std)
        (cache2 / "stamp").write_text(
            f"compiler_sha256={'0' * 64}\nstd_store_sysroot_sha256={sha(std)}\n"
        )
        ident = {"measured_compiler_sha256": sha(blood), "measured_std_store_sha256": sha(std)}
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_toolchain_identity(self.root, str(cache2), ident)
        self.assertIn("stamp compiler identity", str(ctx.exception))

        (cache2 / "stamp").write_text(f"compiler_sha256={sha(blood)}\n")
        std_store = cache2 / "std-store/sysroot.k2"
        std_store.write_bytes(b"changed-std")
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.validate_toolchain_identity(self.root, str(cache2), ident)
        self.assertIn("std-store sysroot hash does not match", str(ctx.exception))

    def test_symlink_traversal_private_and_external_cache_refused(self):
        real = self.root / ".bloodos/toolchains/real"
        (real / "std-store").mkdir(parents=True)
        (real / "blood").write_bytes(b"x")
        (real / "blood").chmod(0o755)
        (real / "std-store/sysroot.k2").write_bytes(b"y")
        (real / "stamp").write_text("compiler_sha256=x\n")
        link = self.root / ".bloodos/toolchains/link"
        link.symlink_to(real)
        for raw, needle in (
            (str(link), "symlink"),
            (str(self.root / ".bloodos/private/cache"), "escapes allowed base"),
            (str(self.tmp / "external"), "escapes allowed base"),
            (".bloodos/toolchains/../toolchains/real", "invalid"),
        ):
            with self.assertRaises(A.AcceptanceRefusal, msg=raw) as ctx:
                A.validate_toolchain_identity(self.root, raw, self.identity)
            self.assertIn(needle, str(ctx.exception))


class StatusAndPayloadFailureTests(unittest.TestCase):
    def test_expected_status_mapping_and_failure_classification_distinguish_signal_timeout_exit(self):
        valid = A.evaluate_contract_status("valid", "exit:181")
        self.assertEqual(valid["classification"], "successful_valid_checksum")
        self.assertEqual(valid["debug_code"], 90)
        for name in ("invalid_short", "invalid_long"):
            trap = A.evaluate_contract_status(name, "exit:11")
            self.assertEqual(trap["classification"], "genuine_requires_violation_trap")
            self.assertEqual(trap["debug_code"], 5)
            for token, needle in (
                ("signal:11", "terminated_by_signal"),
                ("timeout", "timeout"),
                ("exit:3", "wrong_exit"),
                ("exit:5", "wrong_exit"),
                ("exit:181", "wrong_exit"),
                ("signal:5", "terminated_by_signal"),
                ("exit:abc", "malformed"),
                ("signal:0", "malformed"),
                ("EXIT:11", "malformed"),
            ):
                with self.assertRaises(A.AcceptanceRefusal, msg=f"{name} {token}") as ctx:
                    A.evaluate_contract_status(name, token)
                self.assertIn(needle, str(ctx.exception))
        for token, needle in (
            ("signal:181", "terminated_by_signal"),
            ("timeout", "timeout"),
            ("exit:3", "wrong_exit"),
            ("exit:11", "wrong_exit"),
            ("exit:0", "wrong_exit"),
            ("", "malformed"),
        ):
            with self.assertRaises(A.AcceptanceRefusal, msg=token) as ctx:
                A.evaluate_contract_status("valid", token)
            self.assertIn(needle, str(ctx.exception))

    def test_payload_static_failure_classes_rejected(self):
        recovery = (ROOT / "components/recovery/recovery.blood").read_bytes()
        tests = (ROOT / "components/recovery/recovery_tests.blood").read_bytes()
        pins = json.loads((JOURNAL / "pins.json").read_text())
        manifest = json.loads((CANDIDATE / "manifest.json").read_text())
        files, fixture_manifest = F.build_files(recovery, tests, pins, manifest)
        fixture_identity = F.fixture_identity(files)
        token_only = {
            "schema": A.RESULT_SCHEMA,
            "scope": "gated-contract-toolchain-acceptance",
            "status": "passed",
            "candidate_acceptance": "accepted_with_measured_hashes_and_gated_validation",
            "compiler_sha256": "a1" * 32,
            "std_store_sha256": "b2" * 32,
            "fixtures": {
                name: {
                    "fixture": name,
                    "token": f"exit:{want_exit}",
                    "debug_code": (want_exit - 1) // 2,
                    "classification": "successful_valid_checksum"
                    if name == "valid"
                    else "genuine_requires_violation_trap",
                }
                for name, (want_exit, _want_code) in A.EXPECTED_FIXTURES.items()
            },
        }
        with scratch_temp(".forged-") as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(A.AcceptanceRefusal) as ctx:
                A.validate_acceptance_result(
                    token_only,
                    fixture_manifest=fixture_manifest,
                    fixture_identity=fixture_identity,
                    artifacts_dir=tmp_path,
                    logs_dir=tmp_path,
                )
            self.assertIn("fixture identity", str(ctx.exception))
            bound = json.loads(json.dumps(token_only))
            bound["candidate_acceptance"] = "accepted_with_measured_hashes_and_gated_validation"
            bound["compiler_sha256"] = "a1" * 32
            bound["std_store_sha256"] = "b2" * 32
            bound["fixture_identity"] = fixture_identity
            bound["fixture_identity_sha256"] = fixture_identity["identity_sha256"]
            bound["fixture_manifest_sha256"] = fixture_identity["manifest_sha256"]
            for name, want_exit in (("valid", 181), ("invalid_short", 11), ("invalid_long", 11)):
                entry = bound["fixtures"][name]
                entry.update(
                    {
                        "fixture_identity_sha256": fixture_identity["identity_sha256"],
                        "fixture_files": fixture_manifest["fixtures"][name]["files"],
                        "body_sha256": fixture_manifest["fixtures"][name]["body_sha256"],
                        "payload_sha256": "1" * 64,
                        "image_sha256": "2" * 64,
                        "qemu_log_sha256": "3" * 64,
                        "wx_log_sha256": "4" * 64,
                        "payload_static": dict(A.PAYLOAD_STATIC_OK),
                    }
                )
            with self.assertRaises(A.AcceptanceRefusal) as ctx:
                A.validate_acceptance_result(
                    bound,
                    fixture_manifest=fixture_manifest,
                    fixture_identity=fixture_identity,
                    artifacts_dir=tmp_path,
                    logs_dir=tmp_path,
                )
            self.assertIn("artifact", str(ctx.exception))
        good = fake_elf()
        A.validate_payload_preflight(good, "valid")
        cases = [
            (fake_elf(elf_ok=False), "not ELF64 little-endian"),
            (fake_elf(trap=False), "missing genuine freestanding requires_violation trap stub"),
            (fake_elf(blame=False), "missing returning __blood_blame stub"),
            (fake_elf(libc=True), "foreign libc string"),
        ]
        for data, needle in cases:
            with self.assertRaises(A.AcceptanceRefusal, msg=needle) as ctx:
                A.validate_payload_preflight(data, "invalid_short")
            self.assertIn(needle, str(ctx.exception))


class AcceptanceEvidenceHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = scratch_temp(".hardening-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_noncanonical_status_tokens_rejected(self):
        for token in ("exit:011", "exit:00", "signal:011"):
            with self.assertRaises(A.AcceptanceRefusal, msg=token) as ctx:
                A.evaluate_contract_status("invalid_short", token)
            self.assertIn("malformed", str(ctx.exception))
        result, fixture_manifest, identity, artifacts, logs = make_bound_acceptance_result(
            self.tmp / "leading-zero"
        )
        qlog = logs / "qemu-wrapper-invalid_short.log"
        qlog.write_text("rc=0\nexit:011\n")
        result["fixtures"]["invalid_short"]["token"] = "exit:011"
        result["fixtures"]["invalid_short"]["qemu_log_sha256"] = sha(qlog.read_bytes())
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            validate_bound_result(result, fixture_manifest, identity, artifacts, logs)
        self.assertIn("malformed", str(ctx.exception))

    def test_mixed_qemu_wrapper_log_rejected(self):
        result, fixture_manifest, identity, artifacts, logs = make_bound_acceptance_result(
            self.tmp / "mixed-log"
        )
        qlog = logs / "qemu-wrapper-invalid_short.log"
        qlog.write_text("rc=0\nsignal:11\nexit:11\n")
        result["fixtures"]["invalid_short"]["qemu_log_sha256"] = sha(qlog.read_bytes())
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            validate_bound_result(result, fixture_manifest, identity, artifacts, logs)
        self.assertIn("QEMU wrapper log", str(ctx.exception))

    def test_false_wx_success_markers_rejected(self):
        for idx, content in enumerate(
            (
                "rc=0\nemitted_wx_static_ok: FAILED writable+executable mapping\n",
                "rc=0\ncheck failed before emitted_wx_static_ok was reached\n",
            )
        ):
            result, fixture_manifest, identity, artifacts, logs = make_bound_acceptance_result(
                self.tmp / f"false-wx-{idx}"
            )
            wxlog = logs / "wx-valid.log"
            wxlog.write_text(content)
            result["fixtures"]["valid"]["wx_log_sha256"] = sha(wxlog.read_bytes())
            with self.assertRaises(A.AcceptanceRefusal, msg=content) as ctx:
                validate_bound_result(result, fixture_manifest, identity, artifacts, logs)
            self.assertIn("W^X", str(ctx.exception))

    def test_prefixed_and_plain_syscall_payloads_rejected(self):
        for idx, opcode in enumerate((b"\x0f\x05", b"\x48\x0f\x05", b"\x66\x0f\x05")):
            result, fixture_manifest, identity, artifacts, logs = make_bound_acceptance_result(
                self.tmp / f"syscall-{idx}"
            )
            payload = artifacts / "invalid_short-payload.elf"
            payload.write_bytes(
                disassemblable_elf(A.TRAP_STUB_REQUIRES + A.BLAME_STUB + opcode)
            )
            result["fixtures"]["invalid_short"]["payload_sha256"] = sha(payload.read_bytes())
            with self.assertRaises(A.AcceptanceRefusal, msg=opcode.hex()) as ctx:
                validate_bound_result(result, fixture_manifest, identity, artifacts, logs)
            self.assertIn("decoded syscall", str(ctx.exception))

    def test_bound_result_positive_and_canonical_raw_token_required(self):
        result, fixture_manifest, identity, artifacts, logs = make_bound_acceptance_result(
            self.tmp / "positive"
        )
        validate_bound_result(result, fixture_manifest, identity, artifacts, logs)
        result["fixtures"]["invalid_short"]["token"] = " exit:11"
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            validate_bound_result(result, fixture_manifest, identity, artifacts, logs)
        self.assertIn("not canonical", str(ctx.exception))


class FixtureAndGateFailureTests(unittest.TestCase):
    def test_fixture_generator_pins_golden_checksum_and_failure_paths(self):
        recovery = (ROOT / "components/recovery/recovery.blood").read_bytes()
        tests = (ROOT / "components/recovery/recovery_tests.blood").read_bytes()
        pins = json.loads((JOURNAL / "pins.json").read_text())
        manifest = json.loads((CANDIDATE / "manifest.json").read_text())
        files, meta = F.build_files(recovery, tests, pins, manifest)
        self.assertEqual(meta["pins"]["golden_computed_checksum"], "0x1b06d1e812de40b9")
        self.assertEqual(meta["fixtures"]["valid"]["body_bytes"], 96)
        self.assertEqual(meta["fixtures"]["invalid_short"]["body_bytes"], 95)
        self.assertEqual(meta["fixtures"]["invalid_long"]["body_bytes"], 97)
        self.assertEqual(meta["fixtures"]["valid"]["expected_qemu_exit"], 181)
        self.assertEqual(meta["fixtures"]["invalid_short"]["expected_qemu_exit"], 11)
        self.assertEqual(meta["fixtures"]["invalid_long"]["expected_qemu_exit"], 11)
        self.assertIn(b"recovery.frame_checksum", files["invalid_short/main.blood"])
        self.assertIn(b"recovery.frame_checksum", files["invalid_long/main.blood"])
        self.assertIn(b"sum != WANT_SUM", files["valid/main.blood"])

        with self.assertRaises(F.FixtureError):
            F.validate_recovery_inputs(recovery + b"\n", tests, pins, manifest)
        tampered = tests.decode().replace("0xb9u8, 0x40u8, 0xdeu8, 0x12u8", "0x00u8, 0x40u8, 0xdeu8, 0x12u8")
        with self.assertRaises(F.FixtureError):
            F.parse_golden(tampered)
        bad = dict(files)
        bad["valid/main.blood"] = bad["valid/main.blood"] + b"// tamper\n"
        identity = F.fixture_identity(files)
        self.assertEqual(identity["manifest_sha256"], A.WANT_FIXTURES_MANIFEST_SHA256)
        self.assertEqual(identity["identity_sha256"], A.WANT_FIXTURES_IDENTITY_SHA256)
        loaded, loaded_manifest, loaded_identity = A.load_published_fixtures(ROOT, pins, manifest)
        self.assertEqual(loaded_identity, identity)
        self.assertEqual(loaded_manifest, meta)
        self.assertEqual(loaded["valid/main.blood"], files["valid/main.blood"])
        swapped = dict(files)
        swapped["valid/main.blood"] = files["invalid_short/main.blood"]
        self.assertNotEqual(
            F.fixture_identity(swapped)["identity_sha256"],
            A.WANT_FIXTURES_IDENTITY_SHA256,
        )
        with scratch_temp(".fixtures-") as tmp:
            out = Path(tmp) / "fixtures"
            F.write_files(out, files)
            with self.assertRaises(F.FixtureError):
                F.check_files(out, bad)
            swapped_dir = Path(tmp) / "swapped"
            F.write_files(swapped_dir, swapped)
            with self.assertRaises(F.FixtureError):
                F.check_files(swapped_dir, files)
            (out / "extra.txt").write_text("extra\n")
            with self.assertRaises(F.FixtureError):
                F.check_files(out, files)

    def test_heavy_gate_scratch_and_environment_fail_closed(self):
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.require_heavy_env({})
        self.assertIn("BLOODOS_HEAVY_SERIAL=1", str(ctx.exception))
        with self.assertRaises(A.AcceptanceRefusal) as ctx:
            A.require_heavy_env({"BLOODOS_HEAVY_SERIAL": "1"})
        self.assertIn("BLOODOS_BUILD_JOBS=1", str(ctx.exception))
        for raw, needle in (
            ("/tmp/external-scratch", "must stay under checkout"),
            (".bloodos/private/scratch", "must stay under checkout"),
            (".bloodos/tmp/../work/scratch", "invalid --scratch"),
        ):
            with self.assertRaises(A.AcceptanceRefusal, msg=raw) as ctx:
                A.prepare_scratch(ROOT, raw)
            self.assertIn(needle, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
