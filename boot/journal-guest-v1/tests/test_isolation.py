#!/usr/bin/env python3
"""Lightweight negative tests for isolation, provenance, stale hashes, and failed builds.

No compiler, build, QEMU, heavy scope, network, Git write, or external scratch
is used. Fixtures are copied under checkout .bloodos/tmp and removed.
"""
from __future__ import annotations

import importlib.util
import json
import os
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

_SPEC = importlib.util.spec_from_file_location(
    "journal_check_warm_cache", BASE / "tools" / "check_warm_cache.py"
)
assert _SPEC is not None and _SPEC.loader is not None
WC = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(WC)


def sha(path: Path) -> str:
    return C.sha256_file(path)


def write_stub_helper(lane: Path, cache_dir: Path) -> None:
    """Test-only stub for the warm-cache precheck facade in copied fixtures."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    helper = lane / "tools" / "check_warm_cache.py"
    helper.write_text(
        "#!/usr/bin/env python3\n"
        f"print({str(cache_dir)!r})\n",
        encoding="utf-8",
    )
    helper.chmod(0o755)


def write_fake_warm_cache_structure(cache_dir: Path, exact_stamp: bool = True) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    blood = cache_dir / "blood"
    blood.write_text("#!/bin/bash\nexit 64\n", encoding="utf-8")
    blood.chmod(0o755)
    store = cache_dir / "std-store"
    store.mkdir(exist_ok=True)
    (store / "sysroot.k2").write_text("fake warm std store\n", encoding="utf-8")
    lines = [
        f"patch_sha256={WC.PINNED_PATCH_SHA if exact_stamp else '0' * 64}",
        f"source_tarball_sha256={WC.PINNED_TARBALL_SHA}",
        f"seed_archive_sha256={WC.PINNED_SEED_ARCHIVE_SHA}",
        f"seed_compiler_sha256={WC.PINNED_SEED_COMPILER_SHA}",
        f"compiler_sha256={WC.PINNED_COMPILER_SHA}",
        f"std_store_sysroot_sha256={WC.PINNED_STD_STORE_SHA}",
    ]
    (cache_dir / "stamp").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_fake_toolchain_inputs(tool: Path) -> None:
    """Create dummy pinned-input paths (hashes intentionally not recomputed)."""
    def touch(rel: str, executable: bool = False) -> None:
        p = tool / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("fake\n", encoding="utf-8")
        if executable:
            p.chmod(0o755)

    touch("source/blood-main-full.tar.gz")
    touch("blood-0.0.23-linux-x86_64.tar.gz")
    touch("v0.0.23/blood", executable=True)
    bin_dir = "temp-deps/root/usr/lib/llvm-21/bin"
    touch(f"{bin_dir}/clang", executable=True)
    touch(f"{bin_dir}/lld", executable=True)
    touch(f"{bin_dir}/ld.lld", executable=True)
    touch("temp-deps/debs/clang-21_1%3a21.1.8-6ubuntu1_amd64.deb")
    touch("temp-deps/debs/lld-21_1%3a21.1.8-6ubuntu1_amd64.deb")


def write_mock_provision(fixture: Path, lane: Path, tool: Path) -> None:
    blood = tool / "blood"
    blood.write_text(
        "#!/bin/bash\n"
        "if [ \"${1:-}\" = \"--db\" ]; then shift 2; fi\n"
        "case \"${1:-}\" in\n"
        "  check) echo 'ok: check'; exit 0 ;;\n"
        "  build)\n"
        "    echo 'error: [lower] rejected emit: standalone x64: requires provider symbol __blood_blame (dev)' >&2\n"
        "    echo \"failed build under $PWD tool=$BLOODOS_TOOLCHAIN\" >&2\n"
        "    echo \"parent=$(dirname \"$(dirname \"$BLOODOS_TOOLCHAIN\")\")\" >&2\n"
        "    exit 42 ;;\n"
        "  *) exit 64 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    blood.chmod(0o755)
    std_store = tool / "std-store"
    std_store.mkdir(exist_ok=True)
    (std_store / "sysroot.k2").write_text("fake std store\n", encoding="utf-8")
    provision = fixture / "toolchain/scripts/provision_patched_toolchain.sh"
    provision.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        f"printf 'BLOOD=%s\\nBLOOD_STD_STORE=%s\\n' '{blood}' '{std_store}'\n",
        encoding="utf-8",
    )
    provision.chmod(0o755)
    pins_path = lane / "pins.json"
    pins = json.loads(pins_path.read_text())
    pins["files"]["toolchain/scripts/provision_patched_toolchain.sh"]["sha256"] = sha(provision)
    pins_path.write_text(json.dumps(pins, indent=2, ensure_ascii=False) + "\n")
    bounds_path = lane / "evidence/bounds.json"
    bounds = json.loads(bounds_path.read_text())
    bounds["pins_sha256"] = sha(pins_path)
    bounds_path.write_text(json.dumps(bounds, indent=2, sort_keys=True) + "\n")


def copy_fixture(dst: Path) -> Path:
    """Copy PROJECT.md, all pinned tracked inputs, and the lane into dst."""
    pins = C.load_pins(BASE)
    for rel in sorted(set(pins["files"]) | {"PROJECT.md"}):
        src = ROOT / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)
    shutil.copytree(
        BASE,
        dst / "boot" / "journal-guest-v1",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "logs"),
    )
    for sub in ("tmp", "cache", "work", "toolchains/bloodos-toolchain"):
        (dst / ".bloodos" / sub).mkdir(parents=True, exist_ok=True)
    return dst


def clean_env(fixture: Path, **overrides: str) -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "BLOODOS_PATCHED_TOOLCHAIN",
        "BLOODOS_JOURNAL_GUEST_WORK",
        "BLOOD_SOURCE_TARBALL",
        "BLOOD_SEED_ARCHIVE",
        "BLOOD_SEED_COMPILER",
        "BLOOD_TEMP_CLANG_BIN",
        "BLOOD_TEMP_DEBS_DIR",
        "BLOODOS_TOOLCHAIN",
        "BLOODOS_WORKSPACE_ROOT",
        "BLOODOS_HEAVY_SERIAL",
        "BLOODOS_BUILD_JOBS",
    ):
        env.pop(key, None)
    env.update(
        {
            "BLOODOS_HEAVY_SERIAL": "1",
            "BLOODOS_BUILD_JOBS": "1",
            "BLOODOS_WORKSPACE_ROOT": str(fixture),
            "BLOODOS_TOOLCHAIN": str(fixture / ".bloodos/toolchains/bloodos-toolchain"),
            "BLOODOS_JOURNAL_GUEST_WORK": str(
                fixture / ".bloodos/work/journal-guest-work"
            ),
            "TMPDIR": str(fixture / ".bloodos/tmp"),
        }
    )
    env.update(overrides)
    return env


class ProvenanceAndScopeTests(unittest.TestCase):
    def test_post_attempt_source_provenance_blocker_and_volatile_scope(self):
        expected = {
            "source/guest/main.blood": (
                "ff298415509483a9c8ae61543fa37ecf43387640b0150d817c09581ae19e7203"
            ),
            "source/guest/frames.blood": (
                "bec5bd8d9947d7b5d66385d72b5d33eead3577300832858f2591d6c6edb6c5de"
            ),
            "source/guest/package.blood": (
                "54858b27a016c09174e8f03a82fa4f91e9da07998c8d7379672f1d25802a81d2"
            ),
            "staging/guest/journal.blood": (
                "7865062929e765de2005d31ceac49037d19765649ef0a4a2371222327b394096"
            ),
            "staging/guest/recovery.blood": (
                "82e8b1563df991658c912a1641da99f57bc7522b5f1c2affb051ba91d3338fce"
            ),
        }
        for rel, digest in expected.items():
            self.assertEqual(sha(BASE / rel), digest, rel)
        self.assertEqual(
            (BASE / "staging/guest/main.blood").read_bytes(),
            (BASE / "source/guest/main.blood").read_bytes(),
        )
        manifest = C.parse_sha_manifest(BASE / "staging/MANIFEST.sha256")
        self.assertEqual(manifest["guest/main.blood"], expected["source/guest/main.blood"])
        for rel, digest in manifest.items():
            self.assertEqual(sha(BASE / "staging" / rel), digest, rel)

        bounds = json.loads((BASE / "evidence/bounds.json").read_text())
        self.assertIs(bounds["scope"]["guest_runtime_verified"], False)
        self.assertIs(bounds["scope"]["compiled_frame_stack_verified"], False)
        for key in ("block_device", "filesystem", "fsync", "persistence_claim"):
            self.assertIs(bounds["storage"][key], False, key)
        self.assertIn("volatile guest RAM only", bounds["storage"]["storage_scope"])

        review = (BASE / "review/static_review.py").read_text()
        self.assertIn(
            "scope: static checks only; guest QEMU runtime deferred; storage is volatile RAM not disk",
            review,
        )
        self.assertFalse((BASE / "evidence/logs").exists())

        docs = "\n".join(
            (BASE / name).read_text() for name in ("README.md", "PUBLICATION-HANDOFF.md")
        ).lower()
        for needle in (
            "guest runtime is pending",
            "__blood_blame",
            "guest_runtime_verified=false",
            "volatile ram only",
            "no block device",
            "no booted-os",
            "final scratch build attempt status is",
            "failed",
            "evidence/failed-attempt.txt",
            "warm freestanding",
        ):
            self.assertIn(needle, docs, needle)
        for forbidden in (
            "guest_runtime_verified\": true",
            "qemu exit 181 verified",
            "booted-os evidence",
            "runtime check_evidence: pass",
        ):
            self.assertNotIn(forbidden, docs)

        failed = (BASE / "evidence/failed-attempt.txt").read_text()
        for needle in (
            "Sanitized failed-attempt record",
            "Provenance and honest scope",
            "no log line was added or fabricated",
            "requires provider symbol __blood_blame (dev)",
            "guest_runtime_verified=false",
            "emit-guest.log: absent",
            "wx-check.log: absent",
            "artifact-sha256.txt: absent",
            "qemu-status.txt: absent",
            "check-evidence.log: absent",
        ):
            self.assertIn(needle, failed, needle)
        for forbidden in (
            "/" + "home/",
            "srij" + "an",
            "team-" + "journal-",
            "baseline" + "/",
        ):
            self.assertNotIn(forbidden, failed, forbidden)
        # Embedded canonical input log matches current lane/published inputs.
        tmp_root = ROOT / ".bloodos" / "tmp"
        tmp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="journal-input-check-", dir=str(tmp_root)) as td:
            current_log = Path(td) / "input-sha256.txt"
            C.write_input_log(ROOT, BASE, current_log)
            current_lines = current_log.read_text().splitlines()
            self.assertEqual(len(current_lines), 21)
            for line in current_lines:
                self.assertIn(line + "\n", failed)


class IsolationNegativeTests(unittest.TestCase):
    def setUp(self):
        tmp_root = ROOT / ".bloodos" / "tmp"
        tmp_root.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="journal-isolation-test-", dir=str(tmp_root)))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_workspace_containment_rejects_escapes_and_parent_toolchain(self):
        parent = self.tmp / "parent"
        (parent / ".git").mkdir(parents=True)
        work_base = parent / ".bloodos" / "work"
        work_base.mkdir(parents=True)
        fixture = copy_fixture(work_base / "isolated")
        parent_tool = parent / ".bloodos" / "toolchains" / "parent-tool"
        parent_tool.mkdir(parents=True)
        runner = fixture / "boot" / "journal-guest-v1" / "staging" / "run.sh"

        valid_env = clean_env(
            fixture,
            BLOODOS_TOOLCHAIN=str(parent_tool),
            BLOODOS_JOURNAL_GUEST_WORK=str(
                fixture / ".bloodos/work/journal-guest-work"
            ),
        )
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=valid_env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertNotIn("invalid BLOODOS_TOOLCHAIN", proc.stderr)
        self.assertNotIn("invalid BLOODOS_JOURNAL_GUEST_WORK", proc.stderr)
        # Parent toolchain is accepted, then the missing verified warm cache
        # fails closed BEFORE staging/log/work creation or any parent write.
        self.assertIn("warm freestanding cache", proc.stderr)
        logs = fixture / "boot" / "journal-guest-v1" / "evidence" / "logs"
        self.assertFalse(logs.exists())
        self.assertFalse((fixture / ".bloodos/work/journal-guest-work").exists())
        self.assertEqual(list(parent_tool.iterdir()), [])

        # Patched-toolchain override must also stay inside allowed .bloodos.
        for bad in (
            str(fixture / ".bloodos/private/cache"),
            str(parent / "external-freestanding-cache"),
            str(parent_tool / "freestanding-toolchain"),  # accepted path, missing cache
        ):
            env = dict(valid_env)
            env["BLOODOS_PATCHED_TOOLCHAIN"] = bad
            result = subprocess.run(
                [str(runner)], cwd=str(fixture), env=env,
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 2, bad)
            if bad.startswith(str(parent / "external")):
                self.assertIn("invalid BLOODOS_PATCHED_TOOLCHAIN", result.stderr, bad)
            elif bad.startswith(str(fixture / ".bloodos/private")):
                self.assertIn("invalid BLOODOS_PATCHED_TOOLCHAIN", result.stderr, bad)
            else:
                self.assertIn("warm freestanding cache", result.stderr, bad)
            self.assertFalse(logs.exists(), bad)

        # Missing PROJECT.md cannot let root discovery climb to the live checkout.
        (fixture / "PROJECT.md").unlink()
        logs.mkdir(parents=True)
        sentinel = logs / "keep-stale.txt"
        sentinel.write_text("untouched\n")
        escaped = subprocess.run(
            [str(runner)], cwd=str(fixture), env=valid_env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(escaped.returncode, 2)
        self.assertIn("root discovery escaped BLOODOS_WORKSPACE_ROOT", escaped.stderr)
        self.assertEqual(sentinel.read_text(), "untouched\n")
        (fixture / "PROJECT.md").write_bytes((ROOT / "PROJECT.md").read_bytes())

        # Workspace root must be the isolated canonical root itself, never a
        # symlink, traversal, private path, or outer checkout.
        symlink_ws = self.tmp / "ws-link"
        symlink_ws.symlink_to(fixture)
        for bad in (
            str(symlink_ws),
            str(parent),
            str(fixture / ".bloodos/private"),
            str(fixture / ".bloodos/work/.."),
        ):
            env = dict(valid_env)
            env["BLOODOS_WORKSPACE_ROOT"] = bad
            result = subprocess.run(
                [str(runner)], cwd=str(fixture), env=env,
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 2, bad)
            self.assertIn("BLOODOS_WORKSPACE_ROOT", result.stderr, bad)
            self.assertTrue(
                "invalid BLOODOS_WORKSPACE_ROOT" in result.stderr
                or "root discovery escaped BLOODOS_WORKSPACE_ROOT" in result.stderr,
                (bad, result.stderr),
            )

        # Work scratch must be a strict task subdir under isolated ROOT/.bloodos;
        # a broad .bloodos/work path must be rejected without deleting a sentinel.
        work_sentinel = fixture / ".bloodos/work/keep-sentinel.txt"
        work_sentinel.write_text("must survive\n")
        work_link = fixture / ".bloodos/work/linked-work"
        work_link.symlink_to(fixture / ".bloodos/tmp")
        for bad in (
            str(fixture / ".bloodos/work"),
            str(fixture / ".bloodos/private/job"),
            str(fixture / ".bloodos/work/../tmp/outside"),
            str(work_link),
            str(self.tmp / "outside-work"),
        ):
            env = dict(valid_env)
            env["BLOODOS_JOURNAL_GUEST_WORK"] = bad
            result = subprocess.run(
                [str(runner)], cwd=str(fixture), env=env,
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 2, bad)
            self.assertIn("invalid BLOODOS_JOURNAL_GUEST_WORK", result.stderr, bad)
            self.assertTrue(work_sentinel.exists(), bad)

        # Toolchain override must reject private/external/symlink paths while
        # the read-only parent toolchain above was accepted.
        tool_link = parent / ".bloodos" / "toolchains" / "linked-tool"
        tool_link.symlink_to(parent_tool)
        for bad in (
            str(fixture / ".bloodos/private/tool"),
            str(parent / "external-tool"),
            str(tool_link),
        ):
            env = dict(valid_env)
            env["BLOODOS_TOOLCHAIN"] = bad
            result = subprocess.run(
                [str(runner)], cwd=str(fixture), env=env,
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 2, bad)
            self.assertIn("invalid BLOODOS_TOOLCHAIN", result.stderr, bad)

    def test_missing_project_md_blocks_root_discovery_in_runner_and_stager(self):
        fixture = copy_fixture(self.tmp / "fixture")
        (fixture / "PROJECT.md").unlink()
        lane = fixture / "boot" / "journal-guest-v1"
        logs = lane / "evidence" / "logs"
        logs.mkdir(parents=True)
        sentinel = logs / "keep-stale.txt"
        sentinel.write_text("untouched\n")

        runner = lane / "staging" / "run.sh"
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=clean_env(fixture),
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("root discovery escaped BLOODOS_WORKSPACE_ROOT", proc.stderr)
        self.assertEqual(sentinel.read_text(), "untouched\n")

        staged = subprocess.run(
            [sys.executable, "-B", str(lane / "tools" / "stage.py"), "--check"],
            cwd=str(fixture),
            env=clean_env(fixture),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(staged.returncode, 0)
        self.assertIn("escaped BLOODOS_WORKSPACE_ROOT", staged.stderr)

    def test_stale_runner_staging_and_manifest_hashes_are_rejected(self):
        fixture = copy_fixture(self.tmp / "fixture")
        lane = fixture / "boot" / "journal-guest-v1"
        env = clean_env(fixture)

        def stage_check():
            return subprocess.run(
                [
                    sys.executable, "-B", str(lane / "tools/stage.py"),
                    "--check", "--root", str(fixture),
                ],
                cwd=str(fixture), env=env,
                capture_output=True, text=True, timeout=30, check=False,
            )

        ok = stage_check()
        self.assertEqual(ok.returncode, 0, ok.stderr)

        template = lane / "tools" / "run_gated.sh"
        original_template = template.read_bytes()
        template.write_bytes(original_template + b"\n# stale template edit\n")
        stale_template = stage_check()
        self.assertNotEqual(stale_template.returncode, 0)
        self.assertIn("stale staged copy run.sh", stale_template.stderr)
        template.write_bytes(original_template)

        manifest = lane / "staging" / "MANIFEST.sha256"
        original_manifest = manifest.read_text()
        lines = []
        for line in original_manifest.splitlines():
            if line.endswith("  run.sh"):
                lines.append("0" * 64 + "  run.sh")
            else:
                lines.append(line)
        manifest.write_text("\n".join(lines) + "\n")
        stale_manifest = stage_check()
        self.assertNotEqual(stale_manifest.returncode, 0)
        self.assertIn("staging manifest stale", stale_manifest.stderr)
        manifest.write_text(original_manifest)

        staged_runner = lane / "staging" / "run.sh"
        original_staged = staged_runner.read_bytes()
        staged_runner.write_bytes(original_staged + b"\n# stale staged edit\n")
        stale_staged = stage_check()
        self.assertNotEqual(staged_runner.read_bytes(), original_template)
        self.assertNotEqual(stale_staged.returncode, 0)
        self.assertIn("staging manifest stale", stale_staged.stderr)

    @staticmethod
    def _update_provision_pin(fixture: Path, lane: Path) -> None:
        provision = fixture / "toolchain" / "scripts" / "provision_patched_toolchain.sh"
        pins_path = lane / "pins.json"
        pins = json.loads(pins_path.read_text())
        pins["files"]["toolchain/scripts/provision_patched_toolchain.sh"]["sha256"] = sha(
            provision
        )
        pins_path.write_text(json.dumps(pins, indent=2, ensure_ascii=False) + "\n")
        bounds_path = lane / "evidence" / "bounds.json"
        bounds = json.loads(bounds_path.read_text())
        bounds["pins_sha256"] = sha(pins_path)
        bounds_path.write_text(json.dumps(bounds, indent=2, sort_keys=True) + "\n")

    def test_failed_build_status_propagates_before_emit_and_sanitizes_logs(self):
        fixture = copy_fixture(self.tmp / "fixture")
        lane = fixture / "boot" / "journal-guest-v1"
        runner = lane / "staging" / "run.sh"
        logs = lane / "evidence" / "logs"
        logs.mkdir(parents=True)
        stale = logs / "stale-pass.txt"
        stale.write_text("stale pass must be cleared\n")

        fake_tool = fixture / ".bloodos" / "toolchains" / "fake-tool"
        fake_tool.mkdir(parents=True)
        write_stub_helper(lane, fixture / ".bloodos/toolchains/stub-cache")
        write_mock_provision(fixture, lane, fake_tool)

        env = clean_env(
            fixture,
            BLOODOS_TOOLCHAIN=str(fixture / ".bloodos/toolchains/test-tool"),
        )
        (fixture / ".bloodos/toolchains/test-tool").mkdir()
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 42, proc.stderr + proc.stdout)
        self.assertNotIn("gated run completed", proc.stdout + proc.stderr)
        self.assertFalse(stale.exists())
        build_log = (logs / "build-guest.log").read_text()
        self.assertIn("requires provider symbol __blood_blame (dev)", build_log)
        self.assertIn("<checkout-scratch>", build_log)
        self.assertNotIn(str(fixture), build_log)
        self.assertIn("ok: check", (logs / "check-guest.log").read_text())
        self.assertTrue((logs / "check-emit.log").is_file())
        for name in (
            "emit-guest.log", "wx-check.log", "qemu-status.txt",
            "artifact-sha256.txt", "check-evidence.log",
        ):
            self.assertFalse((logs / name).exists(), name)
        self.assertFalse((fixture / ".bloodos/work/journal-guest-work").exists())

    def test_failed_build_sanitizes_parent_checkout_and_toolchain_paths(self):
        parent = self.tmp / "parent"
        (parent / ".git").mkdir(parents=True)
        fixture = copy_fixture(parent / ".bloodos/work/isolated")
        lane = fixture / "boot" / "journal-guest-v1"
        runner = lane / "staging" / "run.sh"
        parent_tool = parent / ".bloodos/toolchains/parent-tool"
        parent_tool.mkdir(parents=True)
        write_stub_helper(lane, fixture / ".bloodos/toolchains/stub-cache")
        write_mock_provision(fixture, lane, parent_tool)
        env = clean_env(fixture, BLOODOS_TOOLCHAIN=str(parent_tool))
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 42, proc.stderr + proc.stdout)
        build_log = (lane / "evidence/logs/build-guest.log").read_text()
        self.assertIn("requires provider symbol __blood_blame (dev)", build_log)
        self.assertIn("<toolchain>", build_log)
        self.assertIn("<parent-checkout>", build_log)
        self.assertIn("<checkout-scratch>", build_log)
        for raw in (str(parent), str(parent_tool), str(fixture), str(ROOT)):
            self.assertNotIn(raw, build_log)
            self.assertNotIn(raw, proc.stderr)
        self.assertFalse((lane / "evidence/logs/qemu-status.txt").exists())

    def test_provision_failure_stderr_is_sanitized(self):
        parent = self.tmp / "parent"
        (parent / ".git").mkdir(parents=True)
        fixture = copy_fixture(parent / ".bloodos/work/isolated")
        lane = fixture / "boot" / "journal-guest-v1"
        runner = lane / "staging" / "run.sh"
        parent_tool = parent / ".bloodos/toolchains/parent-tool"
        parent_tool.mkdir(parents=True)
        write_stub_helper(lane, fixture / ".bloodos/toolchains/stub-cache")
        provision = fixture / "toolchain/scripts/provision_patched_toolchain.sh"
        provision.write_text(
            "#!/bin/bash\n"
            f"echo 'provision failure tool={parent_tool} checkout={parent} lane={lane}' >&2\n"
            "exit 2\n",
            encoding="utf-8",
        )
        provision.chmod(0o755)
        self._update_provision_pin(fixture, lane)
        env = clean_env(fixture, BLOODOS_TOOLCHAIN=str(parent_tool))
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("<toolchain>", proc.stderr)
        self.assertIn("<parent-checkout>", proc.stderr)
        self.assertIn("<overlay>", proc.stderr)
        for raw in (str(parent), str(parent_tool), str(fixture), str(ROOT)):
            self.assertNotIn(raw, proc.stderr)
            self.assertNotIn(raw, proc.stdout)
        prov_log = (lane / "evidence/logs/provision.log").read_text()
        self.assertIn("<toolchain>", prov_log)
        self.assertNotIn(str(parent), prov_log)
        self.assertFalse((lane / "evidence/logs/build-guest.log").exists())
        self.assertFalse((lane / "evidence/logs/qemu-status.txt").exists())
        self.assertFalse((fixture / ".bloodos/work/journal-guest-work").exists())

    def test_missing_warm_cache_and_missing_inputs_fail_closed_without_writes(self):
        parent = self.tmp / "parent"
        (parent / ".git").mkdir(parents=True)
        fixture = copy_fixture(parent / ".bloodos/work/isolated")
        lane = fixture / "boot" / "journal-guest-v1"
        runner = lane / "staging" / "run.sh"
        parent_tool = parent / ".bloodos/toolchains/parent-tool"
        parent_tool.mkdir(parents=True)
        env = clean_env(fixture, BLOODOS_TOOLCHAIN=str(parent_tool))
        logs = lane / "evidence/logs"
        work = fixture / ".bloodos/work/journal-guest-work"

        # 1. Missing warm cache fails closed before staging/logs/work writes.
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("missing verified warm freestanding cache", proc.stderr)
        self.assertFalse(logs.exists())
        self.assertFalse(work.exists())
        self.assertEqual(list(parent_tool.iterdir()), [])

        # 2. Structural cache present but pinned inputs missing fails closed.
        cache = parent_tool / "freestanding-toolchain" / WC.CACHE_KEY
        write_fake_warm_cache_structure(cache)
        before = sorted(p.relative_to(parent_tool).as_posix() for p in parent_tool.rglob("*"))
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("missing pinned input", proc.stderr)
        self.assertFalse(logs.exists())
        self.assertFalse(work.exists())
        after = sorted(p.relative_to(parent_tool).as_posix() for p in parent_tool.rglob("*"))
        self.assertEqual(before, after)

        # 3. Inputs and stamp structure present but pinned cache hashes invalid.
        write_fake_toolchain_inputs(parent_tool)
        before = sorted(p.relative_to(parent_tool).as_posix() for p in parent_tool.rglob("*"))
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("invalid warm freestanding cache", proc.stderr)
        self.assertFalse(logs.exists())
        self.assertFalse(work.exists())
        after = sorted(p.relative_to(parent_tool).as_posix() for p in parent_tool.rglob("*"))
        self.assertEqual(before, after)

        # 4. Bad stamp is also refused without touching parent toolchain.
        write_fake_warm_cache_structure(cache, exact_stamp=False)
        proc = subprocess.run(
            [str(runner)], cwd=str(fixture), env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("invalid warm freestanding cache", proc.stderr)
        self.assertFalse(logs.exists())
        self.assertFalse(work.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
