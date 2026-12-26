#!/usr/bin/env python3
"""Manifest, clean-staging, tamper, and signal-safe tests for map-guest-v1."""
from __future__ import annotations

import hashlib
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
SCRATCH = ROOT / ".bloodos" / "work" / "team-map-final"
FIXTURES = BASE / "hardening-fixtures"
STAGE_FILES = 58


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def temp_dir(case, prefix: str) -> Path:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=SCRATCH))
    case.addCleanup(shutil.rmtree, d, True)
    return d


def run(argv, cwd=None, env=None, timeout=60):
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None, env=env, timeout=timeout,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)


def make_isolated_root(case, prefix: str = ".tmp-cleanroot-") -> Path:
    root = temp_dir(case, prefix)
    shutil.copy2(ROOT / "PROJECT.md", root / "PROJECT.md")
    for rel in C.INPUT_PINS:
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
    shutil.copytree(BASE, root / C.OVERLAY_REL, symlinks=False,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return root


class ManifestAndStaticTests(unittest.TestCase):
    def test_generated_artifacts_and_manifests_current(self):
        for script, args in [
            ("scripts/generate_manifests.py", ["--check"]),
            ("tests/hardening/generate_early_guest_tests.py", ["--check"]),
        ]:
            proc = run([sys.executable, "-B", str(BASE / script)] + args, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, f"{script}: {proc.stdout}")
        proc = run([sys.executable, "-B",
                    str(BASE / "tests/hardening/early_guest_fixture_tests.py"),
                    str(FIXTURES), str(ROOT)], cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("21 generated cases, 20 QEMU fixtures", proc.stdout)
        proc = run([sys.executable, "-B", str(BASE / "oracle.py"),
                    str(FIXTURES), str(ROOT)], cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("cases=21 qemu=20", proc.stdout)
        self.assertIn("excluded=['info_above_window_but_mapped']", proc.stdout)
        proc = run(["bash", "-n", str(BASE / "scripts/gated_acceptance.sh")], cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_version_separated_manifests_and_preserved_pins(self):
        manifest = json.loads((BASE / "STAGE_MANIFEST.json").read_text())
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["namespace"], "map-guest-v1")
        self.assertEqual(manifest["overlay_root"], "boot/map-guest-v1")
        self.assertEqual(manifest["preserved_v3"], C.PRESERVED_V3)
        self.assertEqual(manifest["preserved_v2"], C.PRESERVED_V2)
        self.assertEqual(manifest["version_separation"]["artifacts_published"], False)
        self.assertEqual(manifest["version_separation"]["runtime_state"],
                         "gated-own-check-evidence-recorded")
        contract = manifest["fixture_contract"]
        self.assertEqual(contract["cases"], 21)
        self.assertEqual(contract["qemu_fixtures"], 20)
        self.assertEqual(contract["offline_only"], ["info_above_window_but_mapped"])
        self.assertEqual(contract["rejection_classes"], 15)
        self.assertEqual(contract["live_multiboot_control_exit"], 85)
        entries = manifest["entries"]
        self.assertEqual(manifest["entry_count"], len(entries))
        paths = {e["path"] for e in entries}
        self.assertIn("pins.json", paths)
        self.assertIn("kernel/early.blood", paths)
        self.assertIn("tests/hardening/early_guest_fixture_tests.py", paths)
        self.assertIn("hardening-fixtures/early_guest/manifest.tsv", paths)
        self.assertEqual(len(paths), len(entries))
        for e in entries:
            self.assertEqual(e["action"], "add")
            self.assertEqual(C.sha_file(BASE / e["path"]), e["sha256"])
            self.assertEqual((BASE / e["path"]).stat().st_size, e["bytes"])
        for preserved in (*C.PRESERVED_V3, *C.PRESERVED_V2):
            self.assertNotIn(preserved, paths)
        self.assertFalse(any(p.startswith("boot/out/") or p.startswith("boot/expected-sha256sums")
                             for p in paths))
        # Version-separated checksum manifest mirrors entries and is valid from checkout root.
        sums = {}
        for line in (BASE / "STAGE_SHA256SUMS").read_text().splitlines():
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            self.assertTrue(rel.startswith("boot/map-guest-v1/"), rel)
            sums[rel] = digest
        self.assertEqual(len(sums), len(entries))
        for e in entries:
            rel = f"boot/map-guest-v1/{e['path']}"
            self.assertEqual(sums[rel], e["sha256"])
            self.assertEqual(sha256(ROOT / rel), e["sha256"])
        # Preserved v3/v2 pins and artifacts are current and no map-guest namespace was published.
        C.verify_preserved_pins(ROOT)
        self.assertEqual(sha256(ROOT / "boot/expected-sha256sums.v3"),
                         "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790")
        self.assertEqual(sha256(ROOT / "boot/expected-sha256sums"),
                         "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6")
        self.assertFalse((ROOT / "boot/out/map-guest-v1").exists())
        self.assertFalse((ROOT / "boot/expected-sha256sums.map-guest-v1").exists())
        prov = json.loads((BASE / "PROVENANCE.json").read_text())
        self.assertEqual(prov["status"],
                         "lightweight-static-plus-gated-own-check-runtime-evidence")
        self.assertEqual(prov["runtime"]["state"], "gated-own-check-evidence-recorded")
        self.assertEqual(prov["runtime"]["artifacts_published"], False)
        self.assertIsNone(prov["runtime"]["artifact_namespace"])
        for rel, digest in prov["overlay_files"].items():
            self.assertEqual(C.sha_file(BASE / rel), digest, rel)
        self.assertEqual(prov["generated_manifests"]["STAGE_MANIFEST.json"],
                         byte_sha(BASE / "STAGE_MANIFEST.json"))
        ev = prov["runtime_evidence"]["files"]
        ev_dir = BASE / "evidence" / "runtime"
        self.assertIn("evidence/runtime/results.json", ev)
        self.assertIn("evidence/runtime/independent-review.txt", ev)
        self.assertEqual(set(ev), {
            p.relative_to(BASE).as_posix() for p in ev_dir.rglob("*") if p.is_file()
        })
        for rel, entry in ev.items():
            self.assertEqual(entry["sha256"], C.sha_file(BASE / rel), rel)
            self.assertEqual(entry["bytes"], (BASE / rel).stat().st_size, rel)

    def test_public_safety_no_private_sibling_or_python_artifacts(self):
        forbidden = ("/" + "home/", "/" + "ho" + "me/", "sri" + "jan",
                     "team-map" + "-review", "team-map" + "/",
                     ".bloodos/work/" + "team-map" + "-review")
        count_bin = 0
        for p in sorted(BASE.rglob("*")):
            rel = p.relative_to(BASE).as_posix()
            self.assertFalse(p.is_symlink(), f"symlink {rel}")
            self.assertNotIn("__pycache__", p.parts, rel)
            self.assertNotEqual(p.suffix, ".pyc", rel)
            if not p.is_file():
                continue
            if p.suffix == ".bin":
                count_bin += 1
                continue
            text = p.read_text(encoding="utf-8")
            for pat in forbidden:
                self.assertNotIn(pat, text, f"private token {pat!r} in {rel}")
            if p.suffix == ".py":
                compile(text, rel, "exec")
        self.assertEqual(count_bin, 21)
        proc = run(["bash", "-n", str(BASE / "scripts/gated_acceptance.sh")], cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_runner_signal_safe_tokens_and_status_regression(self):
        runner = (BASE / "scripts/gated_acceptance.sh").read_text()
        for token in (
            "qemu_status.py", "qemu_status_regression.py", "expect_status",
            '"exit:$want"', "trap 'cleanup; exit 130' INT",
            "trap 'cleanup; exit 143' TERM", "trap 'cleanup; exit 129' HUP",
            "check_warm_cache.py", "WARM_CACHE=",
            'BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT"',
            "nested heavy gate refused", "sanitize_logs",
            "provision.log", "<checkout-scratch>",
        ):
            self.assertIn(token, runner)
        # Any QEMU boot invocation must route through qemu_status.py inside run_qemu_mem.
        block = re.search(r"run_qemu_mem\(\) \{.*?\n\}", runner, re.S)
        self.assertIsNotNone(block)
        self.assertIn("qemu_status.py", block.group(0))
        self.assertIn('"$QEMU" -m "$mem"', block.group(0))
        # The only other QEMU commands are the version pin check and presence checks;
        # lines inside run_qemu_mem are exempt because the block calls qemu_status.py.
        wrapper_lines = set(block.group(0).splitlines())
        for ln in runner.splitlines():
            if ln in wrapper_lines:
                continue
            if "$QEMU" in ln and "qemu_status.py" not in ln:
                self.assertTrue(
                    any(tok in ln for tok in ("--version", "QEMU:-", "-x \"$QEMU\"",
                                              "command -v", "missing QEMU", "local ")),
                    f"unexpected bare QEMU invocation: {ln}")
        # Regression run uses scratch TMPDIR only.
        tmp = temp_dir(self, ".tmp-signal-")
        env = dict(os.environ)
        env["TMPDIR"] = str(tmp)
        proc = run([sys.executable, "-B",
                    str(BASE / "scripts/qemu_status_regression.py")],
                   cwd=tmp, env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("qemu_status_regression_ok", proc.stdout)
        # Explicit wrapper tokens: signal/timeout never look like exit:N.
        wrapper = BASE / "scripts/qemu_status.py"
        cases = [
            ([sys.executable, "-c", "raise SystemExit(137)"], 5, "exit:137"),
            ([sys.executable, "-c",
              "import os,signal; os.kill(os.getpid(), signal.SIGKILL)"], 5, "signal:9"),
            ([sys.executable, "-c",
              "import os,signal; os.kill(os.getpid(), signal.SIGBUS)"], 5, "signal:7"),
            ([sys.executable, "-c", "import time; time.sleep(2)"], 0.2, "timeout"),
        ]
        for cmd, timeout, want in cases:
            proc = run([sys.executable, "-B", str(wrapper), str(timeout), "-"] + cmd, cwd=tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            self.assertEqual(proc.stdout.strip(), want)
            self.assertFalse(want.startswith("exit:") and want != "exit:137")
        # Static evidence checker requires exit-only tokens.
        check_src = (BASE / "scripts/check_evidence.py").read_text()
        self.assertIn('status.startswith("exit:")', check_src)
        self.assertIn("non-exit QEMU status", check_src)


def byte_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CleanStagingTests(unittest.TestCase):
    def test_clean_staging_exact_tree_staged_checks_and_cleanup(self):
        stage_rel = f".bloodos/work/team-map-final/stage-test-{os.getpid()}"
        stage = ROOT / stage_rel
        shutil.rmtree(stage, ignore_errors=True)
        self.addCleanup(shutil.rmtree, stage, True)
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(ROOT), "--stage-dir", stage_rel], cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("stage: PASS", proc.stdout)
        self.assertIn(f"files={STAGE_FILES}", proc.stdout)
        manifest_lines = [ln for ln in (stage / "MANIFEST.sha256").read_text().splitlines() if ln]
        self.assertEqual(len(manifest_lines), STAGE_FILES)
        actual = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
        self.assertEqual(actual, {ln.split("  ", 2)[1] for ln in manifest_lines}
                         | {"MANIFEST.sha256", ".map-guest-v1-stage"})
        for p in stage.rglob("*"):
            self.assertFalse(p.is_symlink(), f"symlink in stage {p.relative_to(stage)}")
        for line in manifest_lines:
            m = re.match(r"^([0-9a-f]{64})  (\S+)  owner=(\S+)$", line)
            self.assertIsNotNone(m, line)
            digest, rel, owner_rel = m.groups()
            staged = stage / rel
            owner = ROOT / owner_rel
            self.assertTrue(owner.is_file(), owner_rel)
            self.assertEqual(sha256(staged), digest, rel)
            self.assertEqual(staged.read_bytes(), owner.read_bytes(), rel)
        self.assertEqual((stage / "kernel/memory.blood").read_bytes(),
                         (ROOT / "components/memory/memory.blood").read_bytes())
        # Staged clean tree supports generator check, static fixture check, and oracle
        # from an unrelated cwd without reading any private sibling tree.
        cwd_dir = temp_dir(self, ".tmp-portable-")
        for script in ("tests/hardening/generate_early_guest_tests.py",
                       "tests/hardening/early_guest_fixture_tests.py"):
            if script.endswith("generate_early_guest_tests.py"):
                argv = [sys.executable, "-B", str(stage / script), "--check"]
            else:
                argv = [sys.executable, "-B", str(stage / script),
                        str(stage / "hardening-fixtures"), str(stage)]
            p2 = run(argv, cwd=cwd_dir)
            self.assertEqual(p2.returncode, 0, f"{script}: {p2.stdout}")
        p2 = run([sys.executable, "-B", str(BASE / "oracle.py"),
                  str(stage / "hardening-fixtures"), str(stage)], cwd=cwd_dir)
        self.assertEqual(p2.returncode, 0, p2.stdout)
        # Staged manifest/check mutation is detected.
        (stage / "kernel/early.blood").write_text(
            (stage / "kernel/early.blood").read_text() + "\n// tamper\n")
        p2 = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                  "--root", str(ROOT), "--stage-dir", stage_rel, "--check"], cwd=ROOT)
        self.assertNotEqual(p2.returncode, 0, p2.stdout)
        # Clean removes only marked stage.
        p2 = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                  "--root", str(ROOT), "--stage-dir", stage_rel, "--clean"], cwd=ROOT)
        self.assertEqual(p2.returncode, 0, p2.stdout)
        self.assertIn("staging_clean=PASS", p2.stdout)
        self.assertFalse(stage.exists())

    def test_workspace_root_containment_missing_project_and_nested_scratch_refusal(self):
        root = make_isolated_root(self, ".tmp-ws-")
        overlay = root / "boot" / "map-guest-v1"
        (root / ".bloodos" / "tmp").mkdir(parents=True, exist_ok=True)
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("BLOODOS_", "BLOOD_")) and k != "GIT_DIR"
        }
        env.update({
            "BLOODOS_WORKSPACE_ROOT": str(root),
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(root / ".bloodos" / "tmp"),
        })
        gen = overlay / "scripts" / "generate_manifests.py"
        stage_script = overlay / "scripts" / "stage.py"
        # Explicit workspace root keeps root discovery inside the isolated copy.
        proc = run([sys.executable, "-B", str(gen), "--check"], cwd=root, env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        stage_rel = ".bloodos/work/team-map-final/ws-stage"
        proc = run(
            [sys.executable, "-B", str(stage_script), "--root", str(root),
             "--stage-dir", stage_rel],
            cwd=root, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn(f"files={STAGE_FILES}", proc.stdout)
        proc = run(
            [sys.executable, "-B", str(stage_script), "--root", str(root),
             "--stage-dir", stage_rel, "--clean"],
            cwd=root, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        # Invalid workspace overrides fail closed path-safely before root discovery.
        link = root.parent / f"ws-link-{os.getpid()}"
        if link.is_symlink():
            link.unlink()
        link.symlink_to(root, target_is_directory=True)
        self.addCleanup(lambda: link.unlink() if link.is_symlink() else None)
        for bad in (
            "relative-root",
            str(link),
            str(root) + "/",
            str(root) + "//",
            str(root) + "/../isolated-missing",
            str(root) + "/../team-map-final",
            str(link) + "/../x",
            str(root / "PROJECT.md"),
        ):
            with self.subTest(workspace=bad):
                bad_env = dict(env, BLOODOS_WORKSPACE_ROOT=bad)
                p2 = run([sys.executable, "-B", str(gen), "--check"], cwd=root, env=bad_env)
                self.assertNotEqual(p2.returncode, 0, bad)
                self.assertIn("invalid BLOODOS_WORKSPACE_ROOT", p2.stdout)
        # A workspace root mismatch cannot silently resolve the live checkout.
        live_env = dict(env, BLOODOS_WORKSPACE_ROOT=str(ROOT))
        p2 = run([sys.executable, "-B", str(gen), "--check"], cwd=root, env=live_env)
        self.assertNotEqual(p2.returncode, 0)
        self.assertTrue(
            "escaped BLOODOS_WORKSPACE_ROOT" in p2.stdout
            or "cannot locate checkout root" in p2.stdout,
            p2.stdout,
        )
        # Missing PROJECT.md must fail closed rather than climbing to the live checkout.
        (root / "PROJECT.md").unlink()
        p2 = run([sys.executable, "-B", str(gen), "--check"], cwd=root, env=env)
        self.assertNotEqual(p2.returncode, 0)
        self.assertIn("cannot locate checkout root", p2.stdout)
        (root / "PROJECT.md").write_bytes((ROOT / "PROJECT.md").read_bytes())
        # Nested private/.bloodos scratch segments and escaping --root are refused.
        for bad_stage in (
            ".bloodos/work/nested/.bloodos/job",
            ".bloodos/work/nested/private/job",
            ".bloodos/private/job",
        ):
            p2 = run(
                [sys.executable, "-B", str(stage_script), "--root", str(root),
                 "--stage-dir", bad_stage],
                cwd=root, env=env,
            )
            self.assertNotEqual(p2.returncode, 0, bad_stage)
            self.assertFalse((root / bad_stage).exists(), bad_stage)
        p2 = run(
            [sys.executable, "-B", str(stage_script), "--root", str(ROOT),
             "--stage-dir", ".bloodos/work/team-map-final/escape"],
            cwd=root, env=env,
        )
        self.assertNotEqual(p2.returncode, 0)
        self.assertIn("must be this checkout root or an isolated copy", p2.stdout)

    def test_clean_file_only_checkout_parity_and_empty_dir_tolerance(self):
        # A clean file-only checkout (as Git/public profiles materialize) has no
        # empty directories. Build one without touching the live overlay or any
        # user files, then confirm parity and that empty dirs/user files survive.
        root = temp_dir(self, ".tmp-fileonly-")
        shutil.copy2(ROOT / "PROJECT.md", root / "PROJECT.md")
        for rel in C.INPUT_PINS:
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)
        src_overlay = BASE
        dst_overlay = root / C.OVERLAY_REL
        for p in sorted(src_overlay.rglob("*")):
            if p.is_dir():
                continue
            rel = p.relative_to(src_overlay)
            if "__pycache__" in rel.parts or p.suffix == ".pyc":
                continue
            dst = dst_overlay / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
        self.assertFalse(any(
            p.is_dir() and not any(p.iterdir())
            for p in dst_overlay.rglob("*")
        ))
        self.assertEqual(C.overlay_source_files(dst_overlay),
                         C.overlay_source_files(src_overlay))
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("BLOODOS_", "BLOOD_")) and k != "GIT_DIR"
        }
        (root / ".bloodos" / "tmp").mkdir(parents=True, exist_ok=True)
        env.update({"PYTHONDONTWRITEBYTECODE": "1",
                    "TMPDIR": str(root / ".bloodos" / "tmp")})
        gen = dst_overlay / "scripts" / "generate_manifests.py"
        stage_script = dst_overlay / "scripts" / "stage.py"
        proc = run([sys.executable, "-B", str(gen), "--check"], cwd=root, env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        # An empty tests/unit directory and user files are tolerated/retained.
        empty_unit = dst_overlay / "tests" / "unit"
        empty_unit.mkdir(parents=True, exist_ok=True)
        user_file = root / "keep-user.txt"
        user_file.write_text("keep\n", encoding="utf-8")
        empty_user_dir = root / "keep-empty-dir"
        empty_user_dir.mkdir()
        proc = run([sys.executable, "-B", str(gen), "--check"], cwd=root, env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        stage_rel = ".bloodos/work/team-map-final/fileonly-stage"
        proc = run(
            [sys.executable, "-B", str(stage_script), "--root", str(root),
             "--stage-dir", stage_rel],
            cwd=root, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn(f"files={STAGE_FILES}", proc.stdout)
        self.assertTrue(empty_unit.is_dir())
        self.assertEqual(user_file.read_text(encoding="utf-8"), "keep\n")
        self.assertTrue(empty_user_dir.is_dir())
        proc = run(
            [sys.executable, "-B", str(stage_script), "--root", str(root),
             "--stage-dir", stage_rel, "--clean"],
            cwd=root, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertFalse((root / stage_rel).exists())
        self.assertTrue(empty_unit.is_dir())
        self.assertEqual(user_file.read_text(encoding="utf-8"), "keep\n")
        self.assertTrue(empty_user_dir.is_dir())

    def test_clean_isolated_root_staging_and_pin_tamper_refusal(self):
        root = make_isolated_root(self)
        stage_rel = ".bloodos/work/team-map-final/stage"
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(root), "--stage-dir", stage_rel], cwd=root)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn(f"files={STAGE_FILES}", proc.stdout)
        stage = root / stage_rel
        self.assertEqual(len((stage / "MANIFEST.sha256").read_text().splitlines()), STAGE_FILES)
        # No private sibling dependency: run oracle/staged checks with root cwd.
        p2 = run([sys.executable, "-B", str(stage / "tests/hardening/early_guest_fixture_tests.py"),
                  str(stage / "hardening-fixtures"), str(stage)], cwd=stage)
        self.assertEqual(p2.returncode, 0, p2.stdout)
        # Tamper a preserved tracked pin source in isolated root -> stage refuses before write.
        root2 = make_isolated_root(self)
        (root2 / "boot/kernel/main.blood").write_text("tampered\n")
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(root2), "--stage-dir", stage_rel], cwd=root2)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("published input drift", proc.stdout)
        self.assertFalse((root2 / stage_rel).exists())
        # Tamper overlay generated fixture blob -> manifest generator check refuses.
        root3 = make_isolated_root(self)
        blob = root3 / "boot/map-guest-v1/hardening-fixtures/early_guest/valid_minimal.bin"
        blob.write_bytes(blob.read_bytes() + b"\x00")
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(root3), "--stage-dir", stage_rel], cwd=root3)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((root3 / stage_rel).exists())
        # Tamper generated manifest -> check refuses.
        root4 = make_isolated_root(self)
        man = root4 / "boot/map-guest-v1/STAGE_MANIFEST.json"
        man.write_text(man.read_text().replace('"qemu_fixtures": 20', '"qemu_fixtures": 19', 1))
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(root4), "--stage-dir", stage_rel], cwd=root4)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((root4 / stage_rel).exists())

    def test_staging_containment_private_symlink_and_unmarked_refusal(self):
        for bad in ("../escape", ".bloodos/private/x", "private/stage",
                    "/tmp/map-guest-v1-stage"):
            proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                        "--root", str(ROOT), "--stage-dir", bad], cwd=ROOT)
            self.assertNotEqual(proc.returncode, 0, bad)
        # Symlink stage path refused and nothing written through it.
        tmp = temp_dir(self, ".tmp-link-")
        target = tmp / "target"
        target.mkdir()
        link = SCRATCH / f"symlink-stage-{os.getpid()}"
        if link.exists() or link.is_symlink():
            link.unlink()
        self.addCleanup(lambda: link.unlink() if link.is_symlink() else None)
        link.symlink_to(tmp / "target", target_is_directory=True)
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(ROOT),
                    "--stage-dir", f".bloodos/work/team-map-final/{link.name}"], cwd=ROOT)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(list(target.iterdir()), [])
        # Existing unmarked directory is never replaced or deleted.
        unmarked = SCRATCH / f"unmarked-{os.getpid()}"
        unmarked.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, unmarked, True)
        (unmarked / "keep.txt").write_text("keep\n")
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(ROOT),
                    "--stage-dir", f".bloodos/work/team-map-final/{unmarked.name}",
                    "--replace"], cwd=ROOT)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((unmarked / "keep.txt").read_text(), "keep\n")
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(ROOT),
                    "--stage-dir", f".bloodos/work/team-map-final/{unmarked.name}",
                    "--clean"], cwd=ROOT)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue((unmarked / "keep.txt").is_file())
        # Tampering generated case source is detected by generator check.
        tmp2 = temp_dir(self, ".tmp-gen-")
        ov = tmp2 / "overlay"
        shutil.copytree(BASE, ov, symlinks=False)
        case = ov / "tests/early_map/case_valid_minimal.blood"
        case.write_text(case.read_text() + "// hand edit\n")
        proc = run([sys.executable, "-B",
                    str(ov / "tests/hardening/generate_early_guest_tests.py"), "--check"],
                   cwd=ROOT)
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
