#!/usr/bin/env python3
"""Permanent lightweight regressions for portable cache guards and run2 binding.

Host shell/Python/inert-mock checks only: no compiler, build, VM, QEMU, heavy
scope, external scratch, worktree, delegation, or Git write. Temporary trees
live under this package and are removed on every test.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PACKAGE = Path(__file__).resolve().parents[1]
SCRIPTS = PACKAGE / "scripts"
TESTS = PACKAGE / "tests"
GUARD = SCRIPTS / "cache_guard.sh"
PREPARE = SCRIPTS / "prepare_scratch.sh"
MOCK = SCRIPTS / "mock_blood.sh"
VERIFY_RUNTIME = SCRIPTS / "verify_runtime_evidence.py"
VERIFY_SNAPSHOT = PACKAGE / "prototype" / "verify_snapshot.py"
REAL_STAT = shutil.which("stat") or "/usr/bin/stat"

ALL_SCRATCH_DIRS = (
    "", "work", "work/tmp", "work/.git", "work/db", "work/workspace",
    "work/workspace/scripts", "cache", "cache/pkgcache", "cache/xdg",
    "home", "art",
)
STRIP_ENV = (
    "BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE",
    "MOCK_INVOCATION_MARKER", "MOCK_FORCE_WARNING",
)


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in STRIP_ENV:
        env.pop(key, None)
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"})
    if extra:
        env.update(extra)
    return env


def run(cmd, *, cwd: Path = PACKAGE, env: dict[str, str] | None = None):
    return subprocess.run(
        cmd, cwd=str(cwd), env=env or clean_env(), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def make_lane(root: Path):
    lane = root / "workspace" / "lane"
    lane.mkdir(parents=True, mode=0o700, exist_ok=True)
    return lane, lane / ".gated-scratch"


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _copy_package(dst_root: Path) -> Path:
    dst = dst_root / "verification/scheduler/deadline-queue"
    shutil.copytree(PACKAGE, dst)
    shutil.copytree(PACKAGE.parents[2] / "components/scheduler",
                    dst_root / "components/scheduler")
    return dst


def _regen_snapshot(pkg: Path) -> None:
    r = run([sys.executable, "-B", str(pkg / "prototype/make_snapshot.py")], cwd=pkg)
    if r.returncode != 0:
        raise AssertionError(r.stdout)


def _update_meta(pkg: Path, section: str, name: str) -> None:
    path = pkg / "evidence/runtime-binding.json"
    binding = json.loads(path.read_text(encoding="utf-8"))
    data = (pkg / "evidence" / f"runtime-{section}" / name).read_bytes()
    binding[section]["files"][name]["public_sha256"] = _sha_bytes(data)
    binding[section]["files"][name]["bytes"] = len(data)
    path.write_text(json.dumps(binding, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"mutation token missing in {path}: {old!r}")
    path.write_text(text.replace(old, new), encoding="utf-8")


class CacheGuardRegressionTests(unittest.TestCase):
    def test_inert_mock_reproduces_0775_rejection_and_accepts_0755(self) -> None:
        with tempfile.TemporaryDirectory(prefix=".tmp-cache-guard-", dir=PACKAGE) as td:
            root = Path(td)
            _lane, scr = make_lane(root)
            cache = scr / "cache"
            p = run(["bash", "-c",
                     f"umask 002; mkdir -p -m 0700 '{cache}/pkgcache'"])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o775,
                             "old nested mkdir under umask 002 reproduces 0775")

            marker = root / "invoked.txt"
            log = root / "mock.log"
            env = clean_env({"BLOOD_CACHE_DIR": str(cache),
                             "MOCK_INVOCATION_MARKER": str(marker)})
            m = run(["bash", str(MOCK)], env=env)
            log.write_text(m.stdout + m.stderr, encoding="utf-8")
            self.assertEqual(m.returncode, 0, "mock fallback exits success like compiler")
            self.assertIn("ignoring cache directory", m.stdout)
            self.assertIn("writable by group or others; remove write permission with chmod go-w",
                          m.stdout)
            self.assertTrue(marker.is_file(), "failure path invokes mock boundary")

            g = run(["bash", "-c",
                     f'. "{GUARD}"; cache_guard_log_no_fallback "{log}"'])
            self.assertNotEqual(g.returncode, 0)
            self.assertIn("cache fallback/disable warning observed", g.stderr)
            gc = run(["bash", "-c",
                      f'. "{GUARD}"; cache_guard_compiler_cache_dir "{cache}" cache'])
            self.assertNotEqual(gc.returncode, 0)
            self.assertIn("writable by group or others", gc.stderr)

            # Actual pinned compiler accepts 0755 (mode & 022 == 0).
            cache.chmod(0o755)
            ok = run(["bash", str(MOCK)], env=clean_env({"BLOOD_CACHE_DIR": str(cache)}))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("ok: mock accepted cache", ok.stdout)
            gc_ok = run(["bash", "-c",
                         f'. "{GUARD}"; cache_guard_compiler_cache_dir "{cache}" cache'])
            self.assertEqual(gc_ok.returncode, 0, gc_ok.stderr)
            # Lane scratch policy is stricter than compiler acceptance.
            gp = run(["bash", "-c",
                      f'. "{GUARD}"; cache_guard_private_dir "{cache}" cache'])
            self.assertNotEqual(gp.returncode, 0)
            self.assertIn("mode 755 is not private 0700", gp.stderr)

    def test_prepare_scratch_private_tree_under_umask_002_and_000(self) -> None:
        for um in ("002", "000"):
            with self.subTest(umask=um):
                with tempfile.TemporaryDirectory(prefix=".tmp-cache-prep-", dir=PACKAGE) as td:
                    root = Path(td)
                    lane, scr = make_lane(root)
                    p = run(["bash", "-c",
                             f'umask {um}; bash "{PREPARE}" "{scr}" "{lane}"'])
                    self.assertEqual(p.returncode, 0, p.stderr)
                    uid = os.getuid()
                    for rel in ALL_SCRATCH_DIRS:
                        path = scr / rel if rel else scr
                        st = path.lstat()
                        self.assertTrue(stat.S_ISDIR(st.st_mode), f"{rel or 'root'} dir")
                        self.assertFalse(path.is_symlink(), f"{rel or 'root'} symlink")
                        self.assertEqual(stat.S_IMODE(st.st_mode), 0o700,
                                         f"{rel or 'root'} mode")
                        self.assertEqual(st.st_uid, uid, f"{rel or 'root'} owner")

                    marker = root / "invoked.txt"
                    log = root / "mock.log"
                    m = run(["bash", str(MOCK)], env=clean_env({
                        "BLOOD_CACHE_DIR": str(scr / "cache"),
                        "MOCK_INVOCATION_MARKER": str(marker),
                    }))
                    log.write_text(m.stdout + m.stderr, encoding="utf-8")
                    self.assertEqual(m.returncode, 0, m.stderr)
                    self.assertIn("ok: mock accepted cache", m.stdout)
                    self.assertNotIn("ignoring", m.stdout)
                    self.assertTrue(marker.is_file())
                    g = run(["bash", "-c",
                             f'. "{GUARD}"; cache_guard_log_no_fallback "{log}"'])
                    self.assertEqual(g.returncode, 0, g.stderr)

    def test_pre_invocation_controls_block_mock_and_guards_reject_paths(self) -> None:
        controls = ("mode", "missing-cache", "missing-pkgcache",
                    "symlink-cache", "symlink-pkgcache", "forbidden-prefix")
        for control in controls:
            with self.subTest(control=control):
                with tempfile.TemporaryDirectory(prefix=".tmp-cache-ctl-", dir=PACKAGE) as td:
                    root = Path(td)
                    lane, scr = make_lane(root)
                    p = run(["bash", str(PREPARE), str(scr), str(lane)])
                    self.assertEqual(p.returncode, 0, p.stderr)
                    if control == "mode":
                        (scr / "cache").chmod(0o755)
                    elif control == "missing-cache":
                        shutil.rmtree(scr / "cache")
                    elif control == "missing-pkgcache":
                        shutil.rmtree(scr / "cache/pkgcache")
                    elif control == "symlink-cache":
                        real = scr / "cache.real"
                        (scr / "cache").rename(real)
                        (scr / "cache").symlink_to(real)
                    elif control == "symlink-pkgcache":
                        real = scr / "pkgcache.real"
                        (scr / "cache/pkgcache").rename(real)
                        (scr / "cache/pkgcache").symlink_to(real)

                    marker = root / "invoked.txt"
                    if control == "forbidden-prefix":
                        check = (f'. "{GUARD}"\n'
                                 f'cache_guard_not_under "{scr}" "{root}" scratch || exit 3\n')
                    else:
                        check = (f'. "{GUARD}"\n'
                                 f'cache_guard_scratch_tree "{scr}" "{lane}" || exit 3\n')
                    script = (
                        check
                        + f'BLOOD_CACHE_DIR="{scr}/cache" '
                        + f'MOCK_INVOCATION_MARKER="{marker}" bash "{MOCK}"\n'
                    )
                    r = run(["bash", "-c", script])
                    self.assertEqual(r.returncode, 3, f"{control}: {r.stdout} {r.stderr}")
                    self.assertFalse(marker.exists(),
                                     f"{control}: mock must not be invoked after guard failure")
                    self.assertIn("cache_guard:", r.stderr)

        with tempfile.TemporaryDirectory(prefix=".tmp-cache-path-", dir=PACKAGE) as td:
            root = Path(td)
            lane, scr = make_lane(root)
            p = run(["bash", str(PREPARE), str(scr), str(lane)])
            self.assertEqual(p.returncode, 0, p.stderr)
            r = run(["bash", "-c",
                     f'. "{GUARD}"; cache_guard_under_lane "{scr}" "{lane}" other-leaf'])
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("scratch escapes lane", r.stderr)
            wrong = root / "workspace" / "other" / ".gated-scratch"
            wrong.parent.mkdir(parents=True)
            p2 = run(["bash", str(PREPARE), str(wrong), str(lane)])
            self.assertNotEqual(p2.returncode, 0)
            self.assertIn("unexpected scratch path", p2.stderr)
            self.assertFalse(wrong.exists())
            missing = root / "workspace" / "lane" / ".missing-leaf"
            r2 = run(["bash", "-c",
                      f'. "{GUARD}"; cache_guard_scratch_tree "{missing}" "{lane}"'])
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("missing directory", r2.stderr)

    def test_symlink_leaf_and_parent_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix=".tmp-cache-sym-", dir=PACKAGE) as td:
            root = Path(td)
            lane, scr = make_lane(root)
            victim = root / "victim"
            victim.mkdir(mode=0o755)
            (victim / "keep.txt").write_text("keep\n", encoding="utf-8")
            scr.symlink_to(victim)
            p = run(["bash", str(PREPARE), str(scr), str(lane)])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(scr.is_symlink(), "prepare replaces only the leaf symlink")
            self.assertEqual(stat.S_IMODE(scr.stat().st_mode), 0o700)
            self.assertEqual((victim / "keep.txt").read_text(encoding="utf-8"), "keep\n")
            self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o755,
                             "symlink target directory must stay unchanged")

            lane2, scr2 = make_lane(root / "other")
            alias = root / "other" / "alias-lane"
            alias.symlink_to(lane2)
            p2 = run(["bash", str(PREPARE), str(alias / ".gated-scratch"), str(alias)])
            self.assertNotEqual(p2.returncode, 0)
            self.assertIn("lane must not be a symlink", p2.stderr)
            self.assertFalse((lane2 / ".gated-scratch").exists())

    def test_guard_enforces_owner_uid_and_mode_preconditions(self) -> None:
        with tempfile.TemporaryDirectory(prefix=".tmp-cache-own-", dir=PACKAGE) as td:
            root = Path(td)
            d = root / "owned"
            d.mkdir(mode=0o700)
            fakebin = root / "bin"
            fakebin.mkdir(mode=0o700)
            fake_stat = fakebin / "stat"
            fake_stat.write_text(
                "#!/bin/bash\n"
                "if [ \"$1\" = \"-c\" ] && [ \"$2\" = \"%u\" ]; then echo 4242; exit 0; fi\n"
                f"exec {REAL_STAT} \"$@\"\n",
                encoding="utf-8",
            )
            fake_stat.chmod(0o700)
            env = clean_env({"PATH": f"{fakebin}:{os.environ.get('PATH', '')}"})
            r = run(["bash", "-c",
                     f'. "{GUARD}"; cache_guard_private_dir "{d}" owned'], env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("owned by uid 4242", r.stderr)
            r_empty = run(["bash", "-c",
                           f'. "{GUARD}"; cache_guard_private_dir "" empty'])
            self.assertNotEqual(r_empty.returncode, 0)
            self.assertIn("empty path", r_empty.stderr)
            r_missing = run(["bash", "-c",
                             f'. "{GUARD}"; cache_guard_private_dir "{root}/absent" absent'])
            self.assertNotEqual(r_missing.returncode, 0)
            self.assertIn("not a directory", r_missing.stderr)
            d.chmod(0o755)
            r_mode = run(["bash", "-c",
                          f'. "{GUARD}"; cache_guard_private_dir "{d}" owned'])
            self.assertNotEqual(r_mode.returncode, 0)
            self.assertIn("mode 755 is not private 0700", r_mode.stderr)
            d.chmod(0o775)
            r_comp = run(["bash", "-c",
                          f'. "{GUARD}"; cache_guard_compiler_cache_dir "{d}" owned'])
            self.assertNotEqual(r_comp.returncode, 0)
            self.assertIn("writable by group or others", r_comp.stderr)

    def test_fallback_detector_variants_and_log_path_controls(self) -> None:
        warnings = (
            'blood: ignoring cache directory "/x/cache" (is a symlink); using "/y"\n',
            'blood: ignoring BLOOD_CACHE_DIR (must be an absolute path without dot '
            'segments, control bytes, or padding); using "/y"\n',
            'blood: ignoring BLOOD_OBJ_CACHE (directory is not usable); '
            'object cache disabled\n',
            'warning: ignoring invalid cache directory in config; '
            'automatic cache prune skipped\n',
        )
        with tempfile.TemporaryDirectory(prefix=".tmp-cache-log-", dir=PACKAGE) as td:
            root = Path(td)
            for i, text in enumerate(warnings):
                log = root / f"warn{i}.log"
                log.write_text(text, encoding="utf-8")
                r = run(["bash", "-c",
                         f'. "{GUARD}"; cache_guard_log_no_fallback "{log}"'])
                self.assertNotEqual(r.returncode, 0, text)
                self.assertIn("cache fallback/disable warning observed", r.stderr)

            clean = root / "clean.log"
            clean.write_text("ok: check\nclock.MonotonicClock: advice lint\n", encoding="utf-8")
            r = run(["bash", "-c",
                     f'. "{GUARD}"; cache_guard_log_no_fallback "{clean}"'])
            self.assertEqual(r.returncode, 0, r.stderr)

            missing = root / "missing.log"
            r = run(["bash", "-c",
                     f'. "{GUARD}"; cache_guard_log_no_fallback "{missing}"'])
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("missing or symlink", r.stderr)
            link = root / "link.log"
            link.symlink_to(clean)
            r = run(["bash", "-c",
                     f'. "{GUARD}"; cache_guard_log_no_fallback "{link}"'])
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("missing or symlink", r.stderr)

            m = run(["bash", str(MOCK)], env=clean_env({
                "BLOOD_CACHE_DIR": "/x/cache", "MOCK_FORCE_WARNING": "var"}))
            self.assertEqual(m.returncode, 0, m.stderr)
            self.assertIn("ignoring BLOOD_CACHE_DIR", m.stdout)

    def test_runtime_evidence_binding_and_distinctions(self) -> None:
        r = run([sys.executable, "-B", str(VERIFY_RUNTIME)])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS verify_runtime_evidence:", r.stdout)
        binding = json.loads((PACKAGE / "evidence" / "runtime-binding.json").read_text(
            encoding="utf-8"))
        self.assertEqual(binding["tested_sources"]["stage_manifest_sha256"],
                         "09e7cdfe1bb55bb161742d2b477e39323cec92491855f63757c881478658ccbf")
        self.assertEqual(binding["tested_runner"]["run2_corrected_runner"]["original_sha256"],
                         "0feb7b05bd9f7e76be9182b2088ac834b0b9824fb2163c0dcc0abc0385b80594")
        self.assertEqual(
            binding["tested_runner"]["run1_pre_correction_runner"]["original_sha256"],
            "92e78a3f13f0df6a808f32aeb83c95be4c77cff45f91c8bf899f7727e598df0f",
        )
        self.assertNotEqual(
            binding["tested_runner"]["run2_corrected_runner"]["original_sha256"],
            binding["tested_runner"]["run1_pre_correction_runner"]["original_sha256"],
        )
        self.assertIn("not compiled or executed in run2",
                      binding["later_guard_changes"]["status"])
        self.assertEqual(len(binding["run2"]["files"]), 14)
        self.assertEqual(len(binding["run1"]["files"]), 14)
        check_log = (PACKAGE / "evidence/runtime-run1/check.log").read_text(encoding="utf-8")
        self.assertIn("ignoring cache directory", check_log)
        self.assertIn("writable by group or others", check_log)
        self.assertIn("not public-API reachable",
                      binding["model_only_exhaustion"]["detail"])
        self.assertIn("model private-state injection only",
                      binding["model_only_exhaustion"]["scope"])
        ids = {item["id"] for item in binding["preserved_earliest_failures"]}
        self.assertEqual(ids, {
            "scheduler-frozen-false-counteroverflow",
            "runtime-run1-cache-0775-fallback",
        })

    def test_scripts_privacy_syntax_and_snapshot_invariants(self) -> None:
        for script in ("cache_guard.sh", "prepare_scratch.sh", "mock_blood.sh"):
            r = run(["bash", "-n", str(SCRIPTS / script)])
            self.assertEqual(r.returncode, 0, f"{script}: {r.stderr}")
        guard_text = GUARD.read_text(encoding="utf-8")
        self.assertIn('mode="$(stat -c \'%a\' -- "$path"', guard_text)
        self.assertIn('8#022', guard_text)
        self.assertIn("cache_guard_log_no_fallback", guard_text)
        prep_text = PREPARE.read_text(encoding="utf-8")
        self.assertIn("umask 077", prep_text)
        self.assertIn("chmod 700", prep_text)
        self.assertIn("cache_guard_scratch_tree", prep_text)
        self.assertIn("cache_guard_canonical_dir", prep_text)
        for text in (guard_text, prep_text, MOCK.read_text(encoding="utf-8")):
            self.assertNotIn("rm -rf /", text)
        self.assertTrue(VERIFY_RUNTIME.is_file())
        self.assertIn("later_guard_changes", binding_text := (
            PACKAGE / "evidence/runtime-binding.json").read_text(encoding="utf-8"))
        self.assertIn("not compiled or executed in run2", binding_text)

        sys.path.insert(0, str(PACKAGE / "prototype"))
        import verify_snapshot  # noqa: PLC0415
        errors, info = verify_snapshot.verify()
        self.assertEqual(errors, [], "snapshot/pins must verify after owner regeneration")
        self.assertEqual(verify_snapshot.privacy_scan(), [], "package privacy scan clean")
        self.assertGreaterEqual(info.get("manifest_files", 0), 17)
        manifest = (PACKAGE / "snapshot" / "MANIFEST.sha256").read_text(encoding="utf-8")
        for prefix in ("scripts/cache_guard.sh", "scripts/prepare_scratch.sh",
                       "scripts/mock_blood.sh", "tests/test_cache_guards.py",
                       "evidence/runtime-binding.json",
                       "evidence/runtime-run2/check.log"):
            self.assertIn("  " + prefix + "\n", manifest)


    def test_mutated_identity_controls_fail_closed(self) -> None:
        def mutate_stage_agents(pkg: Path) -> None:
            path = pkg / "evidence/runtime-binding.json"
            binding = json.loads(path.read_text(encoding="utf-8"))
            binding["tested_sources"]["stage_files"]["AGENTS.md"] = "0" * 64
            path.write_text(json.dumps(binding, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")

        def mutate_pkg_duplicate(pkg: Path) -> None:
            path = pkg / "evidence/runtime-run2/pkg-sha256.txt"
            lines = [line for line in path.read_text(encoding="utf-8").splitlines()
                     if not line.endswith("  demo.blood")]
            lines.append("58ae4a69ad8ae668bfec4c1a8078bab0129e429df71acb58feb1e72a4b7d7d2d  package.blood")
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            _update_meta(pkg, "run2", "pkg-sha256.txt")

        def mutate_guard_stale(pkg: Path) -> None:
            path = pkg / "evidence/runtime-binding.json"
            binding = json.loads(path.read_text(encoding="utf-8"))
            binding["later_guard_changes"]["integrated_portable_guards"][
                "scripts/verify_runtime_evidence.py"]["sha256"] = "2" * 64
            path.write_text(json.dumps(binding, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")

        def mutate_run2_build(pkg: Path) -> None:
            (pkg / "evidence/runtime-run2/build.log").write_text(
                "FAIL: build did not happen\n", encoding="utf-8")
            _update_meta(pkg, "run2", "build.log")

        def mutate_run2_identity(pkg: Path) -> None:
            (pkg / "evidence/runtime-run2/identity-check.log").write_text(
                "FAIL identities=0\n", encoding="utf-8")
            _update_meta(pkg, "run2", "identity-check.log")

        def mutate_run2_run_txt(pkg: Path) -> None:
            path = pkg / "evidence/runtime-run2/run.txt"
            path.write_text(path.read_text(encoding="utf-8")
                            .replace("lane=<lane>", "lane=evil"), encoding="utf-8")
            _update_meta(pkg, "run2", "run.txt")

        def mutate_run1_build(pkg: Path) -> None:
            (pkg / "evidence/runtime-run1/build.log").write_text(
                "ok: built scheduler.demo.main -> <scratch>/art/scheduler-demo-x64\n",
                encoding="utf-8")
            _update_meta(pkg, "run1", "build.log")

        def mutate_run1_pkg(pkg: Path) -> None:
            _replace(pkg / "evidence/runtime-run1/pkg-sha256.txt", "ea2a4678", "0" * 8)
            _update_meta(pkg, "run1", "pkg-sha256.txt")

        def mutate_binding_commit(pkg: Path) -> None:
            path = pkg / "evidence/runtime-binding.json"
            binding = json.loads(path.read_text(encoding="utf-8"))
            binding["published_baseline_commit"] = "0" * 40
            path.write_text(json.dumps(binding, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")

        def mutate_binding_classification(pkg: Path) -> None:
            path = pkg / "evidence/runtime-binding.json"
            binding = json.loads(path.read_text(encoding="utf-8"))
            binding["run1"]["classification"] = "Blood source defect"
            path.write_text(json.dumps(binding, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")

        def mutate_run2_elf(pkg: Path) -> None:
            _replace(pkg / "evidence/runtime-run2/standalone.txt",
                     "ELF 64-bit LSB executable, x86-64",
                     "ELF 32-bit LSB executable, i386")
            _update_meta(pkg, "run2", "standalone.txt")

        def mutate_run2_lint_warning(pkg: Path) -> None:
            path = pkg / "evidence/runtime-run2/lint.log"
            path.write_text('blood: ignoring cache directory "<scratch>/cache" (bad); '
                            'using "<x>"\n' + path.read_text(encoding="utf-8"),
                            encoding="utf-8")
            _update_meta(pkg, "run2", "lint.log")

        def mutate_run2_demo(pkg: Path) -> None:
            old = "762f714c8a05f8fce6c9de4b5dbe53259e92cb73a59840d528bc7ce5d264c368"
            new = "a" * 64
            for rel in ("evidence/runtime-run2/demo-sha256.txt",
                        "evidence/runtime-run2/standalone.txt"):
                _replace(pkg / rel, old, new)
            _update_meta(pkg, "run2", "demo-sha256.txt")
            _update_meta(pkg, "run2", "standalone.txt")

        def mutate_run2_test_list(pkg: Path) -> None:
            _replace(pkg / "evidence/runtime-run2/test-list.log",
                     "scheduler.tests.yield avoids", "scheduler.tests.yield EVIL")
            _update_meta(pkg, "run2", "test-list.log")

        def mutate_run1_check(pkg: Path) -> None:
            (pkg / "evidence/runtime-run1/check.log").write_text(
                "ok: check\n", encoding="utf-8")
            _update_meta(pkg, "run1", "check.log")

        mutations = (
            ("stage-files-agents", mutate_stage_agents),
            ("pkg-duplicate-drop-demo", mutate_pkg_duplicate),
            ("integrated-guard-stale", mutate_guard_stale),
            ("run2-build-log", mutate_run2_build),
            ("run2-identity-check", mutate_run2_identity),
            ("run2-run-txt", mutate_run2_run_txt),
            ("run1-build-warning", mutate_run1_build),
            ("run1-pkg-hash", mutate_run1_pkg),
            ("binding-published-commit", mutate_binding_commit),
            ("binding-run1-classification", mutate_binding_classification),
            ("run2-standalone-elf", mutate_run2_elf),
            ("run2-lint-extra-warning", mutate_run2_lint_warning),
            ("run2-demo-sha", mutate_run2_demo),
            ("run2-test-list-identity", mutate_run2_test_list),
            ("run1-check-warning", mutate_run1_check),
        )
        with tempfile.TemporaryDirectory(prefix=".tmp-evidence-mut-") as td:
            root = Path(td)
            clean = _copy_package(root / "clean")
            _regen_snapshot(clean)
            r = run([sys.executable, "-B",
                     str(clean / "scripts/verify_runtime_evidence.py")], cwd=clean)
            self.assertEqual(r.returncode, 0, r.stdout)
            shutil.rmtree(root / "clean")
            for name, mutate in mutations:
                pkg = _copy_package(root / name)
                mutate(pkg)
                _regen_snapshot(pkg)
                r = run([sys.executable, "-B",
                         str(pkg / "scripts/verify_runtime_evidence.py")], cwd=pkg)
                self.assertNotEqual(r.returncode, 0,
                                    f"{name} must fail closed: {r.stdout}")
                shutil.rmtree(root / name)


if __name__ == "__main__":
    unittest.main()
