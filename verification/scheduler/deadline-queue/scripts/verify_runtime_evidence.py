#!/usr/bin/env python3
"""Verify sanitized runtime-evidence binding, tested source/runner identity,
earliest failures, later guard distinctions, and model-only exhaustion claims.

Read-only lightweight host check: no compiler/build/VM/QEMU/scope/Git write.

Staged publish-review hardening: recomputes the tested stage manifest from the
stage_files table, pins the exact stage/pkg/run/runner file sets, checks every
integrated guard hash, checks run1/run2 semantic log identities, and pins the
binding-ledger classification/distinction fields. Applying this file requires
regenerating the binding ledger and snapshot manifest/pins from their owners.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
ROOT = PACKAGE.parents[2]
sys.path.insert(0, str(PACKAGE / "prototype"))

import verify_snapshot  # noqa: E402

EXPECTED_PUBLISHED_COMMIT = "1478fe0b1a23dd1f25550e168654c63f7c024fb791fe9eaf4e5f716078e92dc1"
EXPECTED_STAGE_MANIFEST = "09e7cdfe1bb55bb161742d2b477e39323cec92491855f63757c881478658ccbf"
EXPECTED_TESTED_RUNNER = "0feb7b05bd9f7e76be9182b2088ac834b0b9824fb2163c0dcc0abc0385b80594"
EXPECTED_TESTED_PREPARE = "2d9412e79712426e04fb988495a80f6ba0cd3335efc9fa63111b150faf58d68b"
EXPECTED_PRE_CORRECTION_RUNNER = "92e78a3f13f0df6a808f32aeb83c95be4c77cff45f91c8bf899f7727e598df0f"
EXPECTED_LATER_REVIEW_FIXES = {
    "run_gated.sh": "1f1acdd13f0e70745d3a151c4d671eb26cec41038d7b467562591e1adee4f7a7",
    "prepare_scratch.sh": "ee94fbe8143c277f14ace13873717e5bfcb6286591762a4bba680a01dd4102ec",
    "cache_guard.sh": "dfa674b4e319bb8b51aae2a84f18d7b697bbb43031eb25ab2c84224004dfa875",
    "mock_blood.sh": "4b75432541f9e9269f7e81ad4729901b605ae5b9727536e8622547bbb05b4229",
}
EXPECTED_DEMO_SHA = "762f714c8a05f8fce6c9de4b5dbe53259e92cb73a59840d528bc7ce5d264c368"
EXPECTED_STAGE_FILES = {
    "AGENTS.md": "63e76bcade657b671cd85f367c0afbea9a95de91068b68960d64696f36f149bf",
    "HANDOFF.md": "6b36f2262eeb8657e4726f378c81832d43fdbcb412c3a4a09a093a90ea726bc1",
    "README.md": "6c3ef615cc138bd880d37ffd1657bab6a77a301947ec4ec28a9bb9f19be4c706",
    "blood-lint.json": "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f",
    "clock.blood": "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    "clock_tests.blood": "567c5de866f2c979d902023c2c9c382dba9866fffa1817140a11667480c392e8",
    "demo.blood": "d1e486c58df33285c991d34b5c8176a801203dcad132598a9e85763b8ca9023a",
    "package.blood": "58ae4a69ad8ae668bfec4c1a8078bab0129e429df71acb58feb1e72a4b7d7d2d",
    "scheduler.blood": "81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79",
    "scheduler_tests.blood": "bbb78980e545b137518f2a0316e39e6ff4ae3ef637ad29b2767c679ab5f84409",
    "scripts/static_check.py": "68f2a747979aadd5fa96fad6cdf36dd5341be1eecc0e63fbf1895b974ac9db3c",
    "test.sh": "6da03f11ae4b49cde722d0066e0f9b033a1d548908966941c9e710afc6944b78",
}
EXPECTED_PUBLISHED_FIXED_INPUTS = {
    "clock.blood": "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    "clock_tests.blood": "567c5de866f2c979d902023c2c9c382dba9866fffa1817140a11667480c392e8",
    "scheduler.blood": "81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79",
}
EXPECTED_SOURCE_BASELINE_PINNED = {
    "demo.blood": "d1e486c58df33285c991d34b5c8176a801203dcad132598a9e85763b8ca9023a",
    "package.blood": "58ae4a69ad8ae668bfec4c1a8078bab0129e429df71acb58feb1e72a4b7d7d2d",
    "scheduler.blood": "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "scheduler_tests.blood": "bbb78980e545b137518f2a0316e39e6ff4ae3ef637ad29b2767c679ab5f84409",
    "scripts/static_check.py": "57f20089f4ca459631be3ebcde3dda6ea1b9c868f71020c416b552a61eab0d78",
    "test.sh": "2c32c4aa450166c013e64ccfe59d733cfe3e11e5df8dac587e5fc19c72a5d96e",
}
EXPECTED_PKG_FILES = [
    "clock.blood", "clock_tests.blood", "demo.blood", "package.blood",
    "scheduler.blood", "scheduler_tests.blood", "scripts/static_check.py",
    "test.sh", "blood-lint.json", "package.blood",
]
EXPECTED_RUN_FILES = {
    "build.log", "check.log", "demo-sha256.txt", "identity-check.log",
    "lint.log", "pkg-sha256.txt", "run.txt", "standalone.txt",
    "static-check.log", "status.txt", "test-list.log", "test-vm.log",
    "version.log", "vm-summary-check.log",
}
EXPECTED_RUNNER_FILES = {
    "run2-tested-run_gated.sh", "run2-tested-prepare_scratch.sh",
    "run1-pre-correction-run_gated.sh",
}
EXPECTED_INTEGRATED_GUARDS = {
    "scripts/cache_guard.sh", "scripts/prepare_scratch.sh", "scripts/mock_blood.sh",
    "scripts/import_runtime_evidence.py", "scripts/verify_runtime_evidence.py",
    "scripts/verify_integration.py", "tests/test_cache_guards.py",
}
EXPECTED_SANITIZATION_TOKENS = [
    "checkout-scratch", "lane-scratch", "lane-token",
    "ignored-root-slash", "ignored-root-bare", "home-token",
]
EXPECTED_RUN_TXT_LINES = [
    "lane=<lane>",
    f"published_commit={EXPECTED_PUBLISHED_COMMIT}",
    "tail_isolation=isolated-copy-of-published-verification-scheduler-deadline-queue",
    "scope=warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim",
    "scratch=cleaned-on-exit",
    f"stage_manifest_sha256={EXPECTED_STAGE_MANIFEST}",
]
EXPECTED_STATUS_LINES = [
    "status=PASS", "demo_exit=0", "native_identities=22",
    "model_verified=host-python-only", "scratch=cleaned",
]
EXPECTED_IDENTITY_CHECK = (
    "PASS test-list identities=22 summary=ok listed=22 picked=22 executed=0 "
    "passed=0 failed=0 skipped=0 refused=0"
)
EXPECTED_VM_SUMMARY_CHECK = (
    "PASS VM tests=22 summary=ok listed=0 picked=22 executed=22 passed=22 "
    "failed=0 skipped=0 refused=0"
)
EXPECTED_STATIC_CHECK = (
    "PASS scheduler static checks: lane files, package caps, delimiter balance, "
    "no-heap/no-std core tokens, guide size, and clean tree (not a compiler check)"
)
EXPECTED_VERSION = "blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)"
EXPECTED_BUILD = "ok: built scheduler.demo.main -> <scratch>/art/scheduler-demo-x64"
EXPECTED_LINT_ADVICE = "clock.MonotonicClock: advice lint[unmarked_copy]"
EXPECTED_RUN1_WARNING = (
    'blood: ignoring cache directory "<scratch>/cache" '
    "(writable by group or others; remove write permission with chmod go-w); "
    'using "<external-tmp-cache>"'
)
EXPECTED_RUN1_TEST_LIST_WARNINGS = [
    EXPECTED_RUN1_WARNING.replace('"<external-tmp-cache>"', '"<external-tmp-cache>/toolchain"'),
    EXPECTED_RUN1_WARNING.replace('"<external-tmp-cache>"', '"<external-tmp-cache>/toolchain"'),
    EXPECTED_RUN1_WARNING,
    EXPECTED_RUN1_WARNING,
]
EXPECTED_RUN1_TEST_VM_WARNINGS = [EXPECTED_RUN1_WARNING, EXPECTED_RUN1_WARNING]
EXPECTED_BINDING_KEYS = {
    "later_guard_changes", "model_only_exhaustion", "preserved_earliest_failures",
    "published_baseline_commit", "run1", "run2", "sanitization", "schema",
    "scope", "tested_runner", "tested_sources",
}
EXPECTED_TESTED_SOURCES_KEYS = {
    "published_fixed_inputs", "runtime_pins_production_baseline",
    "runtime_pins_stage_manifest_sha256", "source_baseline_pinned",
    "stage_files", "stage_manifest_sha256",
}
EXPECTED_TESTED_RUNNER_KEYS = {
    "run1_binding_basis", "run1_pre_correction_runner", "run2_binding_basis",
    "run2_corrected_prepare", "run2_corrected_runner",
}
EXPECTED_LATER_KEYS = {
    "integrated_portable_guards", "review_staged_later_fixes",
    "run2_tested_guards", "status",
}
EXPECTED_META_KEYS = {"bytes", "original_sha256", "public_sha256"}

FAILURES: list[str] = []
CHECKS = 0


def check(ok: bool, label: str) -> None:
    global CHECKS
    CHECKS += 1
    if not ok:
        FAILURES.append(label)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_names(text: str) -> list[str]:
    cleaned = "\n".join(line.split("//", 1)[0] for line in text.splitlines())
    return re.findall(r'^\s*test\s+"([^"]+)"\s*\{', cleaned, re.MULTILINE)


def check_standalone(text: str, label: str) -> None:
    check("== file ==" in text, f"{label} standalone file section")
    check("ELF 64-bit LSB executable, x86-64" in text, f"{label} standalone ELF64")
    check("statically linked" in text, f"{label} standalone static")
    check("There is no dynamic section in this file." in text,
          f"{label} standalone no dynamic section")
    check(not re.search(r"LOAD\s+.*\sRW", text), f"{label} standalone no RW LOAD")
    check("not a dynamic executable" in text, f"{label} standalone ldd output")
    check("ldd_exit=1" in text, f"{label} standalone ldd status")
    check("standalone_run_exit=0" in text, f"{label} standalone run status")
    check(f"{EXPECTED_DEMO_SHA}  <scratch>/art/scheduler-demo-x64" in text,
          f"{label} standalone demo hash bound")


def check_pkg_manifest(text: str, stage_files: dict, label: str) -> None:
    lines = text.splitlines()
    check(len(lines) == len(EXPECTED_PKG_FILES), f"{label} package hash manifest line count")
    rels = []
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            check(False, f"{label} malformed package hash line")
            continue
        digest, rel = parts
        rels.append(rel)
        check(stage_files.get(rel) == digest, f"{label} package source hash: {rel}")
    check(rels == EXPECTED_PKG_FILES, f"{label} package hash manifest exact file list")


def main() -> int:
    global CHECKS
    evidence = PACKAGE / "evidence"
    binding_path = evidence / "runtime-binding.json"
    check(binding_path.is_file() and not binding_path.is_symlink(), "binding ledger present")
    if not binding_path.is_file():
        for f in FAILURES:
            print(f"FAIL {f}")
        return 1
    b = json.loads(binding_path.read_text(encoding="utf-8"))
    check(set(b) == EXPECTED_BINDING_KEYS, "binding ledger top-level keys exact")
    check(b.get("schema") == 1, "binding ledger schema")
    check("warm host-process VM/native and standalone demo only" in b.get("scope", ""),
          "binding ledger scope warm host-process")
    check("no compiler/build/VM/QEMU/scope run" in b.get("scope", ""),
          "binding ledger scope no compiler run")
    check(b.get("published_baseline_commit") == EXPECTED_PUBLISHED_COMMIT,
          "binding published baseline commit pinned")
    sanitization = b.get("sanitization", {})
    check(sanitization.get("method")
          == "explicit token replacement applied before privacy-pattern scan",
          "sanitization method pinned")
    check(sanitization.get("tokens") == EXPECTED_SANITIZATION_TOKENS,
          "sanitization token labels pinned")

    # Sanitized copies and hashes.
    for section in ("run1", "run2"):
        files = b.get(section, {}).get("files", {})
        check(set(files) == EXPECTED_RUN_FILES, f"{section} exact 14 sanitized evidence files")
        for name, meta in files.items():
            path = evidence / f"runtime-{section}/{name}"
            check(set(meta) == EXPECTED_META_KEYS, f"{section} meta keys: {name}")
            check(path.is_file() and not path.is_symlink(), f"{section} file real: {name}")
            if path.is_file():
                check(sha(path) == meta.get("public_sha256"), f"{section} public hash: {name}")
                check(path.stat().st_size == meta.get("bytes"), f"{section} bytes: {name}")
                check(bool(re.fullmatch(r"[0-9a-f]{64}", meta.get("original_sha256", ""))),
                      f"{section} original hash recorded: {name}")
    runner_meta = {
        "run2-tested-run_gated.sh": b.get("tested_runner", {}).get(
            "run2_corrected_runner", {}),
        "run2-tested-prepare_scratch.sh": b.get("tested_runner", {}).get(
            "run2_corrected_prepare", {}),
        "run1-pre-correction-run_gated.sh": b.get("tested_runner", {}).get(
            "run1_pre_correction_runner", {}),
    }
    check(set(runner_meta) == EXPECTED_RUNNER_FILES, "runner snapshot file set exact")
    for name, meta in runner_meta.items():
        path = evidence / "runtime-runner" / name
        check(set(meta) == EXPECTED_META_KEYS, f"runner meta keys: {name}")
        check(path.is_file() and not path.is_symlink(), f"runner snapshot real: {name}")
        if path.is_file():
            check(sha(path) == meta.get("public_sha256"),
                  f"runner snapshot public hash: {name}")
            check(path.stat().st_size == meta.get("bytes"),
                  f"runner snapshot bytes: {name}")

    # Tested source identities.
    stage = b.get("tested_sources", {})
    check(set(stage) == EXPECTED_TESTED_SOURCES_KEYS, "tested_sources keys exact")
    check(stage.get("stage_manifest_sha256") == EXPECTED_STAGE_MANIFEST,
          "tested stage manifest pinned")
    stage_files = stage.get("stage_files", {})
    check(stage_files == EXPECTED_STAGE_FILES, "stage source table exact 12 pinned files")
    recomputed_manifest = "".join(
        f"{stage_files[name]}  components/scheduler/{name}\n"
        for name in sorted(stage_files)
    )
    check(sha_text(recomputed_manifest) == EXPECTED_STAGE_MANIFEST,
          "stage manifest recomputed from stage_files table")
    check(stage.get("published_fixed_inputs") == EXPECTED_PUBLISHED_FIXED_INPUTS,
          "published fixed inputs pinned")
    check(stage.get("source_baseline_pinned") == EXPECTED_SOURCE_BASELINE_PINNED,
          "source baseline pinned")
    check(stage.get("runtime_pins_stage_manifest_sha256") == EXPECTED_STAGE_MANIFEST,
          "runtime pins stage manifest pinned")
    inputs = PACKAGE / "inputs"
    check(stage_files.get("clock.blood") == sha(inputs / "fixed/clock.blood"),
          "tested clock matches published fixed input")
    check(stage_files.get("scheduler.blood") == sha(inputs / "fixed/scheduler.blood"),
          "tested scheduler matches published fixed input")
    check(stage_files.get("clock_tests.blood") == sha(inputs / "fixed/clock_tests.blood"),
          "tested clock tests match published fixed input")
    prod = stage.get("runtime_pins_production_baseline", {})
    check(prod == verify_snapshot.EXPECTED_PRODUCTION,
          "runtime pins production baseline exact")
    for rel, expected in verify_snapshot.EXPECTED_PRODUCTION.items():
        check(prod.get(rel) == expected, f"runtime pins production baseline: {rel}")
        p = ROOT / rel
        check(p.is_file() and sha(p) == expected, f"checkout production baseline unchanged: {rel}")
        name = rel.split("/", 2)[2]
        if name in ("demo.blood", "package.blood", "scheduler_tests.blood"):
            check(stage_files.get(name) == expected, f"tested stage baseline copy: {name}")
    check(stage_files.get("scripts/static_check.py")
          == "68f2a747979aadd5fa96fad6cdf36dd5341be1eecc0e63fbf1895b974ac9db3c",
          "tested staged static_check harness")
    check(stage_files.get("test.sh")
          == "6da03f11ae4b49cde722d0066e0f9b033a1d548908966941c9e710afc6944b78",
          "tested staged test.sh harness")

    # Tested runner versus later guard changes.
    runner = b.get("tested_runner", {})
    check(set(runner) == EXPECTED_TESTED_RUNNER_KEYS, "tested_runner keys exact")
    check(runner.get("run2_corrected_runner", {}).get("original_sha256") == EXPECTED_TESTED_RUNNER,
          "run2 corrected runner pinned")
    check(runner.get("run2_corrected_prepare", {}).get("original_sha256") == EXPECTED_TESTED_PREPARE,
          "run2 corrected prepare pinned")
    check(runner.get("run1_pre_correction_runner", {}).get("original_sha256")
          == EXPECTED_PRE_CORRECTION_RUNNER, "run1 pre-correction runner pinned")
    check(EXPECTED_TESTED_RUNNER != EXPECTED_PRE_CORRECTION_RUNNER,
          "run1 and run2 runners distinguished")
    check("do not embed script hashes" in runner.get("run2_binding_basis", ""),
          "run2 runner binding basis states embedded-log limit")
    check("runtime lane handoff" in runner.get("run2_binding_basis", ""),
          "run2 runner binding basis names runtime lane handoff")
    check("pre-correction runner" in runner.get("run1_binding_basis", ""),
          "run1 runner binding basis names pre-correction runner")
    later = b.get("later_guard_changes", {})
    check(set(later) == EXPECTED_LATER_KEYS, "later_guard_changes keys exact")
    review = later.get("review_staged_later_fixes", {})
    check(set(review) == set(EXPECTED_LATER_REVIEW_FIXES),
          "later review staged fix file set exact")
    for name, digest in EXPECTED_LATER_REVIEW_FIXES.items():
        check(review.get(name, {}).get("sha256") == digest,
              f"later review staged fix hash: {name}")
    check(review.get("run_gated.sh", {}).get("sha256") != EXPECTED_TESTED_RUNNER,
          "later review runner differs from run2 tested runner")
    check(review.get("prepare_scratch.sh", {}).get("sha256") != EXPECTED_TESTED_PREPARE,
          "later review prepare differs from run2 tested prepare")
    integrated = later.get("integrated_portable_guards", {})
    check(set(integrated) == EXPECTED_INTEGRATED_GUARDS,
          "integrated portable guard file set exact")
    for rel in sorted(EXPECTED_INTEGRATED_GUARDS):
        check(rel in integrated, f"integrated guard recorded: {rel}")
        path = PACKAGE / rel
        check(path.is_file() and integrated.get(rel, {}).get("sha256") == sha(path),
              f"integrated guard hash current: {rel}")
        check(integrated.get(rel, {}).get("bytes") == path.stat().st_size,
              f"integrated guard bytes current: {rel}")
    check(integrated.get("scripts/prepare_scratch.sh", {}).get("sha256")
          != EXPECTED_TESTED_PREPARE,
          "integrated prepare differs from run2 tested prepare")
    check("umask 077" in later.get("run2_tested_guards", "")
          and "chmod 700" in later.get("run2_tested_guards", "")
          and "fallback warning grep" in later.get("run2_tested_guards", ""),
          "run2 tested guard correction described")
    check("not compiled or executed in run2" in later.get("status", ""),
          "later guard changes distinguished from run2")

    # Run2 evidence identity, sources, tests, and standalone demo.
    run2 = evidence / "runtime-run2"
    run_txt = (run2 / "run.txt").read_text(encoding="utf-8")
    check(run_txt.splitlines() == EXPECTED_RUN_TXT_LINES, "run2 run.txt exact lines")
    check("published_commit=1478fe0b1a23dd1f25550e168654c63f7c024fb791fe9eaf4e5f716078e92dc1"
          in run_txt, "run2 published commit bound")
    check(f"stage_manifest_sha256={EXPECTED_STAGE_MANIFEST}" in run_txt,
          "run2 stage manifest bound")
    check_pkg_manifest((run2 / "pkg-sha256.txt").read_text(encoding="utf-8"),
                       stage_files, "run2")

    fixed_clock_tests = (inputs / "fixed/clock_tests.blood").read_text(encoding="utf-8")
    baseline_tests = (ROOT / "components/scheduler/scheduler_tests.blood").read_text(
        encoding="utf-8")
    clock_names = test_names(fixed_clock_tests)
    sched_names = test_names(baseline_tests)
    expected = sorted(
        [f"scheduler.clock_tests.{n}" for n in clock_names]
        + [f"scheduler.tests.{n}" for n in sched_names]
    )
    check(len(clock_names) == 10 and len(sched_names) == 12 and len(expected) == 22,
          "exact 22 native test identities derived from tested sources")
    list_lines = (run2 / "test-list.log").read_text(encoding="utf-8").splitlines()
    listed = [m.group(1) for line in list_lines
              if (m := re.match(r"^(.+?) \(depth \d+, .+\) native$", line.strip()))]
    check(listed == expected, "run2 test-list identities exact and ordered")
    check("ok listed=22 picked=22 executed=0 passed=0 failed=0 skipped=0 refused=0"
          in list_lines[-1], "run2 test-list summary exact")
    vm_lines = (run2 / "test-vm.log").read_text(encoding="utf-8").splitlines()
    check(vm_lines == [
        "ok listed=0 picked=22 executed=22 passed=22 failed=0 skipped=0 refused=0"
    ], "run2 VM summary exact 22/22")
    check((run2 / "status.txt").read_text(encoding="utf-8").splitlines() == EXPECTED_STATUS_LINES,
          "run2 status preserved")
    demo_sha = (run2 / "demo-sha256.txt").read_text(encoding="utf-8").strip()
    standalone = (run2 / "standalone.txt").read_text(encoding="utf-8")
    check((run2 / "demo-sha256.txt").read_text(encoding="utf-8").splitlines()
          == [EXPECTED_DEMO_SHA], "run2 demo sha file exact single line")
    check(demo_sha == EXPECTED_DEMO_SHA, "run2 demo sha pinned")
    check(f"{demo_sha}  " in standalone, "run2 demo hash bound in standalone output")
    check_standalone(standalone, "run2")
    check("ok: check" == (run2 / "check.log").read_text(encoding="utf-8").strip(),
          "run2 check ok")
    check((run2 / "identity-check.log").read_text(encoding="utf-8").strip()
          == EXPECTED_IDENTITY_CHECK, "run2 identity-check exact")
    check((run2 / "vm-summary-check.log").read_text(encoding="utf-8").strip()
          == EXPECTED_VM_SUMMARY_CHECK, "run2 vm-summary-check exact")
    check((run2 / "static-check.log").read_text(encoding="utf-8").strip()
          == EXPECTED_STATIC_CHECK, "run2 static-check exact")
    check((run2 / "version.log").read_text(encoding="utf-8").strip() == EXPECTED_VERSION,
          "run2 version exact")
    check((run2 / "build.log").read_text(encoding="utf-8").strip() == EXPECTED_BUILD,
          "run2 build log exact")
    lint_text = (run2 / "lint.log").read_text(encoding="utf-8")
    check(EXPECTED_LINT_ADVICE in lint_text, "run2 lint non-blocking advice preserved")
    check("ignoring" not in lint_text, "run2 lint has no cache fallback warning")

    # Run1 earliest failure preserved and classified.
    run1 = evidence / "runtime-run1"
    check((run1 / "run.txt").read_text(encoding="utf-8").splitlines() == EXPECTED_RUN_TXT_LINES,
          "run1 run.txt exact lines")
    check_pkg_manifest((run1 / "pkg-sha256.txt").read_text(encoding="utf-8"),
                       stage_files, "run1")
    check_log = (run1 / "check.log").read_text(encoding="utf-8")
    check(check_log.splitlines() == [EXPECTED_RUN1_WARNING, "ok: check"],
          "run1 check.log exact warning and ok")
    check("blood: ignoring cache directory" in check_log, "run1 earliest fallback warning preserved")
    check("writable by group or others; remove write permission with chmod go-w" in check_log,
          "run1 earliest compiler rejection reason preserved")
    check((run1 / "build.log").read_text(encoding="utf-8").splitlines()
          == [EXPECTED_RUN1_WARNING, EXPECTED_BUILD], "run1 build.log exact warning and build")
    check((run1 / "lint.log").read_text(encoding="utf-8").splitlines()
          == [EXPECTED_RUN1_WARNING] + lint_text.splitlines(),
          "run1 lint.log exact warning and advice")
    run1_list = (run1 / "test-list.log").read_text(encoding="utf-8").splitlines()
    check(run1_list[:4] == EXPECTED_RUN1_TEST_LIST_WARNINGS,
          "run1 test-list warnings exact")
    check(run1_list[4:] == list_lines, "run1 test-list identities match run2")
    run1_vm = (run1 / "test-vm.log").read_text(encoding="utf-8").splitlines()
    check(run1_vm[:2] == EXPECTED_RUN1_TEST_VM_WARNINGS,
          "run1 test-vm warnings exact")
    check(run1_vm[2:] == vm_lines, "run1 test-vm summary matches run2")
    for name in ("identity-check.log", "vm-summary-check.log", "static-check.log",
                 "version.log", "demo-sha256.txt", "standalone.txt", "status.txt"):
        check((run1 / name).read_text(encoding="utf-8")
              == (run2 / name).read_text(encoding="utf-8"),
              f"run1 {name} matches run2")
    check_standalone((run1 / "standalone.txt").read_text(encoding="utf-8"), "run1")
    check((run1 / "status.txt").read_text(encoding="utf-8").splitlines() == EXPECTED_STATUS_LINES,
          "run1 preserved passing steps despite fallback")
    check((run1 / "status.txt").read_text(encoding="utf-8").splitlines()[0] == "status=PASS",
          "run1 preserved passing steps despite fallback")
    check(b.get("run1", {}).get("run") == "earliest preserved gated runtime failure",
          "run1 description pinned")
    check(b.get("run2", {}).get("run")
          == "warm-only gated runtime pass after runner/prepare correction",
          "run2 description pinned")
    run1_class = b.get("run1", {}).get("classification", "")
    check("harness scratch-isolation defect" in run1_class
          and "not a Blood source defect" in run1_class
          and "0775" in run1_class and "mode & 022" in run1_class,
          "run1 classification pinned")
    failures = {item.get("id"): item for item in b.get("preserved_earliest_failures", [])}
    check(set(failures) == {
        "scheduler-frozen-false-counteroverflow",
        "runtime-run1-cache-0775-fallback",
    }, "preserved earliest failure ids exact")
    frozen = failures.get("scheduler-frozen-false-counteroverflow", {})
    check(frozen.get("kind") == "source/model failure in published frozen baseline",
          "frozen scheduler earliest failure kind")
    check(all(token in frozen.get("observation", "") for token in (
        "due_count", "CounterOverflow", "next_order=u64::MAX", "explicit expiry succeeds")),
        "frozen scheduler earliest failure observation pinned")
    check(frozen.get("classification") == "over-broad FIFO order prevalidation count",
          "frozen scheduler earliest failure classified")
    check(frozen.get("preserved") == ["inputs/frozen/scheduler.blood", "evidence/results.json"],
          "frozen scheduler earliest failure preserved pointers")
    check(all(token in frozen.get("correction", "") for token in (
        "due_wake_count", "attached Blocked due deadlines only", "model-only")),
        "frozen scheduler correction pinned")
    run1_failure = failures.get("runtime-run1-cache-0775-fallback", {})
    check(run1_failure.get("kind") == "gated runtime harness isolation failure",
          "runtime run1 earliest failure kind")
    check(all(token in run1_failure.get("observation", "") for token in (
        "writable by group or others", "fell back externally", "exited 0")),
        "runtime run1 earliest failure observation pinned")
    check(run1_failure.get("classification")
          == "harness scratch-isolation defect, not Blood source defect",
          "run1 cause classified as harness scratch-isolation")
    check(run1_failure.get("preserved") == [
        "evidence/runtime-run1/check.log",
        "evidence/runtime-run1/status.txt",
        "evidence/runtime-run1/run.txt",
    ], "runtime run1 earliest failure preserved pointers")
    check(all(token in run1_failure.get("correction", "") for token in (
        "run2 used corrected prepare/runner", "lightweight only")),
        "runtime run1 correction pinned")

    # Model-only exhaustion distinction.
    model = b.get("model_only_exhaustion", {})
    check(model.get("scope") == "host Python model private-state injection only",
          "model-only exhaustion scope")
    check("not public-API reachable" in model.get("detail", ""),
          "near-max order exhaustion stated non-public-API")
    check("absent from compiled native Blood tests" in model.get("detail", ""),
          "near-max order exhaustion absent from native tests")
    check(all(token in model.get("compiled_run2_coverage", "") for token in (
        "reachable deadline-queue capacity exhaustion", "mixed due deadlines",
        "atomic tick retry only")), "compiled run2 coverage pinned")
    check(model.get("evidence") == ["prototype/checks.py", "evidence/results.json"],
          "model-only exhaustion evidence pointers")
    check("next_order" not in "\n".join(
        line.split("//", 1)[0] for line in fixed_clock_tests.splitlines()),
        "native clock tests do not inject private next_order")

    # Whole-package privacy scan (includes imported evidence and runners).
    privacy_errors = verify_snapshot.privacy_scan()
    for err in privacy_errors:
        FAILURES.append(f"privacy: {err}")
    CHECKS += 1

    if FAILURES:
        for f in FAILURES:
            print(f"FAIL {f}")
        return 1
    print(
        f"PASS verify_runtime_evidence: checks={CHECKS} "
        f"run2_files={len(b['run2']['files'])} run1_files={len(b['run1']['files'])} "
        f"runner={EXPECTED_TESTED_RUNNER[:12]} prepare={EXPECTED_TESTED_PREPARE[:12]} "
        f"stage={EXPECTED_STAGE_MANIFEST[:12]} demo={EXPECTED_DEMO_SHA[:12]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
