#!/usr/bin/env python3
"""Publication binding plus mixed-run/drift negative controls for waitset-timed.

Binds imported warm-only runtime run2 evidence to exact stage/source/pin bytes,
derives the exact eight VM identities, compares tested dependency hashes with
published 905bbda waitset and 383c135 scheduler sources, records the lint
advisory and demo/model-only limits, and rejects mixed-run evidence or drift.
Host-static only; no compiler/build/VM/native/QEMU/scope/Git write/scratch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_contract as cc  # noqa: E402
import gate_contract as gc  # noqa: E402
import timed_common as tc  # noqa: E402

EVIDENCE = tc.EVIDENCE
RUN2 = EVIDENCE / "gated" / "run2"
RUN1 = EVIDENCE / "gated" / "run1"

EXPECTED_TEST_LIST_SUMMARY = (
    "ok listed=8 picked=8 executed=0 passed=0 failed=0 skipped=0 refused=0"
)
EXPECTED_TEST_VM_SUMMARY = (
    "ok listed=0 picked=8 executed=8 passed=8 failed=0 skipped=0 refused=0"
)
TEST_LINE_RE = re.compile(
    r"^waitset_deadlines\.tests\.(.+) \(depth 0, Direct\) native$", re.MULTILINE
)

# Exact dependency expectations derived from published git commits (read-only)
# and re-checked against read-only checkout files here.
EXPECTED_TESTED = {
    "scheduler": "81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79",
    "clock": "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    "ipc": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
}
EXPECTED_905BBDA = {
    "verification/ipc/waitset/stage/scheduler.blood": (
        "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef"
    ),
    "verification/ipc/waitset/stage/ipc.blood": (
        "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022"
    ),
    "verification/ipc/waitset/waitset.blood": (
        "539ee67eb5edbbf1a67b6d1d2bb8dad416a105cd821f193ddf6199556d6cb340"
    ),
}
EXPECTED_383C135 = {
    "verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood": EXPECTED_TESTED["scheduler"],
    "verification/scheduler/deadline-queue/inputs/fixed/clock.blood": EXPECTED_TESTED["clock"],
    "components/ipc/ipc.blood": EXPECTED_TESTED["ipc"],
}
EXPECTED_LINT_CONFIG = {"allow": ["large_copy_struct", "unwired_export"]}
# Historical imported runtime run2 contract-check.log was emitted before the
# strengthened gate contract was integrated and is preserved byte-identical.
# Future gated runs emit six exact lines including binary and pkg-sha256.
EXPECTED_CONTRACT_LINES = [
    "CONTRACT_PASS kind=check errors=0",
    "CONTRACT_PASS kind=lint published_unmarked_copy_advice_only=true extra_findings=0 cache_fallback=false",
    "CONTRACT_PASS kind=test-list errors=0",
    "CONTRACT_PASS kind=test-vm errors=0",
]


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def parse_pkg_hashes(text: str) -> tuple[dict[str, str], list[str]]:
    out = {}
    errors = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            errors.append(f"pkg-sha256 malformed line: {line[:80]}")
            continue
        digest, name = parts
        if name in out:
            errors.append(f"pkg-sha256 duplicate: {name}")
        out[name] = digest
    return out, errors


def audit_publication(root: Path | None = None, stage: Path | None = None,
                      source: Path | None = None, pins_path: Path | None = None,
                      evidence_run2: Path | None = None) -> dict:
    root = root or tc.ROOT
    stage = stage or tc.STAGE
    source = source or tc.SOURCE
    pins_path = pins_path or tc.PINS
    ev = evidence_run2 or RUN2
    errors: list[str] = []
    details: dict = {}

    def err(category: str, message: str):
        errors.append(f"{category}: {message}")

    # Pins, source, stage and run2 evidence must all describe the same bytes.
    try:
        pins = json.loads(read_text(pins_path))
    except Exception as exc:  # noqa: BLE001
        err("pins", f"unreadable: {exc}")
        return {"ok": False, "errors": errors, "details": details}

    if pins.get("published_waitset_commit") != tc.PUBLISHED_WAITSET_COMMIT:
        err("pins", "published_waitset_commit mismatch")
    if pins.get("published_scheduler_commit") != tc.PUBLISHED_SCHEDULER_COMMIT:
        err("pins", "published_scheduler_commit mismatch")
    if pins.get("published_scheduler_runtime_commit") != tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT:
        err("pins", "published_scheduler_runtime_commit mismatch")
    if pins.get("reviewed_source_pins") != tc.ACTUAL:
        err("pins", "reviewed source pins differ from published 905bbda/383c135 identities")
    raw_pins = json.dumps(pins, sort_keys=True)
    for pattern in ("/" + "home/", "/" + "Users/", "." + "bloodos/private",
                    "sri" + "jan"):
        if pattern in raw_pins:
            err("pins", "privacy forbidden host/scratch token in pins")

    lane_sources = pins.get("lane_sources", {})
    for name in sorted(tc.LANE_SOURCES):
        p = source / name
        if not p.is_file() or p.is_symlink():
            err("source", f"missing/symlink {name}")
            continue
        digest = sha_path(p)
        if lane_sources.get(name) != digest:
            err("pins", f"lane source pin mismatch {name}")
        staged = stage / name
        if not staged.is_file() or staged.is_symlink():
            err("stage", f"missing/symlink {name}")
        elif sha_path(staged) != digest:
            err("stage", f"staged source byte drift {name}")

    dep_hashes = {}
    for target, info in tc.STAGE_DEPENDENCIES.items():
        pinned = pins.get("stage_dependencies", {}).get(target, {})
        if pinned.get("sha256") != info["sha256"] or pinned.get("identity") != info["identity"]:
            err("pins", f"stage dependency pin mismatch {target}")
        p = root / info["source"]
        staged = stage / target
        if not p.is_file() or p.is_symlink():
            err("dependency", f"published dependency missing/symlink {info['source']}")
            continue
        actual = sha_path(p)
        if actual != info["sha256"]:
            err("dependency", f"published dependency drift {info['source']}")
        if not staged.is_file() or staged.is_symlink():
            err("stage", f"staged dependency missing {target}")
        elif sha_path(staged) != info["sha256"]:
            err("stage", f"staged dependency byte drift {target}")
        dep_hashes[target] = actual

    manifest = stage / "MANIFEST.sha256"
    manifest_hash = sha_path(manifest) if manifest.is_file() else None
    if manifest_hash != tc.EXPECTED_STAGE_MANIFEST_SHA256:
        err("stage", f"manifest hash {manifest_hash} != expected tested c2a62047...")
    if (stage / "stage.json").is_file():
        sj = json.loads(read_text(stage / "stage.json"))
        if sj.get("manifest_sha256") != tc.EXPECTED_STAGE_MANIFEST_SHA256:
            err("stage", "stage.json manifest_sha256 mismatch")
        if sj.get("files", {}).get("scheduler.blood") != EXPECTED_TESTED["scheduler"] or \
           sj.get("files", {}).get("clock.blood") != EXPECTED_TESTED["clock"] or \
           sj.get("files", {}).get("ipc.blood") != EXPECTED_TESTED["ipc"]:
            err("stage", "stage.json dependency file hashes mismatch")
    else:
        err("stage", "stage.json missing")

    # Compare tested dependency hashes with published 905bbda and 383c135 paths.
    pub_905 = {}
    for rel, expected in EXPECTED_905BBDA.items():
        p = root / rel
        if not p.is_file() or p.is_symlink():
            err("published_905bbda", f"missing/symlink {rel}")
            continue
        actual = sha_path(p)
        pub_905[rel] = actual
        if actual != expected:
            err("published_905bbda", f"published 905bbda input drift {rel}")
    if (root / "verification/ipc/waitset/stage/clock.blood").exists():
        err("published_905bbda", "905bbda stage unexpectedly carries clock.blood")
    pub_383 = {}
    for rel, expected in EXPECTED_383C135.items():
        p = root / rel
        if not p.is_file() or p.is_symlink():
            err("published_383c135", f"missing/symlink {rel}")
            continue
        actual = sha_path(p)
        pub_383[rel] = actual
        if actual != expected:
            err("published_383c135", f"published 383c135 input drift {rel}")
    if dep_hashes.get("scheduler.blood") != EXPECTED_TESTED["scheduler"]:
        err("dependency", "tested scheduler hash mismatch")
    if dep_hashes.get("clock.blood") != EXPECTED_TESTED["clock"]:
        err("dependency", "tested clock hash mismatch")
    if dep_hashes.get("ipc.blood") != EXPECTED_TESTED["ipc"]:
        err("dependency", "tested ipc hash mismatch")

    details["dependency_hashes"] = {
        "schema": 1,
        "scope": "tested stage dependency hashes compared with published 905bbda waitset and 383c135 deadline-queue git commits",
        "tested": {
            "scheduler": dep_hashes.get("scheduler.blood"),
            "clock": dep_hashes.get("clock.blood"),
            "ipc": dep_hashes.get("ipc.blood"),
        },
        "published_905bbda": {
            "ref": tc.PUBLISHED_WAITSET_COMMIT,
            "paths": pub_905,
            "clock_blood_present": "clock.blood" in sorted(
                p.name for p in (root / "verification/ipc/waitset/stage").iterdir()
                if p.is_file()) if (root / "verification/ipc/waitset/stage").is_dir() else False,
            "matches_tested": {
                "scheduler": pub_905.get("verification/ipc/waitset/stage/scheduler.blood") == EXPECTED_TESTED["scheduler"],
                "clock": False,
                "ipc": pub_905.get("verification/ipc/waitset/stage/ipc.blood") == EXPECTED_TESTED["ipc"],
            },
        },
        "published_383c135": {
            "ref": tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT,
            "paths": pub_383,
            "matches_tested": {
                "scheduler": pub_383.get("verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood") == EXPECTED_TESTED["scheduler"],
                "clock": pub_383.get("verification/scheduler/deadline-queue/inputs/fixed/clock.blood") == EXPECTED_TESTED["clock"],
                "ipc": pub_383.get("components/ipc/ipc.blood") == EXPECTED_TESTED["ipc"],
            },
        },
    }

    # Imported runtime run2 evidence binding.
    def ev_text(name: str) -> str:
        p = ev / name
        if not p.is_file() or p.is_symlink():
            err("run2", f"missing evidence {name}")
            return ""
        return read_text(p)

    run_txt = ev_text("run.txt")
    if f"stage_manifest_sha256={tc.EXPECTED_STAGE_MANIFEST_SHA256}" not in run_txt:
        err("mixed_run", "run.txt stage manifest is not the tested candidate manifest")
    if tc.privacy_findings_text(run_txt, "run.txt"):
        err("privacy", "run.txt retains unsanitized host/internal token")
    if ("lane=<runtime-lane>" not in run_txt
            or "isolation=isolated-copy-of-frozen-<ready-lane>" not in run_txt):
        err("privacy", "run.txt missing sanitized lane attribution placeholders")

    status = ev_text("status.txt")
    for needle in ("status=PASS", "demo_exit=0", "scratch=cleaned-on-exit"):
        if needle not in status:
            err("mixed_run", f"status.txt missing {needle}")

    check = ev_text("check.log")
    if "ok: check" not in check:
        err("run2", "check.log missing ok: check")
    check_errors = gc.validate_check(check)
    if check_errors:
        err("contract", "strengthened verifier rejects run2 check.log: "
            + ";".join(check_errors))

    lint = ev_text("lint.log")
    lint_errors = gc.validate_lint(lint)
    if lint_errors:
        err("lint", "rejected: " + ";".join(lint_errors))
    lint_lines = [ln for ln in lint.splitlines() if ln.strip()]
    if len(lint_lines) != 1 or not lint_lines[0].startswith(tc.RUN2_LINT_ADVICE_PREFIX):
        err("lint", "run2 lint.log is not the single published clock.MonotonicClock advice line")
    lint_cfg_path = source / "blood-lint.json"
    if not lint_cfg_path.is_file():
        err("lint", "missing blood-lint.json")
    else:
        try:
            cfg = json.loads(read_text(lint_cfg_path))
        except Exception as exc:  # noqa: BLE001
            err("lint", f"blood-lint.json unreadable: {exc}")
            cfg = None
        if cfg != EXPECTED_LINT_CONFIG:
            err("lint", f"scoped blood-lint.json weakened/changed: {cfg}")
        stage_cfg = stage / "blood-lint.json"
        if not stage_cfg.is_file() or stage_cfg.read_bytes() != lint_cfg_path.read_bytes():
            err("lint", "staged blood-lint.json differs from source")

    contract = ev_text("contract-check.log")
    for line in EXPECTED_CONTRACT_LINES:
        if line not in contract.splitlines():
            err("mixed_run", "contract-check.log missing exact line: " + line[:60])
    if contract.splitlines() != EXPECTED_CONTRACT_LINES:
        err("mixed_run", "historical run2 contract-check.log is not the exact preserved four-line record")
    if "EXPECTED_PATTERN_MISSING" in contract or "CONTRACT_FAIL" in contract:
        err("mixed_run", "contract-check.log contains earlier-run failure")

    test_list = ev_text("test-list.log")
    if EXPECTED_TEST_LIST_SUMMARY not in test_list:
        err("vm_identities", "test-list.log missing exact 8-test summary")
    test_list_errors = gc.validate_test_list(test_list)
    if test_list_errors:
        err("contract", "strengthened verifier rejects run2 test-list.log: "
            + ";".join(test_list_errors))
    names = TEST_LINE_RE.findall(test_list)
    vm_identities = sorted(names)
    expected_names = sorted(cc.EXPECTED_TESTS)
    if (len(names) != 8 or len(set(names)) != 8 or vm_identities != expected_names):
        err("vm_identities", f"test-list identities differ: count={len(names)} unique={len(set(names))}")
    source_tests = read_text(source / "waitset_deadlines_tests.blood")
    declared = re.findall(r'^\s*test\s+"([^"]+)"\s*\{', source_tests, re.MULTILINE)
    if len(declared) != 8 or len(set(declared)) != 8 or sorted(declared) != expected_names:
        err("vm_identities", "source test declarations differ from exact eight identities")
    test_vm = ev_text("test-vm.log")
    if EXPECTED_TEST_VM_SUMMARY not in test_vm:
        err("vm_identities", "test-vm.log missing exact 8/8 summary")
    test_vm_errors = gc.validate_test_vm(test_vm)
    if test_vm_errors:
        err("contract", "strengthened verifier rejects run2 test-vm.log: "
            + ";".join(test_vm_errors))

    # Historical runtime run2 pkg-sha256.txt uses digest/name lines for the
    # seven .blood files; future gated runs emit `name: OK` manifest-check
    # output for all eight stage files checked by validate_pkg_sha256.
    pkg_text = ev_text("pkg-sha256.txt")
    pkg_hashes, pkg_errors = parse_pkg_hashes(pkg_text)
    for e in pkg_errors:
        err("mixed_run", e)
    expected_pkg = {}
    for name in ("clock.blood", "demo.blood", "ipc.blood", "package.blood",
                 "scheduler.blood", "waitset_deadlines.blood",
                 "waitset_deadlines_tests.blood"):
        p = stage / name
        if p.is_file():
            expected_pkg[name] = sha_path(p)
        else:
            err("stage", f"missing staged file {name}")
    if pkg_hashes != expected_pkg:
        err("mixed_run", "pkg-sha256.txt does not match candidate stage byte hashes")
    if pkg_hashes.get("waitset_deadlines.blood") and pkg_hashes.get("waitset_deadlines.blood") != lane_sources.get("waitset_deadlines.blood"):
        err("mixed_run", "pkg-sha256 source hash differs from pins")

    build = ev_text("build.log")
    if "ok: built waitset_deadlines.demo.main" not in build:
        err("demo", "build.log missing standalone demo build success")
    binary = ev_text("binary.txt")
    for needle in ("ELF 64-bit LSB executable", "statically linked",
                   "There is no dynamic section in this file."):
        if needle not in binary:
            err("demo", f"binary.txt missing {needle}")
    for line in binary.splitlines():
        parts = line.split()
        if parts and parts[0] == "LOAD" and len(parts) >= 8 and "W" in parts[-2]:
            err("demo", "binary has writable LOAD segment")
        if line.startswith(tc.RUN2_BINARY_SHA256 + " "):
            break
    else:
        err("demo", "binary.txt missing tested binary sha256 e558d1e3...")
    binary_errors = gc.validate_binary(binary)
    if binary_errors:
        err("contract", "strengthened verifier rejects run2 binary.txt: "
            + ";".join(binary_errors))
    demo_run = ev_text("demo-run.log")
    if "demo_exit=0" not in demo_run:
        err("demo", "demo-run.log missing demo_exit=0")
    if "next_order" in "".join(
            read_text(stage / n) for n in
            ("waitset_deadlines.blood", "waitset_deadlines_tests.blood",
             "demo.blood", "package.blood")
            if (stage / n).is_file()):
        err("model_only", "stage Blood sources contain private next_order")
    if "next_order" in source_tests:
        err("model_only", "native tests contain private next_order")
    if 'test "terminal timeout exhaustion cleans all tokens and rejects repeat wake" {' not in source_tests:
        err("model_only", "native reachable timeout cleanup/repeat-wake test missing")
    trace_summary_path = EVIDENCE / "traces_summary.json"
    trace_summary = {}
    if trace_summary_path.is_file():
        trace_summary = json.loads(read_text(trace_summary_path))
        traces = trace_summary.get("traces", [])
        if (trace_summary.get("trace_count") != 9
                or sum(1 for r in traces if r.get("native_test_binding")) != 8
                or sum(1 for r in traces if r.get("model_only_terminal_injection")) != 1):
            err("model_only", "trace summary is not 9 traces (8 native-bound, 1 model-only)")
    else:
        err("model_only", "missing traces_summary.json")

    details["vm_identities"] = {
        "schema": 1,
        "scope": "static/run2-derived exact eight VM test identities; no independent reproduction claim",
        "count": len(names),
        "unique": len(set(names)),
        "sorted_identities": vm_identities,
        "declaration_order": declared,
        "matches_expected_set": vm_identities == expected_names,
        "test_list_summary": EXPECTED_TEST_LIST_SUMMARY,
        "test_vm_summary": EXPECTED_TEST_VM_SUMMARY,
        "run2_marker": "runtime-run2",
    }
    details["lint"] = {
        "advisory_only": True,
        "blocking": False,
        "exact_line": lint_lines[0] if lint_lines else None,
        "config_allow": EXPECTED_LINT_CONFIG["allow"],
        "affine_or_unmarked_copy_allowed": False,
        "published_corollary": "verification/scheduler/deadline-queue/evidence/runtime-run2/lint.log",
    }
    details["demo"] = {
        "target": "waitset_deadlines.demo.main",
        "demo_exit": 0,
        "binary_sha256": tc.RUN2_BINARY_SHA256,
        "elf64_static": True,
        "dynamic_section": False,
        "writable_load": False,
        "evidence": "evidence/gated/run2/{build.log,binary.txt,demo-run.log}",
    }
    details["limits"] = {
        "vm_evidence_origin": "completed frozen runtime lane run2 (same-lane warm-only gated run)",
        "independent_reproduction": False,
        "model_only": [
            "terminal scheduler CounterOverflow near u64::MAX is private-state injection model-only",
            "native stage/test sources do not read or reset next_order",
            "native terminal timeout exhaustion covers reachable cleanup/repeat-wake rejection",
        ],
        "non_claims": [
            "no QEMU/guest/booted-OS/cold",
            "no kernel enforcement or real concurrency/preemption",
            "no driver/event-producer integration",
            "no hardware/security/performance/compatibility/release claim",
        ],
    }
    commits_path = EVIDENCE / "dependency_commits.json"
    if not commits_path.is_file() or commits_path.is_symlink():
        err("dependency_commits", "missing dependency_commits.json")
    else:
        try:
            dc = json.loads(read_text(commits_path))
        except Exception as exc:  # noqa: BLE001
            err("dependency_commits", f"unreadable: {exc}")
            dc = {}
        comp = dc.get("comparison", {})
        if (dc.get("ok") is not True
                or dc.get("tested_dependencies") != EXPECTED_TESTED
                or comp.get("383c135_scheduler_matches_tested") is not True
                or comp.get("383c135_clock_matches_tested") is not True
                or comp.get("383c135_ipc_matches_tested") is not True
                or comp.get("905bbda_scheduler_matches_tested") is not False
                or comp.get("905bbda_ipc_matches_tested") is not True
                or comp.get("905bbda_clock_absent") is not True):
            err("dependency_commits", "recorded git commit derivation mismatch")
    details["dependency_commits"] = {
        "evidence": "evidence/dependency_commits.json",
        "verified_905bbda": tc.PUBLISHED_WAITSET_COMMIT,
        "verified_383c135": tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT,
    }
    details["tested_stage_manifest_sha256"] = manifest_hash
    return {"ok": not errors, "errors": errors, "details": details}


def _copy_case(base: Path, name: str) -> tuple[Path, Path, Path, Path]:
    td = base / name
    lane = td / "lane"
    lane.mkdir(parents=True)
    shutil.copytree(tc.EVIDENCE / "gated" / "run2", lane / "evidence")
    shutil.copytree(tc.STAGE, lane / "stage")
    shutil.copytree(tc.SOURCE, lane / "source")
    shutil.copy2(tc.PINS, lane / "pins.json")
    return lane, lane / "evidence", lane / "stage", lane / "source"


def _fake_root(base: Path) -> Path:
    root = base / "fakeroot"
    root.mkdir(parents=True)
    (root / "PROJECT.md").write_text("synthetic clean relocation root\n", encoding="utf-8")
    rels = list(tc.ACTUAL)
    rels += ["verification/ipc/waitset/pins.json"]
    rels += [str(p.relative_to(tc.ROOT)) for p in (tc.ROOT / "verification/ipc/waitset/stage").iterdir()
             if p.is_file()]
    for rel in rels:
        src = tc.ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return root


def negative_controls() -> dict:
    lines = []
    failures = []
    with tempfile.TemporaryDirectory(prefix=".tmp-pubneg-", dir=tc.LANE) as td:
        base = Path(td)

        def expect_reject(name: str, mutate, category_prefix: str):
            lane, ev, stage, source = _copy_case(base, name)
            pins = lane / "pins.json"
            root = None
            mutate(lane, ev, stage, source, pins, base)
            res = audit_publication(
                root=root or tc.ROOT, stage=stage, source=source,
                pins_path=pins, evidence_run2=ev)
            hit = any(e.startswith(category_prefix) for e in res["errors"])
            ok = res["ok"] is False and hit
            lines.append(
                f"{'PASS' if ok else 'FAIL'} {name}: rejected={not res['ok']} "
                f"category={category_prefix} first={res['errors'][0] if res['errors'] else None}")
            if not ok:
                failures.append(name)

        # Mixed-run controls: run2 binds fail if logs/hashes from another run leak in.
        def mix_run1_contract(lane, ev, stage, source, pins, root):
            shutil.copy2(RUN1 / "contract-check.log", ev / "contract-check.log")
        expect_reject("mixed_run1_contract_log", mix_run1_contract, "mixed_run")

        def mix_zero_lint(lane, ev, stage, source, pins, root):
            (ev / "lint.log").write_text("ok: 0 lint findings\n", encoding="utf-8")
        expect_reject("mixed_run_zero_lint_log", mix_zero_lint, "lint")

        def mix_waitset_13_tests(lane, ev, stage, source, pins, root):
            src = tc.ROOT / "verification/ipc/waitset/evidence/gated/repro2/test-list.log"
            if src.is_file():
                shutil.copy2(src, ev / "test-list.log")
            else:
                (ev / "test-list.log").write_text(
                    EXPECTED_TEST_LIST_SUMMARY + "\n", encoding="utf-8")
        expect_reject("mixed_905bbda_test_list", mix_waitset_13_tests, "vm_identities")

        def mix_vm_13_summary(lane, ev, stage, source, pins, root):
            (ev / "test-vm.log").write_text(
                "ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0\n",
                encoding="utf-8")
        expect_reject("mixed_vm_13_summary", mix_vm_13_summary, "vm_identities")

        def mix_old_stage_manifest(lane, ev, stage, source, pins, root):
            p = ev / "run.txt"
            t = p.read_text(encoding="utf-8").replace(
                tc.EXPECTED_STAGE_MANIFEST_SHA256,
                "6c9d8ceac7309f80bbc8e9ee773ce10ef8cc4041813348594c2e295dfc18c696")
            p.write_text(t, encoding="utf-8")
        expect_reject("mixed_old_stage_manifest", mix_old_stage_manifest, "mixed_run")

        def mix_pkg_hashes(lane, ev, stage, source, pins, root):
            (ev / "pkg-sha256.txt").write_text(
                "0" * 64 + "  waitset_deadlines.blood\n", encoding="utf-8")
        expect_reject("mixed_pkg_hashes", mix_pkg_hashes, "mixed_run")

        def mix_status_fail(lane, ev, stage, source, pins, root):
            (ev / "status.txt").write_text("status=FAIL\n", encoding="utf-8")
        expect_reject("mixed_status_fail", mix_status_fail, "mixed_run")

        # Drift controls: any candidate source/stage/pin or published dependency drift fails.
        def drift_source(lane, ev, stage, source, pins, root):
            p = source / "waitset_deadlines.blood"
            p.write_bytes(p.read_bytes() + b"\n// drift\n")
        expect_reject("drift_source_byte", drift_source, "stage")

        def drift_stage_source(lane, ev, stage, source, pins, root):
            p = stage / "demo.blood"
            p.write_bytes(p.read_bytes() + b"\n// drift\n")
        expect_reject("drift_staged_source_byte", drift_stage_source, "stage")

        def drift_stage_dependency(lane, ev, stage, source, pins, root):
            p = stage / "scheduler.blood"
            p.write_bytes(p.read_bytes() + b"\n// drift\n")
        expect_reject("drift_staged_dependency_byte", drift_stage_dependency, "stage")

        def drift_manifest(lane, ev, stage, source, pins, root):
            p = stage / "MANIFEST.sha256"
            p.write_bytes(p.read_bytes() + b"0" * 64 + b"  extra.blood\n")
        expect_reject("drift_stage_manifest", drift_manifest, "stage")

        def drift_pins(lane, ev, stage, source, pins, root):
            data = json.loads(pins.read_text(encoding="utf-8"))
            data["lane_sources"]["waitset_deadlines.blood"] = "0" * 64
            pins.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        expect_reject("drift_pins", drift_pins, "pins")

        # Published dependency drift against 383c135/905bbda in an isolated fake root.
        def drift_published(root_holder):
            def mutate(lane, ev, stage, source, pins, base2):
                fake = _fake_root(base2 / "pubdrift")
                p = fake / "verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood"
                p.write_bytes(p.read_bytes() + b"\n// published drift\n")
                root_holder.append(fake)
            return mutate

        holder: list[Path] = []
        lane, ev, stage, source = _copy_case(base, "drift_published_scheduler")
        mutate = drift_published(holder)
        mutate(lane, ev, stage, source, lane / "pins.json", base)
        res = audit_publication(root=holder[0], stage=stage, source=source,
                                pins_path=lane / "pins.json", evidence_run2=ev)
        ok = (not res["ok"]) and any(e.startswith("published_383c135") or e.startswith("dependency")
                                     for e in res["errors"])
        lines.append(
            f"{'PASS' if ok else 'FAIL'} drift_published_scheduler: rejected={not res['ok']} "
            f"first={res['errors'][0] if res['errors'] else None}")
        if not ok:
            failures.append("drift_published_scheduler")

    payload = {
        "schema": 1,
        "scope": "mixed-run and drift negative controls for publication binding; host-static only",
        "ok": not failures,
        "cases": len(lines),
        "failures": failures,
        "lines": lines,
    }
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-evidence", action="store_true")
    args = parser.parse_args()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    res = audit_publication()
    neg = negative_controls()
    if args.write_evidence:
        for name, key in (("vm_identities.json", "vm_identities"),
                          ("dependency_hashes.json", "dependency_hashes"),
                          ("lint_advisory.json", "lint"),
                          ("demo_limits.json", "demo"),
                          ("publication_limits.json", "limits")):
            (EVIDENCE / name).write_text(
                json.dumps(res["details"].get(key), indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        binding = {
            "schema": 1,
            "scope": "publication binding for verification/ipc/waitset-timed candidate; imported warm-only runtime run2 evidence, not independent reproduction",
            "ok": res["ok"],
            "errors": res["errors"],
            "tested_stage_manifest_sha256": res["details"].get("tested_stage_manifest_sha256"),
            "evidence": {
                "vm_identities": "evidence/vm_identities.json",
                "dependency_hashes": "evidence/dependency_hashes.json",
                "lint_advisory": "evidence/lint_advisory.json",
                "demo_limits": "evidence/demo_limits.json",
                "publication_limits": "evidence/publication_limits.json",
                "mixed_run_and_drift_controls": "evidence/publication_negative_controls.txt",
            },
        }
        (EVIDENCE / "publication_binding.json").write_text(
            json.dumps(binding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (EVIDENCE / "publication_negative_controls.txt").write_text(
            "\n".join(neg["lines"]) + (
                f"\nresult: {'PASS' if neg['ok'] else 'FAIL'} cases={neg['cases']} "
                f"failures={neg['failures']}\n"),
            encoding="utf-8")
        if res["details"].get("vm_identities"):
            vi = res["details"]["vm_identities"]
            lines = [f"exact VM identities={vi['count']} unique={vi['unique']}"]
            lines += [f"  {i + 1}. {n}" for i, n in enumerate(vi["sorted_identities"])]
            lines.append("evidence_origin=runtime-run2 (host warm-only; no independent reproduction claim)")
            (EVIDENCE / "vm_identities.txt").write_text("\n".join(lines) + "\n",
                                                       encoding="utf-8")
    if args.check:
        if not res["ok"]:
            print("PUBLICATION_FAIL " + "; ".join(res["errors"][:5]))
            return 1
        if not neg["ok"]:
            print("PUBLICATION_NEGATIVE_CONTROLS_FAIL " + ",".join(neg["failures"]))
            return 1
        print(
            "publication: PASS vm_identities={} unique={} deps_match_383c135={} "
            "deps_differ_905bbda_scheduler={} lint_advisory_only=true "
            "demo_sha256={} model_only=1 mixed_run_drift_controls={}/{}".format(
                res["details"]["vm_identities"]["count"],
                res["details"]["vm_identities"]["unique"],
                all(res["details"]["dependency_hashes"]["published_383c135"]["matches_tested"].values()),
                not res["details"]["dependency_hashes"]["published_905bbda"]["matches_tested"]["scheduler"],
                tc.RUN2_BINARY_SHA256[:12],
                neg["cases"] - len(neg["failures"]), neg["cases"]))
        return 0
    print(json.dumps({"ok": res["ok"], "errors": res["errors"]}, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
