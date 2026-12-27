#!/usr/bin/env python3
"""Lightweight public-candidate verification for components/pipe.

No Blood compiler/build/VM/native, QEMU, scope, Git write, worktree, external
scratch, or delegation. All temporary directories stay under a validated
checkout .bloodos scratch root and are removed before exit; evidence is written
only inside this candidate lane.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
EVIDENCE = LANE / "evidence"
CHECKS: list[str] = []
FAILURES: list[str] = []
FIRST_FAILURE = None


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(ok: bool, name: str, detail: str = ""):
    global FIRST_FAILURE
    CHECKS.append(f"{'PASS' if ok else 'FAIL'} {name}" + (f" {detail}" if detail else ""))
    if not ok:
        FAILURES.append(f"{name}: {detail}" if detail else name)
        if FIRST_FAILURE is None:
            FIRST_FAILURE = {"check": name, "detail": detail}
    return ok


def run(named: str, cmd: list[str], cwd: Path, env: dict[str, str]):
    res = subprocess.run(cmd, cwd=str(cwd), env=env, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = res.stdout.rstrip()
    (EVIDENCE / f"{named}.log").write_text(text + "\n", encoding="utf-8")
    record(res.returncode == 0, named, f"rc={res.returncode}" +
           ("" if res.returncode == 0 else " " + (text.splitlines()[-1][:160] if text else "")))
    return res


def write_evidence():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    lines = CHECKS
    if FAILURES:
        lines.append("FAILURES: " + "; ".join(FAILURES))
    (EVIDENCE / "lightweight.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
    stage_info = {}
    if (LANE / "stage" / "stage.json").is_file():
        stage_info = json.loads((LANE / "stage" / "stage.json").read_text(encoding="utf-8"))
    evidence_hashes = {}
    for path in sorted(EVIDENCE.rglob("*")):
        if path.is_file() and path.name != "ready.json" and not path.is_symlink():
            rel = path.relative_to(EVIDENCE).as_posix()
            evidence_hashes[rel] = sha_path(path)
    ready = {
        "schema": 2,
        "scope": (
            "components/pipe public candidate host-static/lightweight checks plus "
            "carried independently reproduced warm-only host evidence; independent "
            "review pending; not a Blood compiler run in this lane, cold/QEMU, "
            "booted-OS, security, performance, hardware, or release evidence"
        ),
        "checks": CHECKS,
        "failures": FAILURES,
        "first_failure": FIRST_FAILURE,
        "ok": not FAILURES,
        "lane_sources": pins["lane_sources"],
        "stage_dependencies": pins["stage_dependencies"],
        "fixture_sources": pins["fixture_sources"],
        "frozen_model": pins["frozen_model"],
        "provenance_manifests": pins["provenance_manifests"],
        "provenance_failed_evidence": pins["provenance_failed_evidence"],
        "warm_evidence": pins["warm_evidence"],
        "independent_repro_evidence": pins["independent_repro_evidence"],
        "independent_repro_status": (
            "PASS: independently reproduced exact tested package/stage sources and "
            "standalone ELF hash 17df5199... with pinned warm toolchain; runner "
            "differences documented; independent review pending"
        ),
        "stage_files": stage_info.get("files", {}),
        "stage_manifest_sha256": stage_info.get("manifest_sha256"),
        "native_test_names": [
            "pipe creation grants explicit endpoint authority and attenuates handles",
            "pipe preserves FIFO byte stream across partial reads and zero-length operations",
            "atomic small writes fail without mutation under backpressure",
            "closing the last write handle drains buffered bytes then reports EOF",
            "closing the last read handle makes writes fail with broken pipe",
            "multiple read and write handles keep ends open until the last closes",
            "pipe operations preserve deterministic earliest failure ordering",
            "revocation cascades and handle slot reuse advances generation",
            "pipe init reuse invalidates old handles and open returns separate ends",
            "close preserves transitive lineage for live Manage ancestor revocation",
            "closed lineage tombstones exhaust and reclaim slots without stale reuse",
            "deep and branching closed tombstones reclaim deterministically",
            "nested closed ancestors preserve lineage and revocation authority",
            "send-only close lineage survives and ancestor revokes it",
            "zero-length broken-pipe write follows authority and ordering rules",
            "feasible generation boundaries stay monotonic and fail stale",
        ],
        "native_test_status": (
            "WARM-ONLY host evidence independently reproduced in a separate lane: "
            "check ok, lint 0 findings, 16/16 VM tests passed, exact 16 identities, "
            "static standalone build/run exit 0 and ELF hash match; independent "
            "review pending"
        ),
        "failure_classes": {
            "atomic_small_write": "small writes <= PIPE_BUF are all-or-nothing; insufficient room fails Backpressure with no mutation",
            "close_write_eof": "closing the last write handle retains buffered bytes for draining, then read returns zero EOF",
            "close_read_broken_pipe": "closing the last read handle makes writes fail BrokenPipe with no mutation",
            "earliest_failure_order": "invalid actor -> stale/revoked handle -> wrong holder -> endpoint/closed -> right missing -> lineage -> broken pipe/backpressure/would-block",
            "close_detach_lineage": "close preserves generation-qualified parent lineage through a referenced closed tombstone so live Manage ancestors retain transitive revocation; tombstones reclaim with advanced generation once no live descendant depends on them",
            "native_coverage_gaps": "public-API native tests cover deep/branching reclaim, nested closed ancestors, send-only revocation, zero-length broken-pipe ordering, and feasible generation boundaries; u64::MAX exhaustion and private-state corruption remain documented unreachable without test backdoors",
            "compile_conventions": "Option expected-type annotation in handle_referenced_by_live and call-site mut markers on all Pipe.read output arrays with local mutable-let caller reconciliation; no caller parameter signature propagation needed",
            "demo_root_send_semantics": "Pipe.new returns a live all-rights root; demo closes the creator root immediately after granting read/write children so closing write_c is the last write close while child handles remain live through the closed root tombstone and all demo invariants stay covered",
        },
        "evidence_sha256": evidence_hashes,
        "non_claims": [
            "no Blood compiler/check/lint/VM-native execution in this verification lane; independently reproduced warm-only host evidence is carried from the separate reproduction lane",
            "warm-only host independent reproduction only; independent review pending; not cold build",
            "not QEMU, booted-OS, kernel enforcement, syscall ABI, signal delivery, blocking, concurrency, security, performance, hardware, or release evidence",
            "host model/static checks are not a substitute for independent review or native Blood regressions",
        ],
    }
    (EVIDENCE / "ready.json").write_text(
        json.dumps(ready, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def copy_candidate(dst: Path) -> None:
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", ".tmp-*")
    shutil.copytree(
        LANE, dst, ignore=ignore,
        symlinks=False,
        copy_function=shutil.copy2)
    if dst.is_symlink():
        raise SystemExit(f"copied candidate unexpectedly symlinked: {dst}")


def portable_relocation(td: Path, env_base: dict[str, str]) -> None:
    outputs: list[str] = []
    layouts = [
        ("components_pipe", td / "relocated_components" / "components" / "pipe", True),
        ("space_path", td / "relocated space" / "components" / "pipe", False),
    ]
    for label, dest, full in layouts:
        fake_root = dest.parents[1]
        dest.parent.mkdir(parents=True, exist_ok=True)
        copy_candidate(dest)
        shutil.copy2(ROOT / "PROJECT.md", fake_root / "PROJECT.md")
        dep = fake_root / "components" / "ipc" / "ipc.blood"
        dep.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "components" / "ipc" / "ipc.blood", dep)
        (fake_root / ".bloodos").mkdir(mode=0o700, exist_ok=True)
        sub_tmp = td / f"port_tmp_{label}"
        sub_tmp.mkdir()
        penv = pp.base_env(sub_tmp)
        penv.pop("BLOODOS_PIPE_PUBLIC_TMP", None)
        penv["BLOODOS_PIPE_STATIC_ONLY"] = "1"
        commands = [
            ("make_pins", [sys.executable, "-B", "scripts/make_pins.py", "--check"]),
            ("stage", [sys.executable, "-B", "scripts/stage.py", "--verify-only"]),
            ("static", [sys.executable, "-B", "scripts/static_check.py", "--portable"]),
            ("check_paths", [sys.executable, "-B", "scripts/check_paths.py"]),
            ("test_sh_static", ["bash", "test.sh"]),
        ]
        if full:
            commands.append(("verify_inner", [sys.executable, "-B", "scripts/verify.py",
                                              "--skip-relocation"]))
        ok_all = True
        for step, cmd in commands:
            res = subprocess.run(cmd, cwd=str(dest), env=penv, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            text = res.stdout.replace(str(td), "<scratch>").rstrip()
            outputs.append(f"== {label}:{step} rc={res.returncode} ==\n{text}\n")
            if res.returncode != 0:
                ok_all = False
                break
        record(ok_all, f"portable_relocation_{label}",
               f"path={'components/pipe' if full else 'components/pipe-with-spaces'}")
    (EVIDENCE / "portability.txt").write_text("\n".join(outputs), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-relocation", action="store_true")
    args = parser.parse_args()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    for entry in sorted(EVIDENCE.iterdir()):
        if entry.name in {"warm-only", "independent-repro"}:
            continue
        if entry.is_symlink() or entry.is_file():
            entry.unlink()
        elif entry.is_dir():
            shutil.rmtree(entry)
    with pp.temp_scratch(LANE, ROOT, ".tmp-verify-") as td:
        tmpdir = td / "env"
        tmpdir.mkdir()
        env = pp.base_env(tmpdir)
        checks = [
            ("pins_check", [sys.executable, "-B", "scripts/make_pins.py", "--check"]),
            ("stage_verify", [sys.executable, "-B", "scripts/stage.py", "--verify-only"]),
            ("static_audit", [sys.executable, "-B", "scripts/static_check.py", "--portable"]),
            ("repro_check", [sys.executable, "-B", "scripts/repro_check.py"]),
            ("compile_conventions", [sys.executable, "-B", "scripts/compile_conventions.py"]),
            ("unused_bindings", [sys.executable, "-B", "scripts/unused_bindings_check.py"]),
            ("demo_contract", [sys.executable, "-B", "scripts/demo_contract.py"]),
            ("shell_syntax", ["bash", "-n", "test.sh"]),
            ("reproduce", [sys.executable, "-B", "scripts/reproduce.py"]),
            ("earliest_failures", [sys.executable, "-B", "scripts/earliest_failures.py"]),
            ("independent_check", [sys.executable, "-B", "scripts/independent_check.py"]),
            ("source_traces", [sys.executable, "-B", "scripts/traces.py"]),
            ("negative_controls", [sys.executable, "-B", "scripts/negative_controls.py"]),
            ("unit_tests", [sys.executable, "-B", "-m", "unittest", "discover",
                            "-s", "tests", "-v"]),
            ("script_paths", [sys.executable, "-B", "scripts/check_paths.py"]),
        ]
        for label, cmd in checks:
            res = run(label, cmd, LANE, env)
            if res.returncode != 0:
                break
        if not FAILURES and not args.skip_relocation:
            portable_relocation(td, env)
        if not FAILURES:
            run("privacy_scan", [sys.executable, "-B", "scripts/privacy_check.py"],
                LANE, env)
    clutter = []
    for path in LANE.rglob("*"):
        rel = path.relative_to(LANE)
        if "__pycache__" in rel.parts or path.suffix == ".pyc":
            clutter.append(str(rel))
        elif any(part.startswith(".tmp-") for part in rel.parts):
            clutter.append(str(rel))
        elif path.is_symlink():
            clutter.append(str(rel) + " (symlink)")
    record(not clutter, "no_generated_clutter_or_temp", str(clutter[:5]) if clutter else "")
    write_evidence()
    text = "\n".join(CHECKS) + ("\nFAILURES: " + "; ".join(FAILURES) if FAILURES else "") + "\n"
    print(text, end="")
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    raise SystemExit(main())
