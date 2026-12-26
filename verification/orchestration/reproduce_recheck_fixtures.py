#!/usr/bin/env python3
"""Fixture boundary checks for the v1.1.0 orchestration recheck.

Run against an immutable snapshot of the repository:

  python3 -B verification/orchestration/reproduce_recheck_fixtures.py \
    --orchestrator /path/to/snapshot/coordination/scripts/orchestrate.py \
    --git-source /path/to/snapshot/.git \
    --out-dir verification/orchestration/recheck-evidence/fixtures

All writes stay in --out-dir (repository evidence) and a private task scratch
directory under repo-local .bloodos/tmp removed before exit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

def _bloodos_checkout_root(script_file):
    start = Path(script_file).resolve().parent
    best = None
    for parent in (start, *start.parents):
        if (parent / ".bloodos").is_dir():
            best = parent
    if best is None:
        raise SystemExit(f"cannot locate checkout .bloodos root from {script_file}")
    return best


def _bloodos_validate_path(value, root, checkout, label):
    raw = Path(value)
    if not raw.is_absolute():
        if any(part in ("", ".", "..") for part in raw.parts):
            raise SystemExit(f"invalid {label}: traversal/relative path: {raw}")
        raw = root / raw
    if any(part in ("", ".", "..") for part in raw.parts[1:]):
        raise SystemExit(f"invalid {label}: traversal path: {raw}")
    if raw.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {raw}")
    resolved = raw.resolve(strict=False)
    if resolved != raw:
        raise SystemExit(f"invalid {label}: symlink/non-canonical path: {raw}")
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if resolved == bloodos or resolved == private or resolved.is_relative_to(private):
        raise SystemExit(f"invalid {label}: private/root .bloodos path: {raw}")
    if not resolved.is_relative_to(bloodos):
        raise SystemExit(f"invalid {label}: outside checkout .bloodos: {raw}")
    return resolved


def _bloodos_workspace_root(default_root, checkout):
    raw_value = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    cand = Path(raw_value) if raw_value is not None else Path(default_root)
    if not cand.is_absolute():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be absolute: {cand}")
    if any(part in ("", ".", "..") for part in cand.parts[1:]):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: traversal: {cand}")
    if not cand.is_dir() or cand.is_symlink():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: missing/symlink: {cand}")
    if cand.resolve(strict=True) != cand:
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: symlink/non-canonical: {cand}")
    if cand == checkout:
        return cand
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if cand == bloodos or cand == private or cand.is_relative_to(private):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: private/root .bloodos: {cand}")
    if not cand.is_relative_to(bloodos):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be checkout root or isolated copy under .bloodos: {cand}")
    return cand


def _bloodos_ensure_dir(path, label):
    if path.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved = path.resolve(strict=True)
    if resolved != path:
        raise SystemExit(f"invalid {label}: symlink/non-canonical dir: {path}")
    return resolved


def _bloodos_private_dir(root, checkout, subdir, label):
    path = _bloodos_validate_path(Path(root) / ".bloodos" / subdir, root, checkout, label)
    return _bloodos_ensure_dir(path, label)


def _bloodos_tmp_base(root, checkout, env_name=None):
    if env_name is not None and env_name in os.environ:
        base = _bloodos_validate_path(os.environ[env_name], root, checkout, env_name)
        return _bloodos_ensure_dir(base, env_name)
    return _bloodos_private_dir(root, checkout, "tmp", "tmp")

_DEFAULT_REPO = Path(__file__).resolve().parents[2]
_BLOODOS_CHECKOUT_ROOT = _bloodos_checkout_root(Path(__file__))
REPO = _bloodos_workspace_root(_DEFAULT_REPO, _BLOODOS_CHECKOUT_ROOT)
REPO = Path(os.environ["BLOODOS_WORKSPACE_ROOT"]).resolve(strict=True) if os.environ.get("BLOODOS_WORKSPACE_ROOT") else _DEFAULT_REPO
DEFAULT_OUT = REPO / "verification/orchestration/recheck-evidence/fixtures"
DEFAULT_WORK = REPO / ".bloodos/tmp/orch-recheck-fixtures"
def _private_tmp_base() -> Path:
    _bloodos_private_dir(REPO, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    tmp = _bloodos_private_dir(REPO, _BLOODOS_CHECKOUT_ROOT, "tmp", "tmp")
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(tmp)
    tempfile.tempdir = str(tmp)
    return tmp


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_boot_fixture(fixture: Path) -> dict:
    out = fixture / "boot/out"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    files = {
        "boot-image.elf": b"recheck-boot-image",
        "kernel-payload.elf": b"recheck-kernel-payload",
    }
    pins, lines = {}, []
    for name, data in sorted(files.items()):
        (out / name).write_bytes(data)
        pins[name] = sha(data)
        lines.append(f"{sha(data)}  {name}")
    manifest = ("\n".join(lines) + "\n").encode()
    (out / "SHA256SUMS").write_bytes(manifest)
    archive = out / "legacy-v1"
    archive.mkdir()
    archive_pins, archive_lines = {}, []
    for name, data in sorted(files.items()):
        (archive / name).write_bytes(data)
        archive_pins[name] = sha(data)
        archive_lines.append(f"{sha(data)}  {name}")
    archive_manifest = ("\n".join(archive_lines) + "\n").encode()
    (archive / "SHA256SUMS").write_bytes(archive_manifest)
    return {
        "out_dir": "boot/out",
        "manifest": "SHA256SUMS",
        "manifest_sha256": sha(manifest),
        "files": pins,
        "archives": {
            "legacy-v1": {
                "manifest": "SHA256SUMS",
                "manifest_sha256": sha(archive_manifest),
                "files": archive_pins,
            }
        },
        "scope": "historical_pinned_artifacts_only_not_current_source_rebuild",
    }


def write_config(fixture: Path) -> Path:
    boot = write_boot_fixture(fixture)
    base_suite = {
        "kind": "isolated_copy_commands",
        "default_enabled": True,
        "copies": ["components/dummy"],
        "preserve_paths": ["components/dummy"],
        "workdir": "{repo}/components/dummy",
        "required_prerequisites": ["tool:python3", "tool:bash"],
        "optional_prerequisites": [],
        "env": {},
        "scope": "fixture_only_not_os_evidence",
    }
    config = {
        "schema": 1,
        "type": "orchestration_config",
        "config_version": 2,
        "orchestrator_version": "1.1.0",
        "bounds": {
            "default_timeout_s": 5,
            "max_timeout_s": 10,
            "max_total_duration_s": 0.4,
            "max_output_bytes": 200000,
            "max_log_tail_chars": 2000,
        },
        "scratch": {"default_root": str(DEFAULT_WORK / "unused-default")},
        "boot_artifacts": boot,
        "suites": [
            {
                **base_suite,
                "id": "two-step",
                "title": "cumulative deadline fixture",
                "timeout_s": 5,
                "steps": [
                    {"name": "step-a", "argv": ["{python}", "-c", "import time; time.sleep(0.25)"]},
                    {"name": "step-b", "argv": ["{python}", "-c", "import time; time.sleep(0.25)"]},
                ],
            },
            {
                **base_suite,
                "id": "quick",
                "title": "quick fixture",
                "timeout_s": 5,
                "steps": [{"name": "print-pass", "argv": ["{python}", "-c", "print('quick')"]}],
            },
            {
                **base_suite,
                "id": "big-live",
                "title": "live output limit fixture",
                "timeout_s": 5,
                "steps": [
                    {
                        "name": "slow-big-writer",
                        "argv": [
                            "{python}",
                            "-c",
                            "import sys, time\n"
                            "for _ in range(300):\n"
                            "    sys.stdout.write('A' * 4096)\n"
                            "    sys.stdout.flush()\n"
                            "    time.sleep(0.01)\n",
                        ],
                    }
                ],
            },
            {
                **base_suite,
                "id": "bad-setup",
                "title": "setup_dirs escape fixture",
                "timeout_s": 5,
                "setup_dirs": ["{suite_root}/../escape"],
                "steps": [{"name": "noop", "argv": ["{python}", "-c", "print('noop')"]}],
            },
            {
                **base_suite,
                "id": "git-head",
                "title": "git HEAD propagation fixture",
                "timeout_s": 5,
                "required_prerequisites": ["tool:git", "tool:python3"],
                "steps": [{"name": "head", "argv": ["git", "rev-parse", "HEAD"]}],
            },
        ],
    }
    # Diagnostics suite gets its own smaller output/tail config via second config file.
    cfg = fixture / "coordination/orchestration.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return cfg


def write_diag_config(fixture: Path) -> Path:
    cfg = fixture / "coordination/orchestration.json"
    data = json.loads(cfg.read_text(encoding="utf-8"))
    data["bounds"]["max_total_duration_s"] = 10
    data["bounds"]["max_output_bytes"] = 200000
    data["bounds"]["max_log_tail_chars"] = 2000
    data["suites"].append(
        {
            "id": "diag-big",
            "title": "bounded diagnostic excerpt fixture",
            "kind": "isolated_copy_commands",
            "default_enabled": True,
            "copies": ["components/dummy"],
            "preserve_paths": ["components/dummy"],
            "workdir": "{repo}/components/dummy",
            "required_prerequisites": ["tool:python3"],
            "optional_prerequisites": [],
            "timeout_s": 5,
            "env": {},
            "scope": "fixture_only_not_os_evidence",
            "steps": [
                {
                    "name": "diag-big",
                    "argv": [
                        "{python}",
                        "-c",
                        "import sys\n"
                        "print('FAIL: diagnostic-marker')\n"
                        "print('x' * 30000)\n"
                        "sys.stderr.write('Traceback (most recent call last):\\n')\n"
                        "sys.stderr.write('AssertionError: boom\\n')\n"
                        "sys.stderr.flush()\n"
                        "sys.exit(1)\n",
                    ],
                }
            ],
        }
    )
    out = fixture / "coordination/diag.json"
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return out


def write_output_config(fixture: Path) -> Path:
    cfg = fixture / "coordination/orchestration.json"
    data = json.loads(cfg.read_text(encoding="utf-8"))
    data["bounds"]["max_total_duration_s"] = 10
    data["bounds"]["max_output_bytes"] = 20000
    out = fixture / "coordination/output-limit.json"
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return out


def run_cli(orchestrator: Path, args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-B", str(orchestrator), *args],
        cwd=str(REPO),
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    _private_tmp_base()
    parser = argparse.ArgumentParser()
    parser.add_argument("--orchestrator", type=Path, default=REPO / "coordination/scripts/orchestrate.py")
    parser.add_argument("--git-source", type=Path, default=REPO / ".git")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    args = parser.parse_args()
    orch = args.orchestrator.resolve()
    out = args.out_dir.resolve()
    work = _bloodos_validate_path(args.work_dir, REPO, _BLOODOS_CHECKOUT_ROOT, "--work-dir")
    out.mkdir(parents=True, exist_ok=True)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    fixture = work / "fixture-repo"
    (fixture / "components/dummy").mkdir(parents=True)
    (fixture / "components/dummy/source.txt").write_text("fixture\n", encoding="utf-8")
    cfg = write_config(fixture)
    diag_cfg = write_diag_config(fixture)
    output_cfg = write_output_config(fixture)
    results: dict = {}
    assertions: dict[str, bool] = {}

    def run_suite(suite: str, tag: str, config: Path = cfg, scratch: Path | None = None, root: Path = fixture) -> dict:
        out_json = out / f"{tag}.json"
        out_log = out / f"{tag}.log"
        scratch = scratch or (work / f"scratch-{tag}")
        rc, stdout = run_cli(
            orch,
            [
                "--root", str(root), "--config", str(config), "run", "--suite", suite,
                "--scratch-root", str(scratch), "--out", str(out_json), "--log", str(out_log),
            ],
        )
        doc = json.loads(out_json.read_text(encoding="utf-8"))
        return {"rc": rc, "stdout": stdout, "doc": doc, "scratch": scratch, "out": out_json, "log": out_log}

    # 1) Cumulative/global deadline must fail, not pass.
    r = run_suite("two-step", "budget-overrun")
    res = r["doc"]["results"][0]
    assertions["budget_overrun_fails_closed"] = (
        r["rc"] == 1
        and r["doc"]["overall_status"] == "failure"
        and res["status"] == "failure"
        and res["duration_ms"] <= 1000
        and not r["scratch"].exists()
        and (res["reason"].startswith("step_timeout") or "deadline" in res["reason"])
    )
    results["budget_overrun"] = {
        "rc": r["rc"], "overall": r["doc"]["overall_status"], "status": res["status"],
        "reason": res["reason"], "duration_ms": res["duration_ms"],
        "timeout_s": res["timeout_s"], "effective_timeout_s": res.get("effective_timeout_s"),
        "step_reasons": [s["status"] for s in res["steps"]],
        "scratch_removed": not r["scratch"].exists(),
    }

    # 2) Live output cap must kill a slow writer and bound the stored log.
    r = run_suite("big-live", "output-limit", config=output_cfg)
    res = r["doc"]["results"][0]
    step = res["steps"][0]
    assertions["live_output_limit_kills_and_bounds"] = (
        r["rc"] == 1
        and res["status"] == "failure"
        and res["reason"] == "step_output_limit_exceeded:slow-big-writer"
        and step["output_limit_exceeded"] is True
        and step["log_bytes"] <= 20000 + 150
        and step["captured_bytes"] <= 40000 + 4000
        and step["duration_ms"] < 2000
        and not r["scratch"].exists()
    )
    results["output_limit"] = {
        "rc": r["rc"], "status": res["status"], "reason": res["reason"],
        "step_exit_code": step["exit_code"], "output_limit_bytes": step["output_limit_bytes"],
        "output_bytes": step["output_bytes"], "captured_bytes": step["captured_bytes"],
        "log_bytes": step["log_bytes"], "output_truncated": step["output_truncated"],
        "duration_ms": step["duration_ms"], "scratch_removed": not r["scratch"].exists(),
    }

    # 3) Diagnostic excerpt retains FAIL/Traceback/AssertionError after large output.
    r = run_suite("diag-big", "diagnostics", config=diag_cfg)
    res = r["doc"]["results"][0]
    step = res["steps"][0]
    excerpt = step["diagnostic_excerpt"]
    assertions["diagnostics_preserve_failure_summary"] = (
        r["rc"] == 1
        and res["status"] == "failure"
        and "FAIL: diagnostic-marker" in excerpt
        and "Traceback" in excerpt
        and "AssertionError: boom" in excerpt
        and len(excerpt) <= 2000
        and not r["scratch"].exists()
    )
    results["diagnostics"] = {
        "rc": r["rc"], "status": res["status"], "reason": res["reason"],
        "excerpt_chars": len(excerpt), "contains_fail": "FAIL: diagnostic-marker" in excerpt,
        "contains_traceback": "Traceback" in excerpt,
        "contains_assertion": "AssertionError: boom" in excerpt,
        "log_bytes": step["log_bytes"], "output_bytes": step["output_bytes"],
        "scratch_removed": not r["scratch"].exists(),
    }

    # 4) Boot artifact scope: clean passes; extra/unlisted dir/file, symlink,
    #    archive tamper, and unsafe manifest paths fail closed.
    def verify(tag: str, config: Path = cfg) -> dict:
        out_json = out / f"{tag}.json"
        rc, stdout = run_cli(
            orch,
            ["--root", str(fixture), "--config", str(config), "verify-boot", "--json", "--out", str(out_json)],
        )
        return {"rc": rc, "stdout": stdout, "doc": json.loads(out_json.read_text(encoding="utf-8")) if out_json.exists() else None}

    boot_out = fixture / "boot/out"
    clean = verify("boot-clean")
    results["boot_clean"] = {"rc": clean["rc"], "status": clean["doc"]["overall_status"], "reason": clean["doc"]["boot_verification"]["reason"]}
    (boot_out / "extra-unlisted.elf").write_bytes(b"extra")
    extra_file = verify("boot-extra-file")
    results["boot_extra_file"] = {"rc": extra_file["rc"], "status": extra_file["doc"]["overall_status"], "reason": extra_file["doc"]["boot_verification"]["reason"]}
    (boot_out / "extra-unlisted.elf").unlink()
    (boot_out / "extra-unlisted-dir").mkdir()
    extra_dir = verify("boot-extra-dir")
    results["boot_extra_dir"] = {"rc": extra_dir["rc"], "status": extra_dir["doc"]["overall_status"], "reason": extra_dir["doc"]["boot_verification"]["reason"]}
    (boot_out / "extra-unlisted-dir").rmdir()
    (boot_out / "symlink.elf").symlink_to("SHA256SUMS")
    symlink = verify("boot-symlink")
    results["boot_symlink"] = {"rc": symlink["rc"], "status": symlink["doc"]["overall_status"], "reason": symlink["doc"]["boot_verification"]["reason"]}
    (boot_out / "symlink.elf").unlink()
    archive_file = boot_out / "legacy-v1/kernel-payload.elf"
    archive_file.write_bytes(b"legacy-tampered")
    archive_tamper = verify("boot-archive-tamper")
    results["boot_archive_tamper"] = {"rc": archive_tamper["rc"], "status": archive_tamper["doc"]["overall_status"], "reason": archive_tamper["doc"]["boot_verification"]["reason"]}
    write_boot_fixture(fixture)
    bad_cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
    bad_cfg_data["boot_artifacts"]["manifest"] = "../escape"
    bad_cfg = fixture / "coordination/bad-manifest.json"
    bad_cfg.write_text(json.dumps(bad_cfg_data, indent=2) + "\n", encoding="utf-8")
    unsafe = verify("boot-unsafe-manifest", bad_cfg)
    results["boot_unsafe_manifest"] = {"rc": unsafe["rc"], "stdout_tail": unsafe["stdout"].strip()[-300:]}
    assertions["boot_scope_fail_closed"] = (
        clean["rc"] == 0
        and clean["doc"]["boot_verification"]["status"] == "pass"
        and extra_file["rc"] == 1
        and "unexpected_boot_entry:extra-unlisted.elf" in extra_file["doc"]["boot_verification"]["reason"]
        and extra_dir["rc"] == 1
        and "unexpected_boot_entry:extra-unlisted-dir" in extra_dir["doc"]["boot_verification"]["reason"]
        and symlink["rc"] == 1
        and "symlink_boot_entry:symlink.elf" in symlink["doc"]["boot_verification"]["reason"]
        and archive_tamper["rc"] == 1
        and "legacy-v1:artifact_pin_mismatch:kernel-payload.elf" in archive_tamper["doc"]["boot_verification"]["reason"]
        and unsafe["rc"] == 2
    )

    # 5) Scratch ownership: preexisting roots are preserved (mode/data untouched),
    #    roots created by the run are removed.
    def run_quick(tag: str, scratch: Path) -> dict:
        r = run_suite("quick", tag, scratch=scratch)
        return {"rc": r["rc"], "doc": r["doc"], "scratch": scratch}

    existing_empty = work / "preexisting-empty"
    existing_empty.mkdir()
    os.chmod(existing_empty, 0o755)
    re_empty = run_quick("scratch-existing-empty", existing_empty)
    assertions["scratch_preexisting_empty_preserved"] = (
        re_empty["rc"] == 0
        and existing_empty.is_dir()
        and stat.S_IMODE(existing_empty.stat().st_mode) == 0o755
        and not any(existing_empty.iterdir())
        and re_empty["doc"]["scratch"]["scratch_root_existed_before"] is True
        and re_empty["doc"]["scratch"]["scratch_root_created_by_run"] is False
        and re_empty["doc"]["scratch"]["scratch_root_chmod_applied"] is False
        and re_empty["doc"]["scratch"]["scratch_root_removed_by_run"] is False
        and re_empty["doc"]["scratch"]["scratch_root_preserved_existing"] is True
        and re_empty["doc"]["scratch"]["run_dir_removed"] is True
    )
    results["scratch_existing_empty"] = {
        "rc": re_empty["rc"], "exists_after": existing_empty.exists(),
        "mode_after": oct(stat.S_IMODE(existing_empty.stat().st_mode)) if existing_empty.exists() else None,
        "scratch": re_empty["doc"]["scratch"],
    }

    existing_nonempty = work / "preexisting-nonempty"
    existing_nonempty.mkdir()
    os.chmod(existing_nonempty, 0o755)
    sentinel = existing_nonempty / "sentinel.txt"
    sentinel.write_text("keep\n", encoding="utf-8")
    re_nonempty = run_quick("scratch-existing-nonempty", existing_nonempty)
    assertions["scratch_preexisting_nonempty_preserved"] = (
        re_nonempty["rc"] == 0
        and existing_nonempty.is_dir()
        and stat.S_IMODE(existing_nonempty.stat().st_mode) == 0o755
        and sentinel.read_text(encoding="utf-8") == "keep\n"
        and re_nonempty["doc"]["scratch"]["scratch_root_preserved_existing"] is True
        and re_nonempty["doc"]["scratch"]["scratch_root_removed_by_run"] is False
    )
    results["scratch_existing_nonempty"] = {
        "rc": re_nonempty["rc"], "exists_after": existing_nonempty.exists(),
        "mode_after": oct(stat.S_IMODE(existing_nonempty.stat().st_mode)),
        "sentinel_intact": sentinel.read_text(encoding="utf-8") == "keep\n",
        "scratch": re_nonempty["doc"]["scratch"],
    }

    created_root = work / "created-root"
    re_created = run_quick("scratch-created", created_root)
    assertions["scratch_created_root_removed"] = (
        re_created["rc"] == 0
        and not created_root.exists()
        and re_created["doc"]["scratch"]["scratch_root_created_by_run"] is True
        and re_created["doc"]["scratch"]["scratch_root_chmod_applied"] is True
        and re_created["doc"]["scratch"]["scratch_root_removed_by_run"] is True
        and re_created["doc"]["scratch"]["run_dir_removed"] is True
    )
    results["scratch_created"] = {
        "rc": re_created["rc"], "exists_after": created_root.exists(),
        "scratch": re_created["doc"]["scratch"],
    }

    # 6) Git HEAD propagation via GIT_DIR for isolated copies.
    git_fixture = work / "git-fixture"
    shutil.copytree(fixture, git_fixture)
    shutil.copytree(args.git_source.resolve(), git_fixture / ".git")
    expected_head = subprocess.run(
        ["git", "-C", str(git_fixture), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    r = run_suite("git-head", "git-head", config=git_fixture / "coordination/orchestration.json", root=git_fixture, scratch=work / "scratch-git-head")
    res = r["doc"]["results"][0]
    step = res["steps"][0]
    assertions["git_head_propagated"] = (
        r["rc"] == 0
        and res["status"] == "pass"
        and expected_head in step["diagnostic_excerpt"]
        and r["doc"]["input_freshness"]["git_head"] == expected_head
        and not r["scratch"].exists()
    )
    results["git_head"] = {
        "rc": r["rc"], "status": res["status"], "expected_head": expected_head,
        "summary_git_head": r["doc"]["input_freshness"]["git_head"],
        "step_excerpt": step["diagnostic_excerpt"][-400:],
        "scratch_removed": not r["scratch"].exists(),
    }

    # 7) Config validation rejects unsupported prerequisite; setup_dirs escapes fail closed.
    bad_prereq_data = json.loads(cfg.read_text(encoding="utf-8"))
    bad_prereq_data["suites"][1]["required_prerequisites"] = ["bogus"]
    bad_prereq_cfg = fixture / "coordination/bad-prereq.json"
    bad_prereq_cfg.write_text(json.dumps(bad_prereq_data, indent=2) + "\n", encoding="utf-8")
    rc, stdout = run_cli(orch, ["--root", str(fixture), "--config", str(bad_prereq_cfg), "list", "--json"])
    results["invalid_prerequisite"] = {"rc": rc, "stderr_stdout": stdout.strip()[-300:]}
    assertions["invalid_prerequisite_rejected_by_config"] = rc == 2

    r = run_suite("bad-setup", "setup-dirs-escape")
    res = r["doc"]["results"][0]
    assertions["setup_dirs_escape_fails_closed"] = (
        r["rc"] == 1
        and res["status"] == "failure"
        and "setup_dir escapes suite scratch" in res["reason"]
        and not (work / "escape").exists()
        and not r["scratch"].exists()
    )
    results["setup_dirs_escape"] = {"rc": r["rc"], "status": res["status"], "reason": res["reason"], "scratch_removed": not r["scratch"].exists()}

    results["assertions"] = assertions
    results["all_assertions_passed"] = all(assertions.values())
    (out / "checks.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    shutil.rmtree(work)
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0 if results["all_assertions_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
