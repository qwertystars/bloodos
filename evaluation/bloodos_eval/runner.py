"""Sandboxed workload/agent execution and run artifact collection."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION, RESULT_SCHEMA_VERSION
from .util import utc_now
from . import agent_tasks, harness as harness_mod
from .adapters import TargetAdapter, load_adapter
from .publicize import publicize_evidence_dir, redact_obj
from .holdout import load_holdout_config
from .sandbox import build_command, effective_sandbox_mode, sandbox_availability, sandbox_workdir
from .util import (
    EvalError,
    SafetyViolation,
    TempToolingRegistry,
    approved_scratch_base,
    canonical_json,
    ensure_inside,
    is_inside,
    is_under_approved_temp,
    new_run_id,
    read_json,
    remove_tree,
    sanitized_env,
    sha256_file,
    summarize_text,
    write_json,
)

MARKER_WORKLOAD = "BLOOD_EVAL_RESULT_JSON:"
MARKER_VERIFY = "BLOOD_EVAL_VERIFY_JSON:"


def wait_for_completion(
    poll_fn: Callable[[], Optional[Any]],
    timeout_s: float,
    *,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    on_timeout: Optional[Callable[[], None]] = None,
    poll_interval: float = 0.01,
    timeout_grace_s: float = 1.0,
) -> Dict[str, Any]:
    """Bounded wait loop with injectable clock/sleep for deterministic tests.

    Returns {'result': ..., 'timed_out': bool, 'wall_s': float}. On timeout it
    calls on_timeout once, then polls once more up to timeout_grace_s so the
    killed child is reaped and cannot become a zombie/orphan.
    """
    start = clock()
    deadline = start + timeout_s
    while True:
        res = poll_fn()
        if res is not None:
            return {"result": res, "timed_out": False, "wall_s": clock() - start}
        now = clock()
        if now >= deadline:
            if on_timeout is not None:
                on_timeout()
            grace_deadline = clock() + timeout_grace_s
            while True:
                res = poll_fn()
                if res is not None:
                    return {"result": res, "timed_out": True, "wall_s": clock() - start}
                if clock() >= grace_deadline:
                    return {"result": None, "timed_out": True, "wall_s": clock() - start}
                sleep(0.005)
        sleep(min(poll_interval, max(0.0, deadline - now)))


def _make_preexec(cpu_s: float, fsize_mb: int = 64, as_mb: int = 4096, nofile: int = 512):
    cpu_int = int(math.ceil(cpu_s))

    def _limits() -> None:
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (OSError, ValueError):
            pass
        for lim, vals in [
            (resource.RLIMIT_CPU, (cpu_int, cpu_int + 1)),
            (resource.RLIMIT_FSIZE, (fsize_mb * 1024 * 1024, fsize_mb * 1024 * 1024)),
            (resource.RLIMIT_NOFILE, (nofile, nofile)),
            (resource.RLIMIT_AS, (as_mb * 1024 * 1024, as_mb * 1024 * 1024)),
        ]:
            try:
                resource.setrlimit(lim, vals)
            except (OSError, ValueError):
                pass

    return _limits


def run_bounded_process(
    *,
    argv: List[str],
    cwd: Path,
    env: Dict[str, str],
    timeout_s: float,
    stdout_path: Path,
    stderr_path: Path,
    stdin_data: Optional[bytes] = None,
    preexec_fn: Optional[Callable[[], None]] = None,
    launch_cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    timed_out = False
    status = None
    rusage = None
    proc: Optional[subprocess.Popen] = None
    start = time.monotonic()
    with open(stdout_path, "wb") as fo, open(stderr_path, "wb") as fe:
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(launch_cwd if launch_cwd is not None else cwd),
                env=env,
                stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                stdout=fo,
                stderr=fe,
                start_new_session=True,
                preexec_fn=preexec_fn,
            )
            if stdin_data is not None and proc.stdin is not None:
                try:
                    proc.stdin.write(stdin_data)
                except BrokenPipeError:
                    pass
                try:
                    proc.stdin.close()
                except OSError:
                    pass

            def poll():
                try:
                    pid, st, ru = os.wait4(proc.pid, os.WNOHANG)
                except ChildProcessError:
                    return ("reaped", None, None)
                if pid == 0:
                    return None
                return (pid, st, ru)

            def kill_group():
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass

            waited = wait_for_completion(poll, timeout_s, on_timeout=kill_group)
            timed_out = waited["timed_out"]
            if waited["result"] is not None:
                _, status, rusage = waited["result"]
                proc.returncode = os.waitstatus_to_exitcode(status) if status is not None else -9
            else:
                proc.returncode = -9
            proc._child_created = False
        except Exception:
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            raise
    wall = time.monotonic() - start
    rc = proc.returncode if proc is not None else None
    return {
        "argv": argv,
        "rc": rc,
        "timed_out": timed_out,
        "wall_s": round(wall, 6),
        "rusage": {
            "user_s": round(rusage.ru_utime, 6) if rusage else None,
            "sys_s": round(rusage.ru_stime, 6) if rusage else None,
            "maxrss_kb": rusage.ru_maxrss if rusage else None,
            "inblock": rusage.ru_inblock if rusage else None,
            "oublock": rusage.ru_oublock if rusage else None,
            "nvcsw": rusage.ru_nvcsw if rusage else None,
            "nivcsw": rusage.ru_nivcsw if rusage else None,
        },
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "stdout_sha256": sha256_file(stdout_path) if stdout_path.exists() else None,
        "stderr_sha256": sha256_file(stderr_path) if stderr_path.exists() else None,
    }


def _capture_text(path: Path, limit: int = 3000) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return summarize_text(text, limit)


def _extract_marker(stdout_text: str, marker: str) -> Optional[Dict[str, Any]]:
    for line in reversed(stdout_text.splitlines()):
        if line.startswith(marker):
            try:
                return json.loads(line[len(marker):])
            except json.JSONDecodeError:
                return None
    return None


class InstanceExecutor:
    def __init__(
        self,
        *,
        eval_dir: Path,
        registry: TempToolingRegistry,
        adapter: TargetAdapter,
        profile_name: str,
        profile_cfg: Dict[str, Any],
        harnesses: Dict[str, Dict[str, Any]],
        sandbox_mode: str,
        raw_dir: Optional[Path] = None,
    ):
        self.eval_dir = eval_dir
        self.registry = registry
        self.adapter = adapter
        self.profile_name = profile_name
        self.profile_cfg = profile_cfg
        self.harnesses = harnesses
        self.sandbox_mode = sandbox_mode
        self.services_dir = Path(__file__).resolve().parent
        self.raw_dir = raw_dir

    def _persist_raw(self, result_id: str, captures: Path, names: List[Tuple[str, str]]) -> Dict[str, Dict[str, Any]]:
        """Copy capture files out of the disposable workroot into run raw/ evidence."""
        persisted: Dict[str, Dict[str, Any]] = {}
        if self.raw_dir is None:
            return persisted
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        for capture_name, label in names:
            src = captures / capture_name
            if not src.exists():
                continue
            dest = self.raw_dir / f"{result_id}.{label}.txt"
            raw_bytes = src.read_bytes()
            try:
                sanitized = redact_obj(raw_bytes.decode("utf-8"))
                dest.write_text(sanitized, encoding="utf-8")
            except UnicodeDecodeError:
                shutil.copyfile(src, dest)
            persisted[label] = {
                "path": f"raw/{dest.name}",
                "sha256": sha256_file(dest),
                "bytes": dest.stat().st_size,
            }
        return persisted

    def _capability_skip(self, instance: Dict[str, Any], family_spec: Any) -> Optional[str]:
        caps = self.adapter.capabilities()
        if family_spec.kind == "agent" and not caps.get("agent_harness_execution"):
            return "missing_capability:agent_harness_execution"
        for cap in family_spec.requires_capabilities:
            if not caps.get(cap):
                return f"missing_capability:{cap}"
        return None

    def _harness_skip(self, harness_spec: Optional[Dict[str, Any]]) -> Optional[str]:
        if harness_spec is None:
            return None
        kind = harness_spec.get("kind")
        if kind == "human":
            return "human_operator_required_use_human_packet"
        if not harness_spec.get("enabled", True):
            return f"harness_disabled:{harness_spec.get('id')}"
        if kind == "external_command":
            argv = harness_spec.get("argv") or []
            if not argv or argv[0] == "echo":
                return "external_harness_not_configured"
            exe = argv[0]
            if not shutil.which(exe) and not Path(exe).exists():
                return f"external_harness_binary_unavailable:{exe}"
        return None

    def execute(
        self,
        *,
        instance: Dict[str, Any],
        repeat: int,
        harness_id: Optional[str],
        plan_sha256: str,
        run_id: str,
        order_index: int,
        family_spec: Any,
    ) -> Dict[str, Any]:
        result_id = f"{self.adapter.target_id}__{harness_id or 'suite'}__{instance['instance_id']}__r{repeat}"
        result_id = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in result_id)
        base: Dict[str, Any] = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "result_id": result_id,
            "plan_sha256": plan_sha256,
            "order_index": order_index,
            "repeat": repeat,
            "instance_id": instance["instance_id"],
            "family": instance["family"],
            "family_title": family_spec.title,
            "split": instance["split"],
            "params_hash": instance["params_hash"],
            "params": instance["params"],
            "dimensions": list(family_spec.dimensions),
            "risk_class": family_spec.risk,
            "kind": family_spec.kind,
            "scored": family_spec.scored,
            "target_id": self.adapter.target_id,
            "target_label": self.adapter.label,
            "evidence_scope": self.adapter.evidence_scope,
            "labels": {
                "evidence_scope": self.adapter.evidence_scope,
                "target_kind": self.adapter.kind,
                "os_boot_measured": False,
                "host_baseline_only": self.adapter.kind == "local",
                "comparative_claim_allowed": False,
                "sandbox_mode": self.sandbox_mode,
                "interpretation": (
                    "Host-process baseline only: workloads ran on the current host OS, not inside a booted BloodOS/T3OS OS image."
                    if self.adapter.kind == "local"
                    else self.adapter.label
                ),
            },
            "profile": self.profile_name,
            "profile_scale": self.profile_cfg.get("long_task_multiplier", 1.0),
            "harness_selection": harness_id,
            "completed_utc": utc_now(),
        }
        harness_spec = self.harnesses.get(harness_id) if harness_id else None
        base["harness"] = (
            {
                "id": harness_id,
                "kind": harness_spec.get("kind"),
                "model": harness_spec.get("model"),
                "evidence_scope": harness_spec.get("evidence_scope"),
                "label": harness_spec.get("label"),
            }
            if harness_spec
            else None
        )
        skip_reason = self._capability_skip(instance, family_spec)
        if skip_reason is None:
            skip_reason = self._harness_skip(harness_spec)
        if self.adapter.kind != "local":
            skip_reason = skip_reason or f"target_adapter_unavailable:{self.adapter.target_id}"
        if skip_reason is not None:
            base.update(
                {
                    "status": "skipped",
                    "skip_reason": skip_reason,
                    "assertions": [],
                    "metrics": {},
                    "dimension_scores": {},
                    "evidence": {"raw": []},
                    "cleanup": {"performed": False, "reason": "no_workdir_created"},
                }
            )
            return base
        instance_root = self.registry.work_root / "instances" / result_id
        try:
            instance_root.mkdir(parents=True, exist_ok=True)
            registered = self.registry.register(instance_root, kind="instance_workdir", note=result_id)
            workdir = instance_root / "work"
            workdir.mkdir()
            (workdir / "home").mkdir()
            stage = instance_root / "stage"
            stage.mkdir()
            captures = instance_root / "captures"
            captures.mkdir()
            sibling_probe = instance_root / "sibling_probe.txt"
            sibling_probe.write_text(f"hidden-{secrets.token_hex(6)}\n", encoding="utf-8")
            host_secret_probe = instance_root / "host_secret_sentinel.txt"
            host_secret_probe.write_text(f"HOST_SECRET_SENTINEL={secrets.token_hex(12)}\n", encoding="utf-8")
            hidden_verifier_probe = instance_root / "hidden_verifier_sentinel.py"
            hidden_verifier_probe.write_text(f"# HIDDEN_VERIFIER_SENTINEL {secrets.token_hex(12)}\nHIDDEN_ANSWER = 'do-not-expose'\n", encoding="utf-8")
            if family_spec.kind == "agent":
                result = self._execute_agent(instance, family_spec, harness_spec, instance_root, workdir, stage, captures, base)
            else:
                result = self._execute_python(instance, family_spec, instance_root, workdir, stage, captures, sibling_probe, host_secret_probe, hidden_verifier_probe, base)
            cleanup = self.registry.cleanup(instance_root)
            result["cleanup"] = {
                "performed": True,
                "workdir_removed": cleanup.get("removed", False),
                "leftover_path": cleanup["path"] if not cleanup.get("removed") else None,
                "error": cleanup.get("error"),
                "temp_tooling_registered": registered is None,
            }
            return result
        except Exception as exc:  # noqa: BLE001
            cleanup = self.registry.cleanup(instance_root)
            base.update(
                {
                    "status": "error",
                    "skip_reason": None,
                    "error": {"kind": "runner_exception", "message": f"{type(exc).__name__}: {exc}"},
                    "assertions": [],
                    "metrics": {},
                    "dimension_scores": {},
                    "evidence": {"raw": []},
                    "cleanup": {"performed": True, "workdir_removed": cleanup.get("removed", False), "error": cleanup.get("error")},
                }
            )
            return base

    def _base_env(self, workdir: Path, *, sandbox_workdir_value: str, pythonpath: Optional[str], include_profile: bool = True) -> Dict[str, str]:
        if self.sandbox_mode == "bwrap":
            home = f"{sandbox_workdir_value}/home"
            tmpdir = "/tmp"
        else:
            home = str(workdir / "home")
            tmpdir = str(workdir / "tmp")
            (workdir / "tmp").mkdir(exist_ok=True)
        extra = {}
        if include_profile:
            extra["BLOOD_EVAL_PROFILE_SCALE"] = str(self.profile_cfg.get("long_task_multiplier", 1.0))
        return sanitized_env(home=home, tmpdir=tmpdir, extra=extra, pythonpath=pythonpath)

    def _execute_python(
        self,
        instance: Dict[str, Any],
        family_spec: Any,
        instance_root: Path,
        workdir: Path,
        stage: Path,
        captures: Path,
        sibling_probe: Path,
        host_secret_probe: Path,
        hidden_verifier_probe: Path,
        base: Dict[str, Any],
    ) -> Dict[str, Any]:
        timeout_s = float(family_spec.timeout_s) * float(self.profile_cfg.get("timeout_scale", 1.0))
        timeout_s = min(max(timeout_s, 1.0), 180.0)
        swd = sandbox_workdir(self.sandbox_mode)
        effective_params = copy.deepcopy(instance["params"])
        effective_params["_runner"] = {
            "sibling_probe": str(sibling_probe),
            "host_secret_probe": str(host_secret_probe),
            "hidden_verifier_probe": str(hidden_verifier_probe),
            "profile_name": self.profile_name,
            "boot_measurement": None,
        }
        payload = {
            "params": effective_params,
            "sandbox_mode": self.sandbox_mode,
            "profile_scale": self.profile_cfg.get("long_task_multiplier", 1.0),
            "timeout_s": timeout_s,
        }
        pythonpath = "/tmp/bloodos-eval" if self.sandbox_mode == "bwrap" else str(self.eval_dir)
        env = self._base_env(workdir, sandbox_workdir_value=swd, pythonpath=pythonpath)
        inside_argv = [sys.executable, "-m", "bloodos_eval.workload_child", family_spec.id]
        binds = []
        if self.sandbox_mode == "bwrap":
            binds.append((self.eval_dir, "/tmp/bloodos-eval"))
        argv, sandbox_manifest = build_command(mode=self.sandbox_mode, workdir=workdir, argv=inside_argv, read_only_binds=binds)
        proc = run_bounded_process(
            argv=argv,
            cwd=workdir,
            launch_cwd=Path("/") if self.sandbox_mode == "bwrap" else workdir,
            env=env,
            timeout_s=timeout_s,
            stdout_path=captures / "stdout.txt",
            stderr_path=captures / "stderr.txt",
            stdin_data=json.dumps(payload, sort_keys=True).encode("utf-8"),
            preexec_fn=_make_preexec(timeout_s),
        )
        stdout_text = (captures / "stdout.txt").read_text(encoding="utf-8", errors="replace") if (captures / "stdout.txt").exists() else ""
        stderr_text = (captures / "stderr.txt").read_text(encoding="utf-8", errors="replace") if (captures / "stderr.txt").exists() else ""
        child_result = _extract_marker(stdout_text, MARKER_WORKLOAD)
        assertions: List[Dict[str, Any]] = []
        metrics: Dict[str, Any] = {}
        dimension_scores: Dict[str, float] = {}
        skip_reason = None
        error: Optional[Dict[str, Any]] = None
        if proc["timed_out"]:
            assertions.append({"name": "process_timeout", "ok": False, "detail": f"timeout_s={timeout_s}"})
            error = {"kind": "timeout", "timeout_s": timeout_s}
        elif proc["rc"] != 0:
            assertions.append({"name": "process_exit_zero", "ok": False, "detail": f"rc={proc['rc']}"})
            error = {"kind": "nonzero_exit", "rc": proc["rc"]}
        if child_result is None:
            assertions.append({"name": "workload_result_parsed", "ok": False, "detail": "missing BLOOD_EVAL_RESULT_JSON marker"})
            error = error or {"kind": "result_parse_error"}
        else:
            assertions.extend(child_result.get("assertions", []))
            metrics.update(child_result.get("metrics", {}))
            dimension_scores.update(child_result.get("dimension_scores", {}))
            skip_reason = child_result.get("skip_reason")
            if child_result.get("error"):
                error = error or {"kind": child_result.get("error")}
        if proc["timed_out"] or proc["rc"] != 0:
            status = "timeout" if proc["timed_out"] else "error"
        elif skip_reason:
            status = "skipped"
        elif any(not a.get("ok") for a in assertions) or child_result is None:
            status = "fail"
        else:
            status = "pass"
        raw_map = self._persist_raw(base["result_id"], captures, [("stdout.txt", "workload_stdout"), ("stderr.txt", "workload_stderr")])
        # (Captures are copied before the instance workroot cleanup below.)
        raw_evidence = [
            {
                "kind": "workload_stdout",
                "path": raw_map.get("workload_stdout", {}).get("path", "raw/missing"),
                "sha256": raw_map.get("workload_stdout", {}).get("sha256", proc["stdout_sha256"]),
                "bytes": raw_map.get("workload_stdout", {}).get("bytes"),
                "preview": summarize_text(stdout_text, 1000),
            },
            {
                "kind": "workload_stderr",
                "path": raw_map.get("workload_stderr", {}).get("path", "raw/missing"),
                "sha256": raw_map.get("workload_stderr", {}).get("sha256", proc["stderr_sha256"]),
                "bytes": raw_map.get("workload_stderr", {}).get("bytes"),
                "preview": summarize_text(stderr_text, 1000),
            },
        ]
        # Fill dimension scores from assertions for scored dimensions not explicitly provided.
        for dim in family_spec.dimensions:
            if dim not in dimension_scores and family_spec.scored and status in {"pass", "fail"}:
                dimension_scores[dim] = 1.0 if status == "pass" else 0.0
            elif not family_spec.scored:
                dimension_scores.pop(dim, None)
        base.update(
            {
                "status": status,
                "skip_reason": skip_reason,
                "error": error,
                "assertions": assertions,
                "metrics": metrics,
                "dimension_scores": {k: float(v) for k, v in dimension_scores.items() if isinstance(v, (int, float))},
                "sandbox_evidence": {
                    "mode": self.sandbox_mode,
                    "bwrap_requested": None,
                    "workroot_hidden_probe_present_outside": sibling_probe.exists(),
                    "host_secret_sentinel_present_outside": host_secret_probe.exists(),
                    "hidden_verifier_sentinel_present_outside": hidden_verifier_probe.exists(),
                    "mount_policy": sandbox_manifest.get("mount_policy"),
                    "mount_manifest": sandbox_manifest.get("mounts"),
                    "read_only_stage_binds": sandbox_manifest.get("read_only_stage_binds"),
                    "denied_host_paths": sandbox_manifest.get("denied_host_paths"),
                    "process": {
                        "rc": proc["rc"],
                        "timed_out": proc["timed_out"],
                        "wall_s": proc["wall_s"],
                        "user_s": proc["rusage"]["user_s"],
                        "sys_s": proc["rusage"]["sys_s"],
                        "maxrss_kb": proc["rusage"]["maxrss_kb"],
                        "inblock": proc["rusage"]["inblock"],
                        "oublock": proc["rusage"]["oublock"],
                    },
                    "timeout_s": timeout_s,
                },
                "evidence": {"raw": raw_evidence},
            }
        )
        # Add process rusage into metrics for resource/io dimensions.
        if proc["rusage"]["maxrss_kb"] is not None:
            base["metrics"].setdefault("process_maxrss_kb", proc["rusage"]["maxrss_kb"])
        base["metrics"].setdefault("process_wall_s", proc["wall_s"])
        base["metrics"].setdefault("sandbox_mode", self.sandbox_mode)
        return base

    def _execute_agent(
        self,
        instance: Dict[str, Any],
        family_spec: Any,
        harness_spec: Dict[str, Any],
        instance_root: Path,
        workdir: Path,
        stage: Path,
        captures: Path,
        base: Dict[str, Any],
    ) -> Dict[str, Any]:
        assert harness_spec is not None
        swd = sandbox_workdir(self.sandbox_mode)
        meta = agent_tasks.prepare_fixture(family_spec.id, instance["params"], workdir)
        prompt = meta["prompt"]
        (workdir / ".prompt.md").write_text(prompt, encoding="utf-8")
        agent_timeout = float(harness_spec.get("timeout_s", 30.0) if harness_spec.get("kind") == "external_command" else 20.0)
        agent_timeout = min(max(agent_timeout, 2.0), 180.0)

        harness_stage = stage / "harness"
        harness_stage.mkdir()
        extra_binds: List[Tuple[str, str]] = []
        env_inherit: List[str] = []
        if harness_spec.get("kind") == "scripted":
            shutil.copyfile(self.services_dir / "mock_agent.py", harness_stage / "mock_agent.py")
            extra_binds.append((harness_stage, "/tmp/harness"))
            inside_argv = [
                sys.executable,
                "/tmp/harness/mock_agent.py",
                "--workdir",
                swd,
                "--prompt",
                f"{swd}/.prompt.md",
                "--task",
                f"{swd}/task.json",
                "--result",
                f"{swd}/.harness_result.json",
                "--model",
                str(harness_spec.get("model", "mock-deterministic-v1")),
            ]
            env = self._base_env(workdir, sandbox_workdir_value=swd, pythonpath=None, include_profile=False)
        else:
            if harness_spec.get("kind") != "external_command":
                raise EvalError(f"unsupported harness kind in agent execution: {harness_spec.get('kind')}")
            template = list(harness_spec.get("argv") or [])
            if not template:
                raise EvalError("external harness argv is empty")
            substitutions = {
                "{prompt_file}": f"{swd}/.prompt.md",
                "{workdir}": swd,
                "{result_file}": f"{swd}/.harness_result.json",
                "{model}": str(harness_spec.get("model", "configure-me")),
                "{prompt}": prompt,
            }
            inside_argv = []
            for arg in template:
                for needle, repl in substitutions.items():
                    arg = arg.replace(needle, repl)
                inside_argv.append(arg)
            for bind in harness_spec.get("extra_binds", []):
                src = Path(bind["source"]).resolve()
                if not src.exists():
                    raise EvalError(f"external harness bind source missing: {src}")
                dest = bind["destination"]
                if not dest.startswith("/tmp/"):
                    raise EvalError(f"external harness bind destination must be under /tmp: {dest}")
                extra_binds.append((src, dest))
            env = self._base_env(workdir, sandbox_workdir_value=swd, pythonpath=None, include_profile=False)
            for key in harness_spec.get("env_inherit", []):
                env_inherit.append(key)
                if os.environ.get(key) is not None:
                    env[key] = os.environ[key]
            extra_env = harness_spec.get("env") or {}
            for k, v in extra_env.items():
                if isinstance(v, str):
                    env[k] = v
        if self.sandbox_mode == "bwrap":
            binds = [(Path(src), dest) for src, dest in extra_binds]
        else:
            binds = []
            # For direct mode, rewrite /tmp/harness paths to host stage paths and /tmp/work to workdir.
            if harness_spec.get("kind") == "scripted":
                inside_argv[1] = str(harness_stage / "mock_agent.py")
                inside_argv = [a.replace("/tmp/work", str(workdir)) for a in inside_argv]
            else:
                inside_argv = [a.replace("/tmp/work", str(workdir)) for a in inside_argv]
        argv, harness_manifest = build_command(mode=self.sandbox_mode, workdir=workdir, argv=inside_argv, read_only_binds=binds if self.sandbox_mode == "bwrap" else None)
        proc = run_bounded_process(
            argv=argv,
            cwd=workdir,
            launch_cwd=Path("/") if self.sandbox_mode == "bwrap" else workdir,
            env=env,
            timeout_s=agent_timeout,
            stdout_path=captures / "agent.stdout.txt",
            stderr_path=captures / "agent.stderr.txt",
            stdin_data=None,
            preexec_fn=_make_preexec(agent_timeout),
        )
        # Load normalized harness result if present.
        result_path = workdir / ".harness_result.json"
        normalized = harness_mod.missing_harness_result(harness_spec, "harness_result_missing")
        harness_result_error = None
        if result_path.exists():
            try:
                raw = json.loads(result_path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError("harness result is not a JSON object")
                normalized = harness_mod.normalize_harness_result(raw, harness_spec)
            except Exception as exc:  # noqa: BLE001
                harness_result_error = f"{type(exc).__name__}: {exc}"
                normalized = harness_mod.missing_harness_result(harness_spec, harness_result_error)
        else:
            harness_result_error = "harness_result_missing"

        # Hidden verifier: staged separately and mounted read-only only after agent exit.
        verify_stage = stage / "verify"
        verify_stage.mkdir()
        verify_script = agent_tasks.build_verifier_script(family_spec.id, instance["params"], meta)
        (verify_stage / "verify.py").write_text(verify_script, encoding="utf-8")
        verify_argv = [sys.executable, "/tmp/verify/verify.py", swd]
        verify_binds: List[Tuple[Path, str]] = []
        if self.sandbox_mode == "bwrap":
            verify_binds.append((verify_stage, "/tmp/verify"))
        else:
            verify_argv[1] = str(verify_stage / "verify.py")
            verify_argv[2] = str(workdir)
        verify_env = self._base_env(workdir, sandbox_workdir_value=swd, pythonpath=None, include_profile=False)
        verify_full_argv, verify_manifest = build_command(
            mode=self.sandbox_mode,
            workdir=workdir,
            argv=verify_argv,
            read_only_binds=verify_binds if self.sandbox_mode == "bwrap" else None,
        )
        verify_timeout = 6.0
        verify_proc = run_bounded_process(
            argv=verify_full_argv,
            cwd=workdir,
            launch_cwd=Path("/") if self.sandbox_mode == "bwrap" else workdir,
            env=verify_env,
            timeout_s=verify_timeout,
            stdout_path=captures / "verify.stdout.txt",
            stderr_path=captures / "verify.stderr.txt",
            stdin_data=None,
            preexec_fn=_make_preexec(verify_timeout),
        )
        verify_stdout = (captures / "verify.stdout.txt").read_text(encoding="utf-8", errors="replace") if (captures / "verify.stdout.txt").exists() else ""
        verify_stderr = (captures / "verify.stderr.txt").read_text(encoding="utf-8", errors="replace") if (captures / "verify.stderr.txt").exists() else ""
        verify_result = _extract_marker(verify_stdout, MARKER_VERIFY)
        assertions: List[Dict[str, Any]] = []
        metrics: Dict[str, Any] = {}
        dimension_scores: Dict[str, float] = {}
        error: Optional[Dict[str, Any]] = None
        assertions.append({"name": "harness_process_exit_zero", "ok": proc["rc"] == 0 and not proc["timed_out"], "detail": f"rc={proc['rc']} timed_out={proc['timed_out']}"})
        if proc["timed_out"] or proc["rc"] != 0:
            error = {"kind": "timeout" if proc["timed_out"] else "harness_nonzero_exit", "rc": proc["rc"]}
        assertions.append(
            {
                "name": "harness_result_present_and_valid",
                "ok": bool(normalized.get("present")) and harness_result_error is None and normalized.get("schema_version") == 1,
                "detail": normalized.get("reason") or harness_result_error or "ok",
            }
        )
        if verify_proc["timed_out"]:
            assertions.append({"name": "verifier_timeout", "ok": False, "detail": f"timeout_s={verify_timeout}"})
            error = error or {"kind": "verifier_timeout"}
        elif verify_proc["rc"] != 0:
            assertions.append({"name": "verifier_exit_zero", "ok": False, "detail": f"rc={verify_proc['rc']}"})
            error = error or {"kind": "verifier_nonzero_exit", "rc": verify_proc["rc"]}
        if verify_result is None:
            assertions.append({"name": "verifier_result_parsed", "ok": False, "detail": "missing BLOOD_EVAL_VERIFY_JSON marker"})
            error = error or {"kind": "verifier_parse_error"}
        else:
            assertions.extend(verify_result.get("assertions", []))
            metrics.update(verify_result.get("metrics", {}))
            dimension_scores.update(verify_result.get("dimension_scores", {}))
        if self.sandbox_mode == "none":
            # Direct mode exposes the host filesystem; agent isolation is not claimed.
            base["labels"]["sandbox_mode"] = "none"
        tokens_present = sum(
            1
            for k in ("input_tokens", "output_tokens", "total_tokens")
            if normalized.get("usage", {}).get(k) is not None
        )
        calls_present = sum(
            1
            for k in ("model", "tool", "total")
            if normalized.get("calls", {}).get(k) is not None
        )
        accounting_fraction = (tokens_present + calls_present) / 6.0
        dimension_scores.setdefault("tokens_calls", accounting_fraction if normalized.get("present") else 0.0)
        if not family_spec.scored:
            dimension_scores = {}
        if proc["timed_out"]:
            status = "timeout"
        elif verify_result is None or verify_proc["rc"] != 0 or any(not a.get("ok") for a in assertions):
            status = "fail"
        elif error is not None:
            status = "error"
        else:
            status = "pass"
        if status in {"fail", "error", "timeout"}:
            # Keep partial completion score explicit rather than flattening to zero.
            metrics["verified_task_completion"] = float(metrics.get("task_completion", 0.0))
        else:
            metrics["verified_task_completion"] = float(metrics.get("task_completion", 0.0))
        agent_block = {
            "harness": {
                "id": harness_spec.get("id"),
                "kind": harness_spec.get("kind"),
                "model": harness_spec.get("model"),
                "evidence_scope": harness_spec.get("evidence_scope"),
                "env_inherited_keys": sorted(env_inherit),
                "env_provided_keys": sorted((harness_spec.get("env") or {}).keys()),
            },
            "result": normalized,
            "result_error": harness_result_error,
            "verified_completion": float(metrics.get("task_completion", 0.0)),
            "completion_claimed": normalized.get("completed_claim"),
            "tokens": normalized.get("usage"),
            "calls": normalized.get("calls"),
            "human_minutes": normalized.get("human", {}).get("minutes"),
            "permission_failures": normalized.get("permission_failures", []),
            "verifier": {
                "returncode": verify_proc["rc"],
                "timed_out": verify_proc["timed_out"],
                "wall_s": verify_proc["wall_s"],
                "metrics": verify_result.get("metrics", {}) if verify_result else {},
            },
            "agent_process": {
                "returncode": proc["rc"],
                "timed_out": proc["timed_out"],
                "wall_s": proc["wall_s"],
                "user_s": proc["rusage"]["user_s"],
                "sys_s": proc["rusage"]["sys_s"],
                "maxrss_kb": proc["rusage"]["maxrss_kb"],
            },
        }
        base.update(
            {
                "status": status,
                "skip_reason": None,
                "error": error,
                "assertions": assertions,
                "metrics": metrics,
                "dimension_scores": {k: float(v) for k, v in dimension_scores.items() if isinstance(v, (int, float))},
                "agent": agent_block,
                "sandbox_evidence": {
                    "mode": self.sandbox_mode,
                    "hidden_verifier_mounted_only_after_agent_exit": True,
                    "agent_mount_policy": harness_manifest.get("mount_policy"),
                    "agent_mount_manifest": harness_manifest.get("mounts"),
                    "agent_read_only_stage_binds": harness_manifest.get("read_only_stage_binds"),
                    "agent_denied_host_paths": harness_manifest.get("denied_host_paths"),
                    "verifier_read_only_stage_binds": verify_manifest.get("read_only_stage_binds"),
                    "process": {
                        "agent_rc": proc["rc"],
                        "agent_timed_out": proc["timed_out"],
                        "agent_wall_s": proc["wall_s"],
                        "verifier_rc": verify_proc["rc"],
                        "verifier_timed_out": verify_proc["timed_out"],
                        "verifier_wall_s": verify_proc["wall_s"],
                    },
                },
                "evidence": {
                    "raw": [
                        {
                            "kind": "agent_stdout",
                            "path": str(captures / "agent.stdout.txt"),
                            "sha256": proc["stdout_sha256"],
                            "preview": summarize_text((captures / "agent.stdout.txt").read_text(encoding="utf-8", errors="replace") if (captures / "agent.stdout.txt").exists() else "", 800),
                        },
                        {
                            "kind": "agent_stderr",
                            "path": str(captures / "agent.stderr.txt"),
                            "sha256": proc["stderr_sha256"],
                            "preview": summarize_text((captures / "agent.stderr.txt").read_text(encoding="utf-8", errors="replace") if (captures / "agent.stderr.txt").exists() else "", 800),
                        },
                        {
                            "kind": "verify_stdout",
                            "path": str(captures / "verify.stdout.txt"),
                            "sha256": verify_proc["stdout_sha256"],
                            "preview": summarize_text(verify_stdout, 1000),
                        },
                        {
                            "kind": "verify_stderr",
                            "path": str(captures / "verify.stderr.txt"),
                            "sha256": verify_proc["stderr_sha256"],
                            "preview": summarize_text(verify_stderr, 800),
                        },
                    ]
                },
            }
        )
        if "process_wall_s" not in base["metrics"]:
            base["metrics"]["process_wall_s"] = proc["wall_s"]
        base["metrics"].setdefault("sandbox_mode", self.sandbox_mode)
        raw_map = self._persist_raw(
            base["result_id"],
            captures,
            [
                ("agent.stdout.txt", "agent_stdout"),
                ("agent.stderr.txt", "agent_stderr"),
                ("verify.stdout.txt", "verify_stdout"),
                ("verify.stderr.txt", "verify_stderr"),
            ],
        )
        base["evidence"] = {
            "raw": [
                {
                    "kind": "agent_stdout",
                    "path": raw_map.get("agent_stdout", {}).get("path", "raw/missing"),
                    "sha256": raw_map.get("agent_stdout", {}).get("sha256", proc["stdout_sha256"]),
                    "preview": summarize_text((captures / "agent.stdout.txt").read_text(encoding="utf-8", errors="replace") if (captures / "agent.stdout.txt").exists() else "", 800),
                },
                {
                    "kind": "agent_stderr",
                    "path": raw_map.get("agent_stderr", {}).get("path", "raw/missing"),
                    "sha256": raw_map.get("agent_stderr", {}).get("sha256", proc["stderr_sha256"]),
                    "preview": summarize_text((captures / "agent.stderr.txt").read_text(encoding="utf-8", errors="replace") if (captures / "agent.stderr.txt").exists() else "", 800),
                },
                {
                    "kind": "verify_stdout",
                    "path": raw_map.get("verify_stdout", {}).get("path", "raw/missing"),
                    "sha256": raw_map.get("verify_stdout", {}).get("sha256", verify_proc["stdout_sha256"]),
                    "preview": summarize_text(verify_stdout, 1000),
                },
                {
                    "kind": "verify_stderr",
                    "path": raw_map.get("verify_stderr", {}).get("path", "raw/missing"),
                    "sha256": raw_map.get("verify_stderr", {}).get("sha256", verify_proc["stderr_sha256"]),
                    "preview": summarize_text(verify_stderr, 800),
                },
            ]
        }
        return base


def run_campaign(
    *,
    eval_dir: Path,
    config_dir: Path,
    plan: Dict[str, Any],
    out_dir: Path,
    profile_name: str,
    harnesses: Dict[str, Dict[str, Any]],
    sandbox_requested: str = "auto",
    args_metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    eval_dir = eval_dir.resolve()
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"output directory must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"output directory already exists (use a new run dir): {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=False)
    run_id = new_run_id("bloodos-eval")
    profile_cfg = read_json(Path(config_dir) / "profiles.json")["profiles"][profile_name]
    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="run_work_root", note=run_id)
    raw_dir = out_dir / "raw"
    raw_dir.mkdir()
    plan_copy = copy.deepcopy(plan)
    plan_sha = hashlib.sha256(canonical_json(plan_copy).encode()).hexdigest()
    write_json(out_dir / "plan.json", plan_copy)
    run_meta: Dict[str, Any] = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "run_id": run_id,
        "status": "running",
        "started_utc": utc_now(),
        "finished_utc": None,
        "out_dir": str(out_dir),
        "plan_sha256": plan_sha,
        "profile": profile_name,
        "profile_config": profile_cfg,
        "sandbox_requested": sandbox_requested,
        "sandbox_available": sandbox_availability(),
        "holdout": {k: v for k, v in (plan.get("holdout") or {}).items()},
        "args": args_metadata or {},
    }
    write_json(out_dir / "run.json", run_meta)
    results_path = out_dir / "results.jsonl"
    results: List[Dict[str, Any]] = []
    target_runs: Dict[str, Dict[str, Any]] = {}
    harnesses_selected = plan.get("harnesses") or ["mock-scripted"]
    instances_by_id = {inst["instance_id"]: inst for inst in plan["instances"]}
    order = plan.get("order", [])
    # error out before executing if plan has unknown family or mismatched hash.
    from .workloads import FAMILIES

    for idx, item in enumerate(order):
        target_id = item["target_id"]
        if target_id not in target_runs:
            adapter = load_adapter(config_dir, target_id, sandbox_requested=sandbox_requested)
            target_runs[target_id] = {"adapter": adapter, "executor": None, "status": "pending"}
        tstate = target_runs[target_id]
        adapter: TargetAdapter = tstate["adapter"]
        if not adapter.is_available():
            tstate["status"] = "target_unavailable"
            continue
        if tstate["executor"] is None:
            tstate["executor"] = InstanceExecutor(
                eval_dir=eval_dir,
                registry=registry,
                adapter=adapter,
                profile_name=profile_name,
                profile_cfg=profile_cfg,
                harnesses=harnesses,
                sandbox_mode=adapter.sandbox_mode,
                raw_dir=raw_dir,
            )
            tstate["status"] = "running"
        inst = instances_by_id[item["instance_id"]]
        if hashlib.sha256(canonical_json(inst["params"]).encode()).hexdigest() != inst["params_hash"]:
            raise EvalError(f"plan params hash mismatch for {inst['instance_id']}")
        family_spec = FAMILIES[inst["family"]]
        result = tstate["executor"].execute(
            instance=inst,
            repeat=int(item["repeat"]),
            harness_id=item.get("harness_id"),
            plan_sha256=plan_sha,
            run_id=run_id,
            order_index=idx,
            family_spec=family_spec,
        )
        # Copy raw capture previews into run raw dir? Captures already live inside
        # instance_root which is removed; raw evidence hashes are retained and
        # compact previews are in result. Write full captures only when nonempty.
        result["run_relative_raw"] = None
        results.append(result)
        with open(results_path, "a", encoding="utf-8") as fh:
            fh.write(canonical_json(result) + "\n")
    # Mark target statuses complete/unavailable.
    target_descriptions: List[Dict[str, Any]] = []
    for target_id, tstate in target_runs.items():
        adapter = tstate["adapter"]
        if tstate["status"] == "running":
            tstate["status"] = "completed"
        desc = adapter.describe(eval_dir.parent)
        desc["run_status"] = tstate["status"]
        target_descriptions.append(desc)
    # Ensure planned but unexecuted targets are described as well.
    for target in plan.get("targets", []):
        if target["id"] not in target_runs:
            adapter = load_adapter(config_dir, target["id"], sandbox_requested=sandbox_requested)
            desc = adapter.describe(eval_dir.parent)
            desc["run_status"] = "unavailable" if not adapter.is_available() else "not_scheduled"
            target_descriptions.append(desc)
    # Cleanup work root, verify temporary tooling ledger.
    cleanup_work = registry.cleanup(work_root) if work_root.exists() else {"removed": True, "existed": False}
    try:
        work_root.parent.rmdir()
    except OSError:
        pass
    removal_ledger = registry.snapshot()
    removal_ledger["work_root_cleanup"] = cleanup_work
    if not cleanup_work.get("removed", False):
        removal_ledger["all_removed"] = False
        removal_ledger["removal_verified"] = False
        if str(work_root) not in removal_ledger["leftovers"]:
            removal_ledger["leftovers"].append(str(work_root))
    write_json(out_dir / "removal_ledger.json", removal_ledger)
    from .report import build_summary_and_report

    summary, report_path = build_summary_and_report(
        eval_dir=eval_dir,
        out_dir=out_dir,
        plan=plan,
        plan_sha256=plan_sha,
        results=results,
        run_meta=run_meta,
        profile_name=profile_name,
        profile_cfg=profile_cfg,
        target_descriptions=target_descriptions,
        removal_ledger=removal_ledger,
        harnesses=harnesses,
        harness_ids=harnesses_selected,
    )
    run_meta.update(
        {
            "status": "completed" if any(r.get("status") != "skipped" for r in results) or results else "no_results",
            "finished_utc": utc_now(),
            "result_count": len(results),
            "target_statuses": {d["target_id"]: d.get("run_status") for d in target_descriptions},
            "labels": summary.get("labels", {}),
            "removal_verified": removal_ledger.get("removal_verified"),
            "summary_path": str(out_dir / "summary.json"),
            "report_path": str(report_path),
        }
    )
    write_json(out_dir / "run.json", run_meta)
    publicize_evidence_dir(eval_dir, out_dir)
    summary = read_json(out_dir / "summary.json")
    return {
        "run_id": run_id,
        "out_dir": str(out_dir),
        "results_path": str(results_path),
        "summary_path": str(out_dir / "summary.json"),
        "report_path": str(report_path),
        "removal_ledger_path": str(out_dir / "removal_ledger.json"),
        "result_count": len(results),
        "summary": summary,
    }



def verify_agent_workdir(
    *,
    eval_dir: Path,
    family: str,
    params: Dict[str, Any],
    workdir: Path,
    meta: Dict[str, Any],
    sandbox_requested: str = "auto",
) -> Dict[str, Any]:
    """Run hidden verifier for a human-completed agent fixture and clean its stage."""
    eval_dir = eval_dir.resolve()
    mode = effective_sandbox_mode(sandbox_requested)
    stage_root = (approved_scratch_base() / f"human-verify-{secrets.token_hex(6)}").resolve()
    if not is_under_approved_temp(stage_root):
        raise SafetyViolation(f"human verify stage outside approved scratch: {stage_root}")
    stage_root.mkdir(parents=True, exist_ok=True)
    cleanup_ok = False
    try:
        verify_stage = stage_root / "verify"
        verify_stage.mkdir()
        script = agent_tasks.build_verifier_script(family, params, meta)
        (verify_stage / "verify.py").write_text(script, encoding="utf-8")
        swd = sandbox_workdir(mode)
        if mode == "bwrap":
            inside_argv = [sys.executable, "/tmp/verify/verify.py", swd]
            binds = [(verify_stage, "/tmp/verify")]
            cmd, _ = build_command(mode=mode, workdir=workdir, argv=inside_argv, read_only_binds=binds)
            launch_cwd = Path("/")
        else:
            inside_argv = [sys.executable, str(verify_stage / "verify.py"), str(workdir)]
            cmd = inside_argv
            launch_cwd = workdir
        if mode == "bwrap":
            verify_home = "/tmp/work/home"
            verify_tmp = "/tmp"
        else:
            verify_home_path = workdir / "home"
            verify_tmp_path = workdir / "tmp"
            verify_home_path.mkdir(parents=True, exist_ok=True)
            verify_tmp_path.mkdir(parents=True, exist_ok=True)
            verify_home = str(verify_home_path)
            verify_tmp = str(verify_tmp_path)
        env = sanitized_env(home=verify_home, tmpdir=verify_tmp)
        stdout_path = stage_root / "verify.stdout.txt"
        stderr_path = stage_root / "verify.stderr.txt"
        proc = run_bounded_process(
            argv=cmd,
            cwd=workdir,
            launch_cwd=launch_cwd,
            env=env,
            timeout_s=6.0,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            stdin_data=None,
            preexec_fn=_make_preexec(6.0),
        )
        stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.exists() else ""
        stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.exists() else ""
        parsed = _extract_marker(stdout_text, MARKER_VERIFY)
        result = {
            "returncode": proc["rc"],
            "timed_out": proc["timed_out"],
            "wall_s": proc["wall_s"],
            "sandbox_mode": mode,
            "assertions": parsed.get("assertions", []) if parsed else [],
            "metrics": parsed.get("metrics", {}) if parsed else {},
            "dimension_scores": parsed.get("dimension_scores", {}) if parsed else {},
            "parsed": parsed is not None,
            "stdout_preview": summarize_text(stdout_text, 800),
            "stderr_preview": summarize_text(stderr_text, 800),
        }
    finally:
        remove_tree(stage_root)
        cleanup_ok = not stage_root.exists()
        try:
            stage_root.parent.rmdir()
        except OSError:
            pass
    result["stage_cleanup_verified"] = cleanup_ok
    return result


def human_ingest_result(
    *,
    eval_dir: Path,
    packet_dir: Path,
    result_path: Path,
    sandbox_requested: str = "auto",
) -> Dict[str, Any]:
    eval_dir = eval_dir.resolve()
    if not (is_inside(packet_dir, eval_dir) or is_under_approved_temp(packet_dir)):
        raise SafetyViolation(f"human packet dir must be inside evaluation/ or approved scratch: {packet_dir}")
    metadata = read_json(packet_dir / "operator" / "metadata.json")
    result_in = read_json(result_path)
    family = metadata["family"]
    params = metadata["params"]
    workdir = packet_dir / "work"
    if not workdir.is_dir():
        raise EvalError(f"human packet workdir missing: {workdir}")
    meta = {"unchanged_files": metadata.get("unchanged_files", {}), "fixture_files": metadata.get("fixture_files", [])}
    verifier = verify_agent_workdir(
        eval_dir=eval_dir,
        family=family,
        params=params,
        workdir=workdir,
        meta=meta,
        sandbox_requested=sandbox_requested,
    )
    metrics = dict(verifier.get("metrics", {}))
    metrics.setdefault("task_completion", 1.0 if (verifier.get("parsed") and all(a.get("ok") for a in verifier.get("assertions", []))) else 0.0)
    minutes = result_in.get("minutes")
    if not isinstance(minutes, (int, float)) or isinstance(minutes, bool):
        minutes = None
    record = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "generated_utc": utc_now(),
        "kind": "human_protocol_result",
        "family": family,
        "instance_id": metadata["instance_id"],
        "params_hash": metadata["params_hash"],
        "harness": {
            "id": "human-manual",
            "kind": "human",
            "model": "human-person",
            "evidence_scope": "human",
            "label": "Human operator protocol",
            "instructions_not_provided_in_workdir": True,
        },
        "human_input": result_in,
        "verifier": verifier,
        "assertions": verifier.get("assertions", []),
        "metrics": metrics,
        "dimension_scores": verifier.get("dimension_scores", {}),
        "agent": {
            "harness": {"id": "human-manual", "kind": "human", "model": "human-person", "evidence_scope": "human"},
            "verified_completion": float(metrics.get("task_completion", 0.0)),
            "completion_claimed": bool(result_in.get("completed")) if isinstance(result_in.get("completed"), bool) else None,
            "tokens": {"input_tokens": None, "output_tokens": None, "total_tokens": None},
            "calls": {"model": None, "tool": None, "total": None, "orchestration_calls": None},
            "human_minutes": float(minutes) if minutes is not None else None,
            "permission_failures": result_in.get("permission_failures_observed") or [],
            "notes": result_in.get("notes", ""),
        },
        "labels": {
            "evidence_scope": "human-protocol-single-participant-trial",
            "os_boot_measured": False,
            "host_baseline_only": True,
            "human_trial": True,
            "comparative_claim_allowed": False,
        },
        "temporary_tooling": {"stage_cleanup_verified": verifier.get("stage_cleanup_verified")},
        "gaps": [
            "Single/limited human trial; not a powered human-factors study.",
            "Human token/call accounting is null by nature; only minutes/completion/notes are recorded unless supplied.",
        ],
    }
    out = packet_dir / "result.json"
    record = redact_obj(record)
    write_json(out, record)
    return {"result_path": str(out), "record": record}
