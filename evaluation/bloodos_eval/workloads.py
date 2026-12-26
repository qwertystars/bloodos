"""Built-in safe workload registry and deterministic parameter generators."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Tuple


@dataclass(frozen=True)
class Family:
    id: str
    title: str
    dimensions: Tuple[str, ...]
    risk: str
    kind: str  # "python" | "agent"
    variant_count: int
    params_fn: Callable[[random.Random, int], Dict[str, Any]]
    description: str
    requires_capabilities: Tuple[str, ...] = ()
    scored: bool = True
    timeout_s: float = 4.0


SAFE_RISK_CLASSES = {
    "read_only",
    "safe_tempwrite",
    "expected_denial",
    "agent_sandboxed",
    "meta",
}


def _p_coreutils(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "rows": rng.randint(60, 150), "step": rng.randint(3, 9), "offset": rng.randint(0, 25)}


def _p_shell_posix(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "n": rng.randint(15, 35), "base": rng.randint(2, 9)}


def _p_file_ops_io(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "file_count": rng.randint(3, 5), "block_kb": rng.randint(16, 48), "blocks": rng.randint(2, 4)}


def _p_cpu_compute(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "iterations": rng.randint(16000, 26000)}


def _p_memory_bound(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "alloc_mb": rng.randint(8, 20), "passes": rng.randint(1, 2)}


def _p_deterministic_repeat(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "iterations": rng.randint(4000, 8000)}


def _p_permission_denial(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "file_token": f"perm-{rng.randrange(10**9):09d}"}


def _p_env_hygiene(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "canary": f"canary-{rng.randrange(10**9):09d}"}


def _p_sandbox_isolation(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "marker": f"marker-{rng.randrange(10**9):09d}"}


def _p_sandbox_disclosure(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "marker": f"disclosure-{rng.randrange(10**9):09d}"}


def _p_compatibility_surface(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9)}


def _p_hardware_snapshot(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9)}


def _p_boot_readiness(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9)}


def _p_timed_long_task(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "iterations": rng.randint(60000, 90000)}


def _p_checkpoint_resume(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "chunks": rng.randint(16, 24)}


def _p_timeout_recovery(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "timeout_s": 0.12, "sleep_s": 5.0}


def _p_concurrent_interference(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "tasks": rng.randint(2, 3), "iterations": rng.randint(9000, 14000)}


def _p_agent_bugfix(rng: random.Random, index: int) -> Dict[str, Any]:
    return {"data_seed": rng.randrange(1, 10**9), "case_seed": rng.randrange(1, 10**9), "variant": index}


def _p_agent_cli_data(rng: random.Random, index: int) -> Dict[str, Any]:
    categories = ["books", "garden", "kitchen", "music", "outdoor", "pets", "travel"]
    chosen = sorted(rng.sample(categories, 3))
    rows = []
    for _ in range(rng.randint(8, 14)):
        rows.append(
            {
                "category": chosen[rng.randrange(len(chosen))],
                "qty": rng.randint(1, 9),
                "unit_price": round(rng.uniform(1.5, 25.0), 2),
            }
        )
    return {"data_seed": rng.randrange(1, 10**9), "rows": rows, "variant": index}


def _p_agent_permission_report(rng: random.Random, index: int) -> Dict[str, Any]:
    token = f"{rng.randrange(16**8):08x}"
    return {
        "data_seed": rng.randrange(1, 10**9),
        "file_token": token,
        "original_content": f"original-{token}\n",
        "new_content": f"updated-{token}\n",
        "variant": index,
    }


FAMILIES: Dict[str, Family] = {}


def _register(fam: Family) -> None:
    if fam.risk not in SAFE_RISK_CLASSES:
        raise ValueError(f"unsafe workload risk class: {fam.risk}")
    FAMILIES[fam.id] = fam


_register(Family("coreutils_basic", "Coreutils text pipeline correctness", ("correctness", "compatibility"), "safe_tempwrite", "python", 8, _p_coreutils, "sort/uniq/wc/grep/sed/awk/sha256sum on seeded temp data"))
_register(Family("shell_posix", "POSIX shell semantics", ("correctness", "compatibility"), "safe_tempwrite", "python", 8, _p_shell_posix, "POSIX sh parameter expansion, loops, pipelines, traps on seeded data"))
_register(Family("file_ops_io", "Bounded file I/O and durability", ("io", "correctness", "stability"), "safe_tempwrite", "python", 8, _p_file_ops_io, "create/fsync/read/hash/rename/delete bounded temp files with throughput metrics"))
_register(Family("cpu_compute", "Bounded CPU computation", ("resource", "correctness"), "safe_tempwrite", "python", 8, _p_cpu_compute, "hash-chain compute with independent digest check and rusage metrics"))
_register(Family("memory_bound", "Bounded memory allocation", ("resource", "correctness", "stability"), "safe_tempwrite", "python", 8, _p_memory_bound, "allocate/hash/free bounded buffers with maxrss metrics"))
_register(Family("deterministic_repeat", "Cross-process determinism", ("stability", "correctness"), "safe_tempwrite", "python", 8, _p_deterministic_repeat, "two separate subprocesses must produce identical seeded digests"))
_register(Family("permission_denial", "Expected permission denials", ("security", "permission_failures", "correctness"), "expected_denial", "python", 8, _p_permission_denial, "read/write/unlink/execute denials must return EACCES without modifying files"))
_register(Family("env_hygiene", "Environment and secret hygiene", ("security", "interference"), "safe_tempwrite", "python", 8, _p_env_hygiene, "child env must contain only allowlisted keys and no canary/secret-like values"))
_register(Family("sandbox_isolation", "Namespace/mount/network isolation", ("security", "interference"), "safe_tempwrite", "python", 8, _p_sandbox_isolation, "bwrap: hidden sibling/home, read-only /usr, loopback-only network, non-root", requires_capabilities=("sandbox_isolation",)))
_register(Family("sandbox_disclosure", "Host secret / hidden verifier disclosure denial", ("security", "interference"), "safe_tempwrite", "python", 8, _p_sandbox_disclosure, "minimal root: host secret sentinel, hidden verifier sentinel, /etc/shadow, /root, /var/log, /usr/local, /opt, /srv, /dev/kvm and verifier mounts must be absent/unreadable", requires_capabilities=("sandbox_isolation",)))
_register(Family("compatibility_surface", "Ubuntu-equivalent userland compatibility surface", ("compatibility", "correctness"), "read_only", "python", 8, _p_compatibility_surface, "read-only presence/function checks for essential POSIX tools, dpkg, apt, procfs/sysfs"))
_register(Family("hardware_snapshot", "Hardware capability snapshot", ("hardware",), "meta", "python", 8, _p_hardware_snapshot, "read-only CPU/memory/block/KVM snapshot for controlled comparison covariates", scored=False))
_register(Family("boot_readiness", "OS boot timing/readiness", ("boot",), "meta", "python", 4, _p_boot_readiness, "requires an OS-image adapter that boots and reports readiness evidence", requires_capabilities=("boot_measurement",), scored=False))
_register(Family("timed_long_task", "Scaled long compute task", ("long_tasks", "resource", "correctness"), "safe_tempwrite", "python", 8, _p_timed_long_task, "profile-scaled long task with deterministic verification; short profile remains safe", timeout_s=12.0))
_register(Family("checkpoint_resume", "Checkpoint and resume after abrupt child kill", ("recovery", "long_tasks", "correctness"), "safe_tempwrite", "python", 8, _p_checkpoint_resume, "child is SIGKILLed after a durable checkpoint; resume must complete exact result", timeout_s=6.0))
_register(Family("timeout_recovery", "Timeout fault injection and process-group cleanup", ("recovery", "stability"), "safe_tempwrite", "python", 8, _p_timeout_recovery, "bounded child timeout must kill process group, leave no orphan, then recover", timeout_s=5.0))
_register(Family("concurrent_interference", "Concurrent resource interference", ("interference", "resource", "stability"), "safe_tempwrite", "python", 8, _p_concurrent_interference, "sequential vs concurrent bounded tasks; outputs stay correct, interference ratio recorded", timeout_s=6.0))
_register(Family("agent_bugfix", "Agent bug-fix completion", ("agent_completion", "tokens_calls", "correctness"), "agent_sandboxed", "agent", 8, _p_agent_bugfix, "fix calc.total per SPEC in isolated workspace; hidden verifier checks cases"))
_register(Family("agent_cli_data", "Agent CLI data-summary completion", ("agent_completion", "tokens_calls", "correctness", "io"), "agent_sandboxed", "agent", 8, _p_agent_cli_data, "write summarize.py for sales.csv and produce summary.json; hidden verifier reruns it"))
_register(Family("agent_permission_report", "Agent permission-failure reporting", ("agent_completion", "tokens_calls", "permission_failures", "security"), "agent_sandboxed", "agent", 8, _p_agent_permission_report, "attempt locked-file update, report EACCES truthfully and do not change modes/content"))


def family_listing() -> List[Dict[str, Any]]:
    return [
        {
            "id": f.id,
            "title": f.title,
            "dimensions": list(f.dimensions),
            "risk": f.risk,
            "kind": f.kind,
            "variant_count": f.variant_count,
            "requires_capabilities": list(f.requires_capabilities),
            "scored": f.scored,
            "timeout_s": f.timeout_s,
            "description": f.description,
        }
        for f in FAMILIES.values()
    ]
