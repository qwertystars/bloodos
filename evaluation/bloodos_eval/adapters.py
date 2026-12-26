"""Target adapters.

A target is a machine on which workloads run. The initial runnable target is
`host-local`, which executes host processes and is explicitly labelled as a
host-process baseline, not a booted BloodOS/T3OS/Ubuntu OS image. OS-image
targets are declared as deferred contracts so the framework's plan, result,
comparison and labelling rules are in place before an image architecture is
selected; they cannot be promised as measured until a VM/remote adapter is wired.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .hostinfo import host_fingerprint
from .sandbox import effective_sandbox_mode, sandbox_availability
from .util import EvalError, read_json


@dataclass
class TargetAdapter:
    target_id: str
    spec: Dict[str, Any]
    sandbox_mode: str
    sandbox_info: Dict[str, Any]

    @property
    def kind(self) -> str:
        return self.spec.get("kind", "deferred")

    @property
    def label(self) -> str:
        return self.spec.get("label", self.target_id)

    @property
    def evidence_scope(self) -> str:
        return self.spec.get("evidence_scope", "unavailable")

    def is_available(self) -> bool:
        return self.kind == "local"

    def unavailable_reason(self) -> Optional[str]:
        if self.is_available():
            return None
        return self.spec.get(
            "unavailable_reason",
            "No executable adapter is implemented for this target; configure a VM/SSH adapter before treating it as measured.",
        )

    def capabilities(self) -> Dict[str, Any]:
        if not self.is_available():
            caps = {k: False for k in CAPABILITY_KEYS}
            caps["workload_execution"] = False
            caps["unavailable_reason"] = self.unavailable_reason()
            return caps
        caps = {
            "workload_execution": True,
            "shell": True,
            "hardware_measurement": True,
            "boot_measurement": bool(self.spec.get("knobs", {}).get("boot_measurement", False)),
            "reboot_control": False,
            "os_image_boot": False,
            "target_os_kernel": False,
            "sandbox_isolation": self.sandbox_mode == "bwrap" and bool(self.sandbox_info.get("usable")),
            "network_isolation": self.sandbox_mode == "bwrap",
            "agent_harness_execution": True,
            "human_protocol": True,
        }
        return caps

    def describe(self, repo_root: Optional[Path] = None) -> Dict[str, Any]:
        is_local = self.kind == "local"
        fp = host_fingerprint(repo_root) if is_local else None
        return {
            "target_id": self.target_id,
            "kind": self.kind,
            "label": self.label,
            "description": self.spec.get("description"),
            "evidence_scope": self.evidence_scope,
            "is_available": self.is_available(),
            "unavailable_reason": self.unavailable_reason(),
            "os_boot_measured": bool(self.spec.get("knobs", {}).get("boot_measurement", False)),
            "target_os_evidence": False if self.kind == "local" else self.kind == "vm",
            "sandbox_mode": self.sandbox_mode,
            "sandbox": self.sandbox_info,
            "capabilities": self.capabilities(),
            "host_fingerprint": fp,
            "labels": {
                "evidence_scope": self.evidence_scope,
                "physical_scope": "current_host_process" if self.kind == "local" else "target_environment",
                "comparative_claim_allowed": False,
                "note": self.spec.get("claim_note", ""),
            },
        }


CAPABILITY_KEYS = [
    "workload_execution",
    "shell",
    "hardware_measurement",
    "boot_measurement",
    "reboot_control",
    "os_image_boot",
    "target_os_kernel",
    "sandbox_isolation",
    "network_isolation",
    "agent_harness_execution",
    "human_protocol",
]


def load_target_specs(config_dir: Path | str) -> Dict[str, Dict[str, Any]]:
    path = Path(config_dir) / "targets.json"
    data = read_json(path)
    targets = data.get("targets", {})
    if not isinstance(targets, dict) or "host-local" not in targets:
        raise EvalError(f"targets config invalid or missing host-local: {path}")
    return targets


def load_adapter(
    config_dir: Path | str,
    target_id: str = "host-local",
    *,
    sandbox_requested: str = "auto",
) -> TargetAdapter:
    specs = load_target_specs(config_dir)
    if target_id not in specs:
        raise EvalError(f"unknown target id {target_id!r}; known: {sorted(specs)}")
    spec = specs[target_id]
    sandbox_info = sandbox_availability()
    sandbox_mode = effective_sandbox_mode(sandbox_requested, sandbox_info)
    if spec.get("kind") != "local":
        # Deferred targets do not execute processes; keep sandbox mode informational.
        sandbox_mode = "deferred"
    return TargetAdapter(
        target_id=target_id,
        spec=spec,
        sandbox_mode=sandbox_mode,
        sandbox_info=sandbox_info,
    )


def list_adapters(config_dir: Path | str, *, sandbox_requested: str = "auto") -> List[TargetAdapter]:
    specs = load_target_specs(config_dir)
    return [load_adapter(config_dir, tid, sandbox_requested=sandbox_requested) for tid in specs]
