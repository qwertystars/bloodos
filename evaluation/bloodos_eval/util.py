"""Small shared helpers: canonical JSON, hashing, and temporary-tooling accounting."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import secrets
import shutil
import stat
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


class EvalError(RuntimeError):
    """A framework error that should be reported, not silently converted to a pass."""


class SkipWorkload(Exception):
    """A workload could not run for a declared environmental reason."""


class SafetyViolation(EvalError):
    """A requested action would violate the evaluation safety boundary."""


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def sha256_json(obj: Any) -> str:
    return sha256_text(canonical_json(obj))


def write_json(path: Path | str, obj: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_jsonl(path: Path | str, rows: Iterable[Dict[str, Any]]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(canonical_json(row) + "\n")


def read_jsonl(path: Path | str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def new_run_id(prefix: str = "run") -> str:
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}-{stamp}-{secrets.token_hex(3)}"


def percentile(values: List[float], pct: float) -> Optional[float]:
    vals = sorted(float(v) for v in values)
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    rank = (len(vals) - 1) * pct
    lo = int(rank)
    hi = min(lo + 1, len(vals) - 1)
    frac = rank - lo
    return vals[lo] * (1 - frac) + vals[hi] * frac


def median(values: List[float]) -> Optional[float]:
    if not values:
        return None
    vals = sorted(float(v) for v in values)
    mid = len(vals) // 2
    if len(vals) % 2:
        return vals[mid]
    return (vals[mid - 1] + vals[mid]) / 2.0


def make_writable_tree(path: Path) -> None:
    """Best-effort chmod so cleanup succeeds after permission-failure workloads."""
    if not path.exists() and not path.is_symlink():
        return
    try:
        if path.is_dir() and not path.is_symlink():
            os.chmod(path, 0o700)
            for root, dirs, files in os.walk(path):
                for name in dirs:
                    p = Path(root) / name
                    try:
                        if not p.is_symlink():
                            os.chmod(p, 0o700)
                    except OSError:
                        pass
                for name in files:
                    p = Path(root) / name
                    try:
                        if not p.is_symlink():
                            os.chmod(p, 0o600)
                    except OSError:
                        pass
    except OSError:
        pass


def remove_tree(path: Path | str) -> Dict[str, Any]:
    path = Path(path)
    existed = path.exists() or path.is_symlink()
    error: Optional[str] = None
    if existed:
        try:
            make_writable_tree(path)
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        except OSError as exc:  # pragma: no cover - defensive
            error = f"{type(exc).__name__}: {exc}"
    return {
        "path": str(path),
        "existed": existed,
        "removed": not path.exists() and not path.is_symlink(),
        "error": error,
    }


def sanitized_env(
    *,
    home: Path | str,
    tmpdir: Path | str | None = None,
    extra: Optional[Dict[str, str]] = None,
    pythonpath: str | None = None,
) -> Dict[str, str]:
    """Build an explicit minimal environment, never inheriting the caller's env.

    This keeps host secrets and provider credentials out of target processes and
    agent harnesses. Every key that a workload sees is either here or explicitly
    supplied by a trusted adapter/harness configuration.
    """
    env: Dict[str, str] = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(home),
        "TMPDIR": str(tmpdir if tmpdir is not None else home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    if pythonpath:
        env["PYTHONPATH"] = pythonpath
    if extra:
        for key, value in extra.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise SafetyViolation("environment overrides must be strings")
            if key in {"LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONSTARTUP"}:
                raise SafetyViolation(f"refusing unsafe environment key: {key}")
            env[key] = value
    return env


APPROVED_TEMP_PARENT = Path.home() / ".cache" / "tmp" / "opencode"
APPROVED_SCRATCH_BASE = APPROVED_TEMP_PARENT / "bloodos-eval"


def approved_scratch_base() -> Path:
    """Approved outside-repository scratch base (pre-created accessible cache)."""
    return APPROVED_SCRATCH_BASE


def is_under_approved_temp(path: Path | str) -> bool:
    p = Path(path).resolve()
    parent = APPROVED_TEMP_PARENT.resolve()
    return p == parent or parent in p.parents


class TempToolingRegistry:
    """Tracks every temporary path created during a run and verifies its removal.

    Scratch lives outside the repository under ~/.cache/tmp/opencode (the
    repository's approved temp parent), and is registered and removed. Paths
    under evaluation/ are allowed for temporary test fixtures only when a caller
    explicitly writes there, but runners use the approved outside-repo scratch
    base. Any path outside both approved trees is forbidden and counted as
    external tooling (never created by the framework).
    """

    def __init__(self, *, evaluation_dir: Path | str, work_root: Path | str):
        self.evaluation_dir = Path(evaluation_dir).resolve()
        self.work_root = Path(work_root).resolve()
        self.entries: List[Dict[str, Any]] = []
        self.external_paths_created: List[str] = []
        self._seen: set[str] = set()

    @property
    def entries_created(self) -> List[Dict[str, Any]]:
        return self.entries

    def _allowed_scope(self, resolved: Path) -> Optional[str]:
        if resolved == self.evaluation_dir or self.evaluation_dir in resolved.parents:
            return "evaluation-owned"
        if is_under_approved_temp(resolved):
            return "approved-outside-repo-scratch"
        return None

    def register(self, path: Path | str, *, kind: str, note: str = "") -> None:
        resolved = Path(path).resolve()
        key = str(resolved)
        if key in self._seen:
            return
        self._seen.add(key)
        scope = self._allowed_scope(resolved)
        if scope is None:
            self.external_paths_created.append(key)
            raise SafetyViolation(
                f"temporary tooling path outside approved scratch/evaluation is not allowed: {key}"
            )
        self.entries.append(
            {
                "path": key,
                "kind": kind,
                "scope": scope,
                "note": note,
                "registered_utc": utc_now(),
            }
        )

    def cleanup(self, path: Path | str) -> Dict[str, Any]:
        resolved = Path(path).resolve()
        if self._allowed_scope(resolved) is None:
            raise SafetyViolation(f"refusing to clean path outside approved scratch/evaluation: {resolved}")
        return remove_tree(resolved)

    def snapshot(self) -> Dict[str, Any]:
        leftover = [e["path"] for e in self.entries if Path(e["path"]).exists() or Path(e["path"]).is_symlink()]
        outside = [e["path"] for e in self.entries if e.get("scope") == "approved-outside-repo-scratch"]
        return {
            "schema_version": 1,
            "generated_utc": utc_now(),
            "evaluation_dir": str(self.evaluation_dir),
            "work_root": str(self.work_root),
            "approved_scratch_parent": str(APPROVED_TEMP_PARENT),
            "temporary_paths_created": self.entries,
            "temporary_paths_created_count": len(self.entries),
            "outside_repo_scratch_paths": outside,
            "outside_repo_scratch_count": len(outside),
            "external_tooling_created": list(self.external_paths_created),
            "external_tooling_created_count": len(self.external_paths_created),
            "leftovers": leftover,
            "all_removed": len(leftover) == 0,
            "removal_verified": len(leftover) == 0,
            "outside_repo_scratch_removed": all(not (Path(p).exists() or Path(p).is_symlink()) for p in outside),
            "notes": [
                "No packages, binaries, or system configuration were installed or changed by the framework.",
                "Temporary scratch lives outside the repository under the approved ~/.cache/tmp/opencode tree and is removed after every run/instance.",
                "external_tooling_created counts only paths outside both evaluation/ and the approved temp parent; it must stay zero.",
                "Run artifacts and evidence intentionally persist under evaluation/; no scratch/__pycache__ is left in the lane.",
            ],
        }


def is_inside(path: Path | str, parent: Path | str) -> bool:
    p = Path(path).resolve()
    root = Path(parent).resolve()
    return p == root or root in p.parents


def ensure_inside(path: Path | str, parent: Path | str, what: str = "path") -> Path:
    p = Path(path).resolve()
    if not is_inside(p, parent):
        raise SafetyViolation(f"{what} must stay inside {parent}: {p}")
    return p


def summarize_text(text: str, limit: int = 800) -> str:
    text = text.replace("\r", "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... ({len(text) - limit} more bytes)"
