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


DEFAULT_EVAL_DIR = Path(__file__).resolve().parents[1]
DEFAULT_REPO_ROOT = DEFAULT_EVAL_DIR.parent


def _existing_checkout_roots(evaluation_dir: Optional[Path | str] = None) -> List[Path]:
    """Return allowed checkout roots (current copy plus enclosing checkouts)."""
    base = (Path(evaluation_dir).resolve() if evaluation_dir is not None else DEFAULT_EVAL_DIR).parent.resolve()
    roots: List[Path] = [base]
    for cand in base.parents:
        try:
            if cand == Path(cand.anchor):
                continue
            if (cand / ".git").exists() or (cand / ".bloodos").is_dir():
                r = cand.resolve()
                if r not in roots:
                    roots.append(r)
        except OSError:
            continue
    return roots


def _reject_symlink_components(path: Path) -> None:
    p = path if path.is_absolute() else (Path.cwd() / path)
    for candidate in [p, *p.parents]:
        try:
            if candidate.is_symlink():
                raise SafetyViolation(f"symlink path component is not allowed: {candidate}")
        except OSError:
            continue
        if candidate == Path(candidate.anchor):
            break


def _bloodos_checkout_anchor(path: Path) -> Path:
    """Outermost checkout root containing `.bloodos/`, matching child scripts."""
    cur = path if path.is_dir() else path.parent
    cur = cur.resolve()
    best: Optional[Path] = None
    for candidate in [cur, *cur.parents]:
        try:
            if (candidate / ".bloodos").is_dir():
                best = candidate.resolve()
        except OSError:
            continue
    if best is not None:
        return best
    # Fresh checkout before .bloodos exists: evaluation dir's checkout root.
    return cur.parent.resolve() if cur.name == "evaluation" else cur


def resolve_workspace_paths(
    *,
    evaluation_dir: Optional[Path | str] = None,
    env: Optional[Dict[str, str]] = None,
    create: bool = False,
) -> Dict[str, Path]:
    """Resolve repo-local ``.bloodos/{tmp,cache,work,toolchains}`` scratch.

    ``BLOODOS_WORKSPACE_ROOT`` (if set) must be the checkout root or an isolated
    copied checkout under its ``.bloodos`` tree (the checkout root itself, never
    ``.bloodos`` or a private/outside/unrelated path); symlink components, escapes,
    and ``.bloodos/private`` are rejected. ``BLOODOS_TOOLCHAIN`` (if set) must
    resolve to ``toolchains/bloodos-toolchain`` inside the checkout anchor's
    ``.bloodos`` tree (parent checkout toolchain is valid for an isolated copy).
    No host home/tmp writes are permitted.
    """
    env = os.environ if env is None else env
    ev = (Path(evaluation_dir).resolve() if evaluation_dir is not None else DEFAULT_EVAL_DIR.resolve())
    repo_root = ev.parent.resolve()
    anchor = _bloodos_checkout_anchor(ev)
    anchor_bloodos = (anchor / ".bloodos").resolve()
    anchor_private = (anchor_bloodos / "private").resolve()
    raw_ws = (env.get("BLOODOS_WORKSPACE_ROOT") or "").strip()
    if raw_ws:
        p = Path(raw_ws)
        if not p.is_absolute():
            raise SafetyViolation("BLOODOS_WORKSPACE_ROOT must be an absolute checkout root path")
        _reject_symlink_components(p)
        resolved = p.resolve()
        if resolved.name == ".bloodos":
            raise SafetyViolation("BLOODOS_WORKSPACE_ROOT must be the checkout root containing .bloodos, not .bloodos itself")
        if not resolved.is_dir():
            raise SafetyViolation("BLOODOS_WORKSPACE_ROOT must name an existing checkout/isolated-copy root")
        if resolved != anchor:
            if resolved == anchor_bloodos or not is_inside(resolved, anchor_bloodos):
                raise SafetyViolation("BLOODOS_WORKSPACE_ROOT must be the checkout root or an isolated copied checkout under its .bloodos tree (unrelated/outside roots rejected)")
            if is_inside(resolved, anchor_private):
                raise SafetyViolation("BLOODOS_WORKSPACE_ROOT may not be inside .bloodos/private")
        checkout_root = resolved
    else:
        checkout_root = repo_root
    workspace = (checkout_root / ".bloodos").resolve()
    _reject_symlink_components(workspace)
    if workspace.name != ".bloodos" or workspace.parent != checkout_root:
        raise SafetyViolation("workspace root must be a repo-local .bloodos directory directly under the checkout/isolated-copy root")
    if is_inside(workspace, anchor_private):
        raise SafetyViolation("workspace root may not be inside .bloodos/private")
    private = (workspace / "private").resolve()
    sub: Dict[str, Path] = {}
    for name in ("tmp", "cache", "work", "toolchains"):
        candidate = workspace / name
        _reject_symlink_components(candidate)
        resolved_sub = candidate.resolve()
        if not is_inside(resolved_sub, workspace) or is_inside(resolved_sub, private):
            raise SafetyViolation(f"workspace subdirectory escapes or targets private: {name}")
        sub[name] = resolved_sub
    toolchain_default = sub["toolchains"] / "bloodos-toolchain"
    raw_tc = (env.get("BLOODOS_TOOLCHAIN") or "").strip()
    if raw_tc:
        tp = Path(raw_tc)
        if not tp.is_absolute():
            raise SafetyViolation("BLOODOS_TOOLCHAIN must be absolute")
        _reject_symlink_components(tp)
        resolved_tc = tp.resolve()
        if not is_inside(resolved_tc, anchor_bloodos) or is_inside(resolved_tc, anchor_private):
            raise SafetyViolation("BLOODOS_TOOLCHAIN must stay inside the checkout .bloodos tree and not private (outside/unrelated toolchains rejected)")
        if resolved_tc.name != "bloodos-toolchain" or resolved_tc.parent.name != "toolchains" or resolved_tc.parent.parent.name != ".bloodos":
            raise SafetyViolation("BLOODOS_TOOLCHAIN must resolve to toolchains/bloodos-toolchain under a .bloodos tree")
        toolchain = resolved_tc
    else:
        toolchain = toolchain_default
    _reject_symlink_components(toolchain)
    toolchain = toolchain.resolve()
    if not is_inside(toolchain, anchor_bloodos) or is_inside(toolchain, anchor_private):
        raise SafetyViolation("resolved toolchain is outside the checkout .bloodos tree or targets private")
    if toolchain.name != "bloodos-toolchain" or toolchain.parent.name != "toolchains" or toolchain.parent.parent.name != ".bloodos":
        raise SafetyViolation("resolved toolchain must be toolchains/bloodos-toolchain under a .bloodos tree")
    work_eval = sub["work"] / "evaluation"
    tmp_eval = sub["tmp"] / "evaluation"
    cache_eval = sub["cache"] / "evaluation"
    for scratch in (work_eval, tmp_eval, cache_eval):
        if not is_inside(scratch, workspace) or is_inside(scratch, private) or "private" in scratch.relative_to(workspace).parts:
            raise SafetyViolation("scratch path targets private area")
    paths = {
        "evaluation_dir": ev,
        "repo_root": repo_root,
        "workspace_checkout_root": checkout_root,
        "workspace_root": workspace,
        "tmp_root": sub["tmp"],
        "cache_root": sub["cache"],
        "work_root": sub["work"],
        "toolchains_root": sub["toolchains"],
        "toolchain_root": toolchain,
        "private_root": private,
        "scratch_base": work_eval,
        "tmp_base": tmp_eval,
        "cache_base": cache_eval,
    }
    if create:
        workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
        for candidate in (workspace, sub["tmp"], sub["cache"], sub["work"], sub["toolchains"], work_eval, tmp_eval, cache_eval):
            if candidate.exists() and candidate.is_symlink():
                raise SafetyViolation(f"refusing symlink workspace path: {candidate}")
            existed = candidate.exists()
            candidate.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not existed:
                try:
                    os.chmod(candidate, 0o700)
                except OSError:
                    pass
    return paths


def workspace_paths(evaluation_dir: Optional[Path | str] = None, *, create: bool = False, env: Optional[Dict[str, str]] = None) -> Dict[str, Path]:
    return resolve_workspace_paths(evaluation_dir=evaluation_dir, env=env, create=create)


def workspace_env(evaluation_dir: Optional[Path | str] = None, env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    p = resolve_workspace_paths(evaluation_dir=evaluation_dir, env=env, create=False)
    return {
        "BLOODOS_WORKSPACE_ROOT": str(p["workspace_checkout_root"]),
        "BLOODOS_TOOLCHAIN": str(p["toolchain_root"]),
    }


def approved_scratch_base(evaluation_dir: Optional[Path | str] = None) -> Path:
    """Repo-local evaluation scratch base: ``<workspace>/work/evaluation``."""
    return resolve_workspace_paths(evaluation_dir=evaluation_dir, create=True)["scratch_base"]


def workspace_tmp_base(evaluation_dir: Optional[Path | str] = None) -> Path:
    return resolve_workspace_paths(evaluation_dir=evaluation_dir, create=True)["tmp_base"]


def workspace_cache_base(evaluation_dir: Optional[Path | str] = None) -> Path:
    return resolve_workspace_paths(evaluation_dir=evaluation_dir, create=True)["cache_base"]


def toolchain_root(evaluation_dir: Optional[Path | str] = None, *, create: bool = False, env: Optional[Dict[str, str]] = None) -> Path:
    return resolve_workspace_paths(evaluation_dir=evaluation_dir, env=env, create=create)["toolchain_root"]


def is_under_approved_temp(path: Path | str, evaluation_dir: Optional[Path | str] = None) -> bool:
    """True only for repo-local workspace scratch (never .bloodos/private)."""
    try:
        paths = resolve_workspace_paths(evaluation_dir=evaluation_dir, create=False)
    except SafetyViolation:
        return False
    resolved = Path(path).resolve()
    private = paths["private_root"]
    if is_inside(resolved, private):
        return False
    allowed = [paths["scratch_base"], paths["tmp_base"], paths["cache_base"]]
    return any(is_inside(resolved, root) for root in allowed)


def is_under_workspace_scratch(path: Path | str, evaluation_dir: Optional[Path | str] = None) -> bool:
    return is_under_approved_temp(path, evaluation_dir=evaluation_dir)


def is_under_private(path: Path | str, evaluation_dir: Optional[Path | str] = None) -> bool:
    paths = resolve_workspace_paths(evaluation_dir=evaluation_dir, create=False)
    return is_inside(Path(path).resolve(), paths["private_root"])


def validate_scratch_workdir(workdir: Path | str, evaluation_dir: Optional[Path | str] = None) -> Path:
    resolved = Path(workdir).resolve()
    paths = resolve_workspace_paths(evaluation_dir=evaluation_dir, create=False)
    if is_inside(resolved, paths["private_root"]):
        raise SafetyViolation(f"scratch workdir must never be under .bloodos/private: {resolved}")
    if is_inside(resolved, paths["workspace_root"]) and "private" in resolved.relative_to(paths["workspace_root"]).parts:
        raise SafetyViolation(f"scratch workdir must never be under .bloodos/private: {resolved}")
    if not is_inside(resolved, paths["scratch_base"]):
        raise SafetyViolation(f"scratch workdir must be repo-local under .bloodos/work/evaluation: {resolved}")
    return resolved


def validate_sandbox_bind_source(source: Path | str, evaluation_dir: Optional[Path | str] = None) -> Path:
    resolved = Path(source).resolve()
    paths = resolve_workspace_paths(evaluation_dir=evaluation_dir, create=False)
    if is_inside(resolved, paths["private_root"]):
        raise SafetyViolation(f"refusing to bind private evidence path: {resolved}")
    allowed = any(
        [is_inside(resolved, paths["evaluation_dir"]), is_inside(resolved, paths["scratch_base"])]
    )
    if not allowed:
        raise SafetyViolation(f"sandbox bind source must be evaluation or repo-local scratch: {resolved}")
    return resolved


class TempToolingRegistry:
    """Tracks every temporary path created during a run and verifies its removal.

    Scratch lives inside the checkout under the ignored repo-local
    ``.bloodos/{work,tmp,cache}/evaluation`` tree and is registered and removed.
    ``.bloodos/private`` and any path outside evaluation/ or workspace scratch
    are forbidden. Paths outside both approved trees are counted as external
    tooling (never created by the framework).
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
        if is_under_approved_temp(resolved, evaluation_dir=self.evaluation_dir):
            return "repo-local-workspace-scratch"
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
                f"temporary tooling path outside repo-local workspace scratch/evaluation is not allowed: {key}"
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
        outside = [e["path"] for e in self.entries if e.get("scope") == "repo-local-workspace-scratch"]
        try:
            paths = resolve_workspace_paths(evaluation_dir=self.evaluation_dir, create=False)
            workspace_root = str(paths["workspace_root"])
            approved_parent = str(paths["work_root"])
            private_root = str(paths["private_root"])
        except SafetyViolation:
            workspace_root = None
            approved_parent = str(self.work_root.parent)
            private_root = None
        return {
            "schema_version": 1,
            "generated_utc": utc_now(),
            "evaluation_dir": str(self.evaluation_dir),
            "work_root": str(self.work_root),
            "workspace_root": workspace_root,
            "approved_scratch_parent": approved_parent,
            "scratch_is_repo_backed": True,
            "private_root_excluded": True,
            "private_root": private_root,
            "temporary_paths_created": self.entries,
            "temporary_paths_created_count": len(self.entries),
            "outside_repo_scratch_paths": outside,
            "outside_repo_scratch_count": len(outside),
            "repo_local_workspace_scratch_paths": outside,
            "repo_local_workspace_scratch_count": len(outside),
            "external_tooling_created": list(self.external_paths_created),
            "external_tooling_created_count": len(self.external_paths_created),
            "leftovers": leftover,
            "all_removed": len(leftover) == 0,
            "removal_verified": len(leftover) == 0,
            "outside_repo_scratch_removed": all(not (Path(p).exists() or Path(p).is_symlink()) for p in outside),
            "notes": [
                "No packages, binaries, or system configuration were installed or changed by the framework.",
                "Temporary scratch lives inside the checkout under repo-local .bloodos/{work,tmp,cache}/evaluation and is removed after every run/instance.",
                "external_tooling_created counts paths outside evaluation/ and repo-local workspace scratch; it must stay zero.",
                ".bloodos/private is never used for evaluation scratch and must not be exposed to sandboxed processes.",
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
