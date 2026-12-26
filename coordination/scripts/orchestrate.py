#!/usr/bin/env python3
"""Bounded, isolated build/test orchestration for BloodOS components and validation suites.

All test/build work runs in checkout-relative private scratch copies under
``.bloodos/work`` with private caches, HOME, TMPDIR, and bounded time/output;
the shared checkout toolchain lives at ``.bloodos/toolchains/bloodos-toolchain``.
Paths are realpath-contained with symlink escapes rejected, and isolated copies
never recursively copy private ``.bloodos`` state. Source trees and independent
verification evidence are hash-checked before/after and never modified. Results
are versioned machine-readable summaries with explicit pass/failure/blocked/skipped
statuses, deadlined execution, live output limits, diagnostic excerpts,
input/freshness hashes, and fail-closed pinned historical boot artifact checks.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
ORCHESTRATOR_VERSION = "1.2.0"
ALLOWED_STATUSES = {"pass", "failure", "blocked", "skipped"}
ALLOWED_KINDS = {"isolated_copy_commands", "boot_artifact_integrity"}
BANNED_COPY_SUFFIXES = {".pyc", ".pyo"}
HEX64_RE = re.compile(r"[0-9a-f]{64}")
HYDRATED_PREFIX = "hydrated:"
BOOT_SCOPE = "preserved_v2_archive_plus_current_local_v3_warm_reviewed_candidate_and_legacy_v1_pin_check_not_os_or_cold_repro"
CURRENT_BOOT_SCOPE = "current_v3_candidate_warm_self_run_boot_checks_not_preserved_artifacts_or_cold_repro"
INPUT_PROFILES = ("public_checkout", "hydrated_inputs")

BLOODOS_DIRNAME = ".bloodos"
BLOODOS_TMP = "tmp"
BLOODOS_CACHE = "cache"
BLOODOS_WORK = "work"
BLOODOS_TOOLCHAIN = "toolchains/bloodos-toolchain"
PRIVATE_COPY_IGNORED = {".bloodos", ".work", ".git", "__pycache__"}
TREE_WALK_IGNORED = {".bloodos", ".git"}


class OrchestrationError(RuntimeError):
    """Configuration, invocation, or safety-boundary error."""


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_within(base: Path, candidate: Path) -> bool:
    base_real = base.resolve()
    cand_real = candidate.resolve()
    return cand_real == base_real or base_real in cand_real.parents


def _no_symlink_components(base: Path, candidate: Path, where: str) -> None:
    """Reject symlink components from an existing base down to candidate."""
    base_real = base.resolve()
    try:
        rel = candidate.resolve(strict=False).relative_to(base_real)
    except ValueError:
        rel = None
    lexical = candidate
    try:
        rel_lexical = lexical.absolute().relative_to(base_real)
    except ValueError:
        rel_lexical = None
    current = base_real
    parts = rel_lexical.parts if rel_lexical is not None else ()
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise OrchestrationError(f"{where}: symlink escape rejected: {candidate}")


def _workspace_root(root: Path, *, create: bool = False) -> Path:
    root_real = Path(root).resolve()
    bloodos = root_real / BLOODOS_DIRNAME
    if bloodos.is_symlink():
        raise OrchestrationError(f"workspace root must not be a symlink: {bloodos}")
    if bloodos.exists():
        if not bloodos.is_dir():
            raise OrchestrationError(f"workspace root is not a directory: {bloodos}")
        resolved = bloodos.resolve()
        if not _is_within(root_real, resolved):
            raise OrchestrationError(f"workspace root escapes checkout: {bloodos}")
    else:
        resolved = bloodos
    if create and not resolved.exists():
        resolved.mkdir(parents=True, exist_ok=True)
        os.chmod(resolved, 0o700)
    return resolved


def _workspace_subdir(root: Path, subdir: str, *, create: bool = False) -> Path:
    base = _workspace_root(root, create=create)
    if not isinstance(subdir, str) or not subdir.strip() or Path(subdir).is_absolute():
        raise OrchestrationError(f"invalid workspace subdir: {subdir!r}")
    parts = Path(subdir).parts
    if any(part in {"", ".", ".."} for part in parts):
        raise OrchestrationError(f"workspace subdir escapes: {subdir!r}")
    candidate = base
    for part in parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise OrchestrationError(f"workspace subdir symlink escape rejected: {candidate}")
    resolved = candidate.resolve(strict=False)
    if not _is_within(base, resolved):
        raise OrchestrationError(f"workspace subdir escapes .bloodos: {subdir!r}")
    if create:
        candidate.mkdir(parents=True, exist_ok=True)
        os.chmod(candidate, 0o700)
        if candidate.is_symlink():
            raise OrchestrationError(f"workspace subdir became symlink: {candidate}")
    return resolved


def _bloodos_anchor(candidate: Path) -> Path:
    absolute = candidate.absolute()
    for ancestor in [absolute, *absolute.parents]:
        if ancestor.name == BLOODOS_DIRNAME:
            return ancestor
    resolved = candidate.resolve(strict=False)
    for ancestor in [resolved, *resolved.parents]:
        if ancestor.name == BLOODOS_DIRNAME:
            return ancestor
    raise OrchestrationError(f"path is not contained in a .bloodos workspace: {candidate}")


def _check_contained_in_bloodos_root(candidate: Path, where: str) -> Path:
    anchor = _bloodos_anchor(Path(candidate))
    if anchor.is_symlink():
        raise OrchestrationError(f"{where}: .bloodos symlink escape rejected: {anchor}")
    anchor_real = anchor.resolve(strict=False)
    checkout_root = anchor_real.parent
    if anchor_real.name != BLOODOS_DIRNAME or not _is_within(checkout_root, anchor_real):
        raise OrchestrationError(f"{where}: .bloodos escapes its checkout root: {anchor}")
    resolved = Path(candidate).resolve(strict=False)
    if not _is_within(anchor_real, resolved):
        raise OrchestrationError(f"{where}: path escapes .bloodos: {candidate}")
    # Reject any symlink component between anchor and candidate that resolves away.
    current = anchor_real
    try:
        rel_parts = Path(candidate).absolute().relative_to(anchor)
    except ValueError:
        rel_parts = Path()
    for part in rel_parts.parts:
        current = current / part
        if current.is_symlink():
            raise OrchestrationError(f"{where}: symlink escape rejected: {candidate}")
    return resolved


def _check_workspace_contained(root: Path, candidate: Path, where: str) -> Path:
    """Require candidate realpath inside a symlink-safe .bloodos workspace."""
    resolved = _check_contained_in_bloodos_root(candidate, where)
    root_real = Path(root).resolve()
    anchor = _bloodos_anchor(Path(candidate)).resolve(strict=False)
    root_anchor = root_real / BLOODOS_DIRNAME
    if not _is_within(anchor, resolved):
        raise OrchestrationError(f"{where}: path escapes .bloodos: {candidate}")
    if not (_is_within(root_real, anchor) or _is_within(root_anchor, anchor) or _is_within(anchor, root_real)):
        # Accept fixture roots nested inside a checkout .bloodos/tmp or their own .bloodos.
        if not _is_within(root_real, resolved):
            raise OrchestrationError(f"{where}: path escapes checkout workspace: {candidate}")
    return resolved


def _safe_relative(root: Path, rel: Any, where: str) -> Path:
    if not isinstance(rel, str) or not rel.strip():
        raise OrchestrationError(f"{where}: expected nonempty relative path")
    p = Path(rel)
    if p.is_absolute():
        raise OrchestrationError(f"{where}: path must be relative: {rel!r}")
    candidate = (root / p).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError as exc:
        raise OrchestrationError(f"{where}: path escapes repository: {rel!r}") from exc
    return candidate


def _forbid_private_copy(rel: str, where: str) -> None:
    raw = Path(rel)
    if raw.is_absolute():
        raise OrchestrationError(f"{where}: path must be relative: {rel!r}")
    parts = raw.parts
    if not parts or rel.strip() in {".", "./"}:
        raise OrchestrationError(f"{where}: private/recursive copy rejected: {rel!r}")
    if any(part == ".." for part in parts):
        raise OrchestrationError(f"{where}: path escape rejected: {rel!r}")
    if any(part in PRIVATE_COPY_IGNORED for part in parts):
        raise OrchestrationError(f"{where}: private/recursive copy rejected: {rel!r}")


def _is_safe_basename(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value not in {".", ".."}
        and "/" not in value
        and "\\" not in value
        and "\0" not in value
    )


def _validate_manifest_spec(spec: Any, where: str) -> None:
    if not isinstance(spec, dict):
        raise OrchestrationError(f"{where}: expected object")
    if not _is_safe_basename(spec.get("manifest")):
        raise OrchestrationError(f"{where}.manifest must be a plain safe filename")
    if not isinstance(spec.get("manifest_sha256"), str) or not HEX64_RE.fullmatch(spec["manifest_sha256"]):
        raise OrchestrationError(f"{where}.manifest_sha256 must be 64 lowercase hex")
    files = spec.get("files")
    if not isinstance(files, dict) or not files:
        raise OrchestrationError(f"{where}.files must be nonempty")
    for name, digest in files.items():
        if not _is_safe_basename(name):
            raise OrchestrationError(f"{where}.files bad name: {name!r}")
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise OrchestrationError(f"{where}.files[{name!r}] must be 64 lowercase hex")


def _validate_pin_file_field(root: Path, spec: dict[str, Any], where: str) -> None:
    pin = spec.get("expected_pin_file")
    if pin is None:
        return
    if not isinstance(pin, str) or not pin.strip():
        raise OrchestrationError(f"{where}.expected_pin_file must be nonempty string")
    _safe_relative(root, pin, f"{where}.expected_pin_file")


def _boot_role_pin_collision_errors(spec: dict[str, Any]) -> list[str]:
    """Reject cross-role pin/file/manifest collisions that could hide substitution."""
    roles: list[tuple[str, dict[str, Any]]] = [("preserved_v2_archive", spec)]
    for name, arch in sorted(spec.get("archives", {}).items()):
        roles.append((f"archive:{name}", arch))
    current = spec.get("current")
    if isinstance(current, dict):
        roles.append((f"current:{current.get('dir', '?')}", current))
    errors: list[str] = []
    seen_manifests: dict[str, str] = {}
    seen_pins: dict[str, str] = {}
    seen_digests: dict[str, tuple[str, str]] = {}
    for role, role_spec in roles:
        manifest_hash = role_spec.get("manifest_sha256")
        if isinstance(manifest_hash, str):
            if manifest_hash in seen_manifests:
                errors.append(
                    f"boot_role_pin_collision:manifest:{role}:matches:{seen_manifests[manifest_hash]}"
                )
            else:
                seen_manifests[manifest_hash] = role
        pin = role_spec.get("expected_pin_file")
        if isinstance(pin, str) and pin:
            normalized_pin = os.path.normpath(pin)
            if normalized_pin in seen_pins:
                errors.append(f"boot_role_pin_collision:expected_pin_file:{role}:matches:{seen_pins[normalized_pin]}")
            else:
                seen_pins[normalized_pin] = role
        files = role_spec.get("files")
        if isinstance(files, dict):
            for fname, digest in sorted(files.items()):
                if not isinstance(digest, str):
                    continue
                if digest in seen_digests:
                    prior_role, prior_name = seen_digests[digest]
                    errors.append(
                        f"boot_role_pin_collision:artifact:{role}/{fname}:matches:{prior_role}/{prior_name}"
                    )
                else:
                    seen_digests[digest] = (role, str(fname))
    return errors


def load_config(root: Path, config_path: Path | None = None) -> dict[str, Any]:
    path = config_path or (root / "coordination" / "orchestration.json")
    if not path.is_absolute():
        path = root / path
    if not path.is_file():
        raise OrchestrationError(f"orchestration config missing: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise OrchestrationError(f"invalid orchestration config JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA_VERSION:
        raise OrchestrationError(f"orchestration config schema must be {SCHEMA_VERSION}")
    if data.get("type") != "orchestration_config":
        raise OrchestrationError("orchestration config type mismatch")
    if not isinstance(data.get("config_version"), int) or data["config_version"] < 1:
        raise OrchestrationError("orchestration config_version must be positive integer")
    if not isinstance(data.get("orchestrator_version"), str) or not data["orchestrator_version"].strip():
        raise OrchestrationError("orchestration orchestrator_version missing")
    bounds = data.get("bounds")
    if not isinstance(bounds, dict):
        raise OrchestrationError("orchestration config missing bounds")
    default_timeout = bounds.get("default_timeout_s")
    max_timeout = bounds.get("max_timeout_s")
    max_total = bounds.get("max_total_duration_s")
    for name, value in (
        ("default_timeout_s", default_timeout),
        ("max_timeout_s", max_timeout),
        ("max_total_duration_s", max_total),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise OrchestrationError(f"bounds.{name} must be positive number")
    if max_timeout < default_timeout:
        raise OrchestrationError("bounds.max_timeout_s must be >= default_timeout_s")
    if isinstance(bounds.get("max_output_bytes"), bool) or not isinstance(bounds.get("max_output_bytes"), int) or bounds["max_output_bytes"] <= 0:
        raise OrchestrationError("bounds.max_output_bytes must be positive integer")
    if "max_log_tail_chars" in bounds:
        tail = bounds["max_log_tail_chars"]
        if isinstance(tail, bool) or not isinstance(tail, int) or tail <= 0:
            raise OrchestrationError("bounds.max_log_tail_chars must be positive integer")
    scratch = data.get("scratch")
    if not isinstance(scratch, dict) or not isinstance(scratch.get("default_root"), str) or not scratch["default_root"].strip():
        raise OrchestrationError("config scratch.default_root missing")
    default_scratch = scratch["default_root"]
    if Path(default_scratch).is_absolute() or default_scratch.startswith("~") or "$" in default_scratch:
        raise OrchestrationError("config scratch.default_root must be checkout-relative (no ~/$ expansion)")
    _resolve_scratch_root(root, data, None)
    boot = data.get("boot_artifacts")
    _validate_manifest_spec(boot, "boot_artifacts")
    _validate_pin_file_field(root, boot, "boot_artifacts")
    if not isinstance(boot.get("out_dir"), str) or not boot["out_dir"].strip():
        raise OrchestrationError("boot_artifacts.out_dir missing")
    _safe_relative(root, boot["out_dir"], "boot_artifacts.out_dir")
    archives = boot.get("archives", {})
    if not isinstance(archives, dict):
        raise OrchestrationError("boot_artifacts.archives must be object")
    reserved = set(boot["files"]) | {boot["manifest"]}
    for arch_name, arch_spec in archives.items():
        if not _is_safe_basename(arch_name) or arch_name in reserved:
            raise OrchestrationError(f"boot_artifacts.archives bad/colliding name: {arch_name!r}")
        _validate_manifest_spec(arch_spec, f"boot_artifacts.archives[{arch_name!r}]")
        _validate_pin_file_field(root, arch_spec, f"boot_artifacts.archives[{arch_name!r}]")
        if arch_spec["manifest"] in arch_spec["files"]:
            raise OrchestrationError(f"boot_artifacts archive {arch_name!r} manifest collides with file")
        reserved.add(arch_name)
    if "current" in boot:
        current = boot["current"]
        if not isinstance(current, dict):
            raise OrchestrationError("boot_artifacts.current must be object")
        _validate_manifest_spec(current, "boot_artifacts.current")
        _validate_pin_file_field(root, current, "boot_artifacts.current")
        cur_dir = current.get("dir")
        if not _is_safe_basename(cur_dir) or cur_dir in reserved:
            raise OrchestrationError(f"boot_artifacts.current.dir bad/colliding name: {cur_dir!r}")
        if current["manifest"] in current["files"]:
            raise OrchestrationError(f"boot_artifacts current {cur_dir!r} manifest collides with file")
    collisions = _boot_role_pin_collision_errors(boot)
    if collisions:
        raise OrchestrationError("boot_artifacts cross-role pin collision: " + ";".join(collisions))
    suites = data.get("suites")
    if not isinstance(suites, list) or not suites:
        raise OrchestrationError("config suites must be nonempty list")
    ids: set[str] = set()
    for i, suite in enumerate(suites):
        where = f"suites[{i}]"
        if not isinstance(suite, dict):
            raise OrchestrationError(f"{where}: expected object")
        sid = suite.get("id")
        if not isinstance(sid, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", sid):
            raise OrchestrationError(f"{where}.id invalid: {sid!r}")
        if sid in ids:
            raise OrchestrationError(f"{where}.id duplicate: {sid!r}")
        ids.add(sid)
        for key in ("title", "kind"):
            if not isinstance(suite.get(key), str) or not suite[key].strip():
                raise OrchestrationError(f"{where}.{key} missing")
        if suite["kind"] not in ALLOWED_KINDS:
            raise OrchestrationError(f"{where}.kind invalid: {suite['kind']!r}")
        if not isinstance(suite.get("default_enabled"), bool):
            raise OrchestrationError(f"{where}.default_enabled must be boolean")
        if "scope" in suite and (not isinstance(suite["scope"], str) or not suite["scope"].strip()):
            raise OrchestrationError(f"{where}.scope must be nonempty string")
        for key in ("required_prerequisites", "optional_prerequisites", "preserve_paths", "setup_dirs", "prepend_path"):
            value = suite.get(key, [])
            if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
                raise OrchestrationError(f"{where}.{key} must be list of strings")
        for prereq in list(suite.get("required_prerequisites", [])) + list(suite.get("optional_prerequisites", [])):
            if prereq.startswith("tool:"):
                if len(prereq) <= 5:
                    raise OrchestrationError(f"{where}: invalid tool prerequisite {prereq!r}")
            elif prereq.startswith("path:"):
                _safe_relative(root, prereq.split(":", 1)[1], f"{where} prerequisite")
            elif prereq.startswith(HYDRATED_PREFIX):
                rel = prereq.split(":", 1)[1]
                if not rel.strip():
                    raise OrchestrationError(f"{where}: invalid hydrated prerequisite {prereq!r}")
                _safe_relative(root, rel, f"{where} prerequisite")
            elif prereq not in {"blood", "llvm-bin"}:
                raise OrchestrationError(f"{where}: unsupported prerequisite {prereq!r}")
        env = suite.get("env", {})
        if not isinstance(env, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in env.items()):
            raise OrchestrationError(f"{where}.env must be map of strings")
        copies = suite.get("copies", [])
        if not isinstance(copies, list) or any(not isinstance(x, str) for x in copies):
            raise OrchestrationError(f"{where}.copies must be list of strings")
        preserve = suite.get("preserve_paths", [])
        for rel in preserve:
            _forbid_private_copy(rel, f"{where}.preserve_paths")
            _safe_relative(root, rel, f"{where}.preserve_paths")
        for rel in copies:
            _forbid_private_copy(rel, f"{where}.copies")
            target = _safe_relative(root, rel, f"{where}.copies")
            if not target.exists():
                raise OrchestrationError(f"{where}.copies source missing: {rel!r}")
        if suite["kind"] == "isolated_copy_commands":
            for rel in copies:
                covered = any(
                    rel == p or rel.startswith(p.rstrip("/") + "/")
                    for p in preserve
                )
                if not covered:
                    raise OrchestrationError(f"{where}.copies path not covered by preserve_paths: {rel!r}")
            if not copies:
                raise OrchestrationError(f"{where}: isolated_copy_commands requires copies")
            if not isinstance(suite.get("workdir"), str) or not suite["workdir"].strip():
                raise OrchestrationError(f"{where}: isolated_copy_commands requires workdir")
            steps = suite.get("steps")
            if not isinstance(steps, list) or not steps:
                raise OrchestrationError(f"{where}: isolated_copy_commands requires nonempty steps")
            for j, step in enumerate(steps):
                if not isinstance(step, dict) or not isinstance(step.get("name"), str) or not step["name"].strip():
                    raise OrchestrationError(f"{where}.steps[{j}]: expected name/argv")
                argv = step.get("argv")
                if not isinstance(argv, list) or not argv or any(not isinstance(x, str) for x in argv):
                    raise OrchestrationError(f"{where}.steps[{j}].argv must be nonempty strings")
                st = step.get("timeout_s")
                if st is not None and (isinstance(st, bool) or not isinstance(st, (int, float)) or st <= 0 or st > max_timeout):
                    raise OrchestrationError(f"{where}.steps[{j}].timeout_s invalid")
        timeout_s = suite.get("timeout_s", default_timeout)
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise OrchestrationError(f"{where}.timeout_s must be positive number")
        if timeout_s > max_timeout:
            raise OrchestrationError(f"{where}.timeout_s {timeout_s} exceeds max_timeout_s {max_timeout}")
    profiles = data.get("input_profiles")
    if profiles is not None:
        if not isinstance(profiles, dict):
            raise OrchestrationError("orchestration input_profiles must be object")
        for pname, hydration in (("public_checkout", "absent"), ("hydrated_inputs", "complete")):
            spec = profiles.get(pname)
            if not isinstance(spec, dict):
                raise OrchestrationError(f"orchestration input_profiles.{pname} missing")
            if not isinstance(spec.get("description"), str) or not spec["description"].strip():
                raise OrchestrationError(f"orchestration input_profiles.{pname}.description missing")
            if spec.get("hydration") != hydration:
                raise OrchestrationError(f"orchestration input_profiles.{pname}.hydration must be {hydration!r}")
    return data


def _resolve_scratch_root(root: Path, config: dict[str, Any], override: str | None) -> Path:
    repo = root.resolve()
    raw = override or os.environ.get("BLOODOS_ORCH_SCRATCH_ROOT") or config["scratch"]["default_root"]
    if not isinstance(raw, str) or not raw.strip():
        raise OrchestrationError("scratch root must be a nonempty checkout-relative path")
    if raw.startswith("~") or "$" in raw:
        raise OrchestrationError(f"scratch root must not expand user/environment paths: {raw!r}")
    path = Path(raw)
    if path.is_absolute():
        candidate = path
    else:
        candidate = repo / path
    allowed = _workspace_subdir(repo, BLOODOS_WORK)
    resolved = candidate.resolve(strict=False)
    if not _is_within(allowed, resolved):
        raise OrchestrationError(
            f"scratch root must be contained in checkout .bloodos/work ({allowed}): {resolved}"
        )
    if resolved == repo or resolved == Path("/"):
        raise OrchestrationError(f"invalid scratch root: {resolved}")
    return resolved


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _current_git_head(root: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    head = proc.stdout.strip()
    return head or None


def tree_hash(root: Path, rel_paths: list[str]) -> dict[str, Any]:
    """Hash selected source/evidence paths canonically without writing anywhere."""
    root = root.resolve()
    records: list[tuple[str, str, str]] = []
    total_bytes = 0
    missing: list[str] = []
    for rel in sorted(set(rel_paths)):
        _forbid_private_copy(rel, "tree_hash")
        target = _safe_relative(root, rel, "tree_hash")
        if not target.exists() and not target.is_symlink():
            missing.append(rel)
            records.append((rel, "missing", ""))
            continue
        if target.is_symlink():
            records.append((rel, "symlink", os.readlink(target)))
            continue
        if target.is_file():
            digest = _file_sha256(target)
            total_bytes += target.stat().st_size
            records.append((rel, "file", digest))
            continue
        if target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                dirnames.sort()
                filenames.sort()
                base = Path(dirpath)
                rel_dir = base.relative_to(root).as_posix()
                records.append((rel_dir, "dir", ""))
                kept_dirs = []
                for d in dirnames:
                    if d in TREE_WALK_IGNORED:
                        continue
                    dp = base / d
                    if dp.is_symlink():
                        records.append((dp.relative_to(root).as_posix(), "symlink", os.readlink(dp)))
                        continue
                    kept_dirs.append(d)
                dirnames[:] = kept_dirs
                for fn in filenames:
                    if fn in TREE_WALK_IGNORED:
                        continue
                    fp = base / fn
                    fr = fp.relative_to(root).as_posix()
                    if fp.is_symlink():
                        records.append((fr, "symlink", os.readlink(fp)))
                    else:
                        digest = _file_sha256(fp)
                        total_bytes += fp.stat().st_size
                        records.append((fr, "file", digest))
            continue
        records.append((rel, "other", ""))
    h = hashlib.sha256()
    for rel, kind, value in sorted(records):
        h.update(f"{rel}\0{kind}\0{value}\0".encode("utf-8"))
    return {
        "paths": sorted(set(rel_paths)),
        "sha256": h.hexdigest(),
        "entries": len(records),
        "bytes": total_bytes,
        "missing": sorted(missing),
    }


def _source_identities(root: Path, rel_paths: list[str]) -> dict[str, Any]:
    """Record per-input and combined source identities for evidence freshness."""
    paths = sorted(set(rel_paths))
    per_path: dict[str, dict[str, Any]] = {}
    for rel in paths:
        hashed = tree_hash(root, [rel])
        per_path[rel] = {
            "sha256": hashed["sha256"],
            "entries": hashed["entries"],
            "bytes": hashed["bytes"],
            "missing": hashed["missing"],
        }
    combined = tree_hash(root, paths)
    return {
        "paths": paths,
        "per_path": per_path,
        "combined_sha256": combined["sha256"],
        "entries": combined["entries"],
        "bytes": combined["bytes"],
        "missing": combined["missing"],
    }


def _source_identity_record(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    per_path: dict[str, dict[str, Any]] = {}
    for rel in before["paths"]:
        before_entry = before["per_path"][rel]
        after_entry = after["per_path"].get(rel, {})
        per_path[rel] = {
            "before_sha256": before_entry["sha256"],
            "after_sha256": after_entry.get("sha256"),
            "entries": before_entry["entries"],
            "bytes": before_entry["bytes"],
            "missing": before_entry["missing"],
            "unchanged": before_entry["sha256"] == after_entry.get("sha256"),
        }
    return {
        "paths": before["paths"],
        "per_path": per_path,
        "combined_before_sha256": before["combined_sha256"],
        "combined_after_sha256": after["combined_sha256"],
        "combined_entries": before["entries"],
        "combined_bytes": before["bytes"],
        "combined_missing": before["missing"],
        "unchanged": before == after,
    }


def _toolchain_defaults(root: Path | None = None) -> tuple[str, str, str]:
    repo = Path(root).resolve() if root is not None else Path(__file__).resolve().parents[2]
    default_toolchain = _workspace_subdir(repo, BLOODOS_TOOLCHAIN)
    raw = os.environ.get("BLOODOS_TOOLCHAIN")
    if raw:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = repo / candidate
        toolchain_path = candidate.resolve(strict=False)
        if not _is_within(_workspace_root(repo), toolchain_path):
            raise OrchestrationError(
                f"BLOODOS_TOOLCHAIN must be contained in checkout .bloodos: {toolchain_path}"
            )
        toolchain = str(toolchain_path)
    else:
        toolchain = str(default_toolchain)
    blood = os.environ.get("BLOOD") or str(Path(toolchain) / "v0.0.23" / "blood")
    llvm_bin = os.environ.get("BLOODOS_LLVM_BIN") or str(
        Path(toolchain) / "temp-deps/root/usr/lib/llvm-21/bin"
    )
    return toolchain, blood, llvm_bin


def _read_hydrated_lock(root: Path, lock_rel: str) -> tuple[list[dict[str, Any]], str | None]:
    try:
        lock_path = _safe_relative(root, lock_rel, f"hydrated prerequisite {lock_rel}")
        if not lock_path.is_file():
            return [], f"missing hydration lock: {lock_rel}"
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, OrchestrationError) as exc:
        return [], f"invalid hydration lock {lock_rel}: {exc}"
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, list) or not packages:
        return [], f"empty/invalid hydration lock: {lock_rel}"
    entries: list[dict[str, Any]] = []
    for pkg in packages:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("deb_path"), str):
            return [], f"malformed package entry in hydration lock {lock_rel}"
        try:
            deb_path = _safe_relative(lock_path.parent, pkg["deb_path"], f"hydration entry {lock_rel}")
        except OrchestrationError as exc:
            return [], str(exc)
        selected = pkg.get("selected_origin") if isinstance(pkg.get("selected_origin"), dict) else {}
        sha = selected.get("sha256") or pkg.get("inventory_sha256")
        size = pkg.get("inventory_size_bytes")
        if not isinstance(sha, str) or not HEX64_RE.fullmatch(sha) or isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return [], f"unpinned package entry in hydration lock {lock_rel}"
        entries.append({"path": deb_path, "sha256": sha, "size": size, "deb_path": pkg["deb_path"]})
    return entries, None


def _hydration_counts(root: Path, config: dict[str, Any]) -> tuple[int, int, list[str]]:
    lock_rels = sorted({
        prereq[len(HYDRATED_PREFIX):]
        for suite in config.get("suites", [])
        for key in ("required_prerequisites", "optional_prerequisites")
        for prereq in suite.get(key, [])
        if isinstance(prereq, str) and prereq.startswith(HYDRATED_PREFIX)
    })
    expected = 0
    present = 0
    errors: list[str] = []
    for rel in lock_rels:
        entries, err = _read_hydrated_lock(root, rel)
        if err:
            errors.append(err)
            continue
        expected += len(entries)
        for entry in entries:
            if entry["path"].is_file() and not entry["path"].is_symlink():
                present += 1
    return expected, present, errors


def detect_input_profile(root: Path, config: dict[str, Any]) -> str:
    expected, present, errors = _hydration_counts(root, config)
    if errors or expected == 0:
        return "unknown"
    if present == 0:
        return "public_checkout"
    if present == expected:
        return "hydrated_inputs"
    return "partial_hydration"


def resolve_prerequisite(
    name: str,
    root: Path,
    blood: str,
    llvm_bin: str,
    toolchain: str,
) -> dict[str, Any]:
    available = False
    detail = ""
    if name.startswith("tool:"):
        tool = name.split(":", 1)[1]
        found = shutil.which(tool)
        available = found is not None
        detail = found or f"not found on PATH: {tool}"
    elif name == "blood":
        p = Path(blood)
        available = p.is_file() and os.access(p, os.X_OK)
        detail = str(p)
    elif name == "llvm-bin":
        p = Path(llvm_bin)
        available = p.is_dir()
        detail = str(p)
    elif name.startswith("path:"):
        rel = name.split(":", 1)[1]
        p = _safe_relative(root, rel, f"prerequisite {name}")
        available = p.exists()
        detail = str(p)
    elif name.startswith(HYDRATED_PREFIX):
        lock_rel = name[len(HYDRATED_PREFIX):]
        entries, err = _read_hydrated_lock(root, lock_rel)
        if err:
            available = False
            detail = err
        else:
            missing: list[str] = []
            mismatched: list[str] = []
            for entry in entries:
                p = entry["path"]
                if not p.is_file() or p.is_symlink():
                    missing.append(entry["deb_path"])
                    continue
                try:
                    if p.stat().st_size != entry["size"] or _file_sha256(p) != entry["sha256"]:
                        mismatched.append(entry["deb_path"])
                except OSError:
                    mismatched.append(entry["deb_path"])
            available = not missing and not mismatched
            if available:
                detail = f"{len(entries)} pinned hydrated packages present"
            else:
                detail = f"hydrated packages incomplete: missing={missing[:4]} mismatched={mismatched[:4]}"
    else:
        raise OrchestrationError(f"unsupported prerequisite: {name!r}")
    return {"name": name, "available": available, "detail": detail}


def _expand(value: str, ctx: dict[str, str]) -> str:
    result = value
    for key, replacement in ctx.items():
        result = result.replace("{" + key + "}", replacement)
    if "{" in result and "}" in result:
        leftover = re.findall(r"\{[A-Za-z0-9_]+\}", result)
        if leftover:
            raise OrchestrationError(f"unresolved placeholders {leftover} in {value!r}")
    return result


def _ignore_copy(_dir: str, names: list[str]) -> set[str]:
    ignored = set()
    for n in names:
        if n in PRIVATE_COPY_IGNORED or Path(n).suffix in BANNED_COPY_SUFFIXES:
            ignored.add(n)
    return ignored


def _assert_no_copy_symlinks(src: Path, rel: str) -> None:
    if src.is_symlink():
        raise OrchestrationError(f"copy source symlink escape rejected: {rel!r}")
    if src.is_dir():
        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
            base = Path(dirpath)
            for name in list(dirnames) + list(filenames):
                entry = base / name
                if entry.is_symlink():
                    raise OrchestrationError(
                        f"copy source contains symlink escape rejected: {rel!r}/{entry.relative_to(src)}"
                    )


def _copy_into_scratch(root: Path, repo_root: Path, copies: list[str]) -> list[dict[str, Any]]:
    root_real = root.resolve()
    _check_workspace_contained(root_real, repo_root, "copy destination root")
    if repo_root.is_symlink():
        raise OrchestrationError(f"copy destination root must not be a symlink: {repo_root}")
    repo_real = Path(repo_root).resolve()
    copied = []
    for rel in copies:
        _forbid_private_copy(rel, f"copy {rel}")
        src = _safe_relative(root_real, rel, f"copy {rel}")
        dst = _safe_relative(repo_real, rel, f"copy destination {rel}")
        if not src.exists():
            raise OrchestrationError(f"source to copy missing: {rel}")
        source_cursor = root_real
        for part in Path(rel).parts:
            source_cursor = source_cursor / part
            if source_cursor.is_symlink():
                raise OrchestrationError(f"copy source path symlink escape rejected: {rel!r}")
        _assert_no_copy_symlinks(src, rel)
        current = repo_real
        for part in Path(rel).parts:
            current = current / part
            if current.is_symlink():
                raise OrchestrationError(f"copy destination symlink escape rejected: {rel!r}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not _is_within(repo_real, dst.parent.resolve()):
            raise OrchestrationError(f"copy destination escapes isolated root: {rel!r}")
        if src.is_dir():
            shutil.copytree(src, dst, symlinks=False, ignore=_ignore_copy)
            copied.append({"path": rel, "kind": "directory"})
        else:
            shutil.copy2(src, dst)
            copied.append({"path": rel, "kind": "file"})
    return copied


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


class _OutputCapture:
    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.total = 0
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.exceeded = threading.Event()

    def pump(self, stream: Any, name: str) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                with self.lock:
                    self.total += len(chunk)
                    dest = self.stdout if name == "stdout" else self.stderr
                    if len(dest) < self.max_bytes:
                        dest.extend(chunk[: self.max_bytes - len(dest)])
                    if self.total > self.max_bytes:
                        self.exceeded.set()
        except (OSError, ValueError):
            pass


def _bounded_preexec(_max_output_bytes: int):
    def _preexec() -> None:
        try:
            import resource

            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except Exception:
            pass

    return _preexec


def _diagnostic_excerpt(stdout_bytes: bytes, stderr_bytes: bytes, max_chars: int) -> str:
    text = (
        "=== stdout ===\n"
        + stdout_bytes.decode("utf-8", "replace")
        + "\n=== stderr ===\n"
        + stderr_bytes.decode("utf-8", "replace")
    )
    if len(text) <= max_chars:
        return text
    diag_re = re.compile(
        r"(?i)(FAIL:|ERROR:|Traceback|AssertionError|Ran \d+ tests?|FAILED|^OK\b|"
        r"\bassert\b|\berror\b|exception|unbound_name|rejected|RESULT:|"
        r"\bFAIL\b|\bPASS\b|core dumped|segmentation|panic|step_|exit=)"
    )
    lines = text.splitlines()
    diag_lines = [ln for ln in lines if diag_re.search(ln)]
    diag_budget = max(400, max_chars // 2)
    diag_text = "\n".join(diag_lines)
    if len(diag_text) > diag_budget:
        diag_text = diag_text[:diag_budget]
    side_budget = max(200, (max_chars - len(diag_text) - 128) // 2)
    head = text[:side_budget]
    tail = text[-side_budget:]
    excerpt = (
        head
        + "\n...[bounded diagnostic excerpt; output truncated]...\n"
        + "--- diagnostic lines ---\n"
        + diag_text
        + "\n--- tail ---\n"
        + tail
    )
    if len(excerpt) > max_chars:
        excerpt = excerpt[:max_chars]
    return excerpt


def _run_step(
    step: dict[str, Any],
    *,
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    timeout_s: float,
    max_output_bytes: int,
    max_tail_chars: int,
    ctx: dict[str, str],
) -> dict[str, Any]:
    argv = [_expand(x, ctx) for x in step["argv"]]
    log_path.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    deadline = start + max(0.0, timeout_s)
    capture = _OutputCapture(max_output_bytes)
    timed_out = False
    output_limit_exceeded = False
    launch_error = None
    rc: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    threads: list[threading.Thread] = []
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            preexec_fn=_bounded_preexec(max_output_bytes),
        )
        assert proc.stdout is not None and proc.stderr is not None
        threads = [
            threading.Thread(target=capture.pump, args=(proc.stdout, "stdout"), daemon=True),
            threading.Thread(target=capture.pump, args=(proc.stderr, "stderr"), daemon=True),
        ]
        for t in threads:
            t.start()
        while True:
            if capture.exceeded.is_set():
                output_limit_exceeded = True
                _kill_process_group(proc)
                break
            rc = proc.poll()
            if rc is not None:
                break
            if time.monotonic() >= deadline:
                timed_out = True
                _kill_process_group(proc)
                break
            time.sleep(0.005)
        for t in threads:
            t.join(timeout=1.0)
        if capture.exceeded.is_set():
            output_limit_exceeded = True
        if proc.poll() is None:
            _kill_process_group(proc)
        rc = proc.returncode
    except (OSError, ValueError) as exc:
        launch_error = f"{type(exc).__name__}: {exc}"
        if proc is not None and proc.poll() is None:
            _kill_process_group(proc)
    finally:
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
    duration_ms = round((time.monotonic() - start) * 1000, 2)
    with capture.lock:
        stdout_bytes = bytes(capture.stdout)
        stderr_bytes = bytes(capture.stderr)
        total_output = capture.total
    captured_bytes = len(stdout_bytes) + len(stderr_bytes)
    output_limit_exceeded = output_limit_exceeded or total_output > max_output_bytes
    log_bytes = (
        b"=== stdout ===\n"
        + stdout_bytes
        + b"\n=== stderr ===\n"
        + stderr_bytes
        + b"\n"
    )
    if len(log_bytes) > max_output_bytes:
        log_bytes = log_bytes[:max_output_bytes] + b"\n...[log truncated to max_output_bytes]\n"
    log_path.write_bytes(log_bytes)
    excerpt = _diagnostic_excerpt(stdout_bytes, stderr_bytes, max_tail_chars)
    status = "pass" if (
        launch_error is None and not timed_out and rc == 0 and not output_limit_exceeded
    ) else "failure"
    return {
        "name": step["name"],
        "argv": argv,
        "cwd": str(cwd),
        "timeout_s": timeout_s,
        "exit_code": rc,
        "timed_out": timed_out,
        "launch_error": launch_error,
        "duration_ms": duration_ms,
        "output_bytes": total_output,
        "output_limit_bytes": max_output_bytes,
        "output_limit_exceeded": output_limit_exceeded,
        "captured_bytes": captured_bytes,
        "stdout_bytes": len(stdout_bytes),
        "stderr_bytes": len(stderr_bytes),
        "log_bytes": len(log_bytes),
        "output_sha256": _bytes_sha256(log_bytes),
        "output_truncated": len(log_bytes) >= max_output_bytes or total_output > max_output_bytes,
        "diagnostic_excerpt": excerpt,
        "log_tail": excerpt,
        "status": status,
    }


def _calculate_manifest_tree(
    base_dir: Path,
    spec: dict[str, Any],
    label: str,
    errors: list[str],
    checks: list[dict[str, Any]],
) -> dict[str, Any]:
    manifest_name = spec["manifest"]
    if not _is_safe_basename(manifest_name):
        errors.append(f"{label}:unsafe_manifest_name")
        return {"label": label, "manifest": manifest_name, "status": "failure", "files": []}
    manifest_path = base_dir / manifest_name
    expected_manifest_hash = spec["manifest_sha256"]
    expected_files = dict(spec["files"])
    before_errors = len(errors)
    manifest_hash = None
    parsed: dict[str, str] = {}
    if manifest_path.is_symlink() or not manifest_path.is_file():
        errors.append(f"{label}:missing_or_symlink_manifest")
    elif not base_dir.is_dir():
        errors.append(f"{label}:missing_directory")
    else:
        raw = manifest_path.read_bytes()
        manifest_hash = _bytes_sha256(raw)
        if manifest_hash != expected_manifest_hash:
            errors.append(f"{label}:manifest_sha256_mismatch")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{label}:manifest_not_utf8")
            text = ""
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                errors.append(f"{label}:blank_manifest_line:{lineno}")
                continue
            m = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
            if not m:
                errors.append(f"{label}:malformed_manifest_line:{lineno}")
                continue
            digest, name = m.groups()
            if not _is_safe_basename(name):
                errors.append(f"{label}:unsafe_manifest_entry:{lineno}")
                continue
            if name in parsed:
                errors.append(f"{label}:duplicate_manifest_entry:{name}")
            parsed[name] = digest
        if set(parsed) != set(expected_files):
            missing = sorted(set(expected_files) - set(parsed))
            extra = sorted(set(parsed) - set(expected_files))
            if missing:
                errors.append(f"{label}:missing_manifest_entries:" + ",".join(missing))
            if extra:
                errors.append(f"{label}:unexpected_manifest_entries:" + ",".join(extra))
        for name, expected_digest in sorted(expected_files.items()):
            file_path = base_dir / name
            manifest_digest = parsed.get(name)
            check: dict[str, Any] = {
                "label": label,
                "name": name,
                "expected_sha256": expected_digest,
                "manifest_sha256": manifest_digest,
            }
            if file_path.is_symlink() or not file_path.is_file():
                errors.append(f"{label}:missing_or_symlink_artifact:{name}")
                check["actual_sha256"] = None
                check["ok"] = False
            else:
                actual = _file_sha256(file_path)
                check["actual_sha256"] = actual
                check["ok"] = (
                    manifest_digest == expected_digest
                    and actual == expected_digest
                    and actual == manifest_digest
                )
                if manifest_digest != expected_digest:
                    errors.append(f"{label}:manifest_pin_mismatch:{name}")
                if actual != expected_digest:
                    errors.append(f"{label}:artifact_pin_mismatch:{name}")
                if actual != manifest_digest:
                    errors.append(f"{label}:artifact_manifest_mismatch:{name}")
            checks.append(check)
    result = {
        "label": label,
        "manifest": manifest_name,
        "manifest_sha256": manifest_hash,
        "expected_manifest_sha256": expected_manifest_hash,
        "status": "pass" if len(errors) == before_errors else "failure",
        "files": [c for c in checks if c["label"] == label],
    }
    if isinstance(spec.get("role"), str):
        result["role"] = spec["role"]
    if isinstance(spec.get("scope"), str):
        result["scope"] = spec["scope"]
    return result


def _verify_expected_pin_file(
    root: Path,
    spec: dict[str, Any],
    label: str,
    errors: list[str],
) -> dict[str, Any] | None:
    raw = spec.get("expected_pin_file")
    if raw is None:
        return None
    result: dict[str, Any] = {
        "label": label,
        "path": raw,
        "expected_sha256": spec["manifest_sha256"],
        "actual_sha256": None,
        "ok": False,
    }
    try:
        pin_path = _safe_relative(root, raw, f"boot_artifacts {label} expected_pin_file")
    except OrchestrationError:
        errors.append(f"expected_pin:{label}:unsafe_path")
        return result
    if pin_path.is_symlink() or not pin_path.is_file():
        errors.append(f"expected_pin:{label}:missing_or_symlink")
        return result
    actual = _file_sha256(pin_path)
    result["actual_sha256"] = actual
    if actual != spec["manifest_sha256"]:
        errors.append(f"expected_pin:{label}:manifest_pin_mismatch")
        return result
    result["ok"] = True
    return result


def _boot_preserve_paths(spec: dict[str, Any]) -> list[str]:
    paths = [spec["out_dir"]]
    for role_spec in [spec, *spec.get("archives", {}).values()]:
        if isinstance(role_spec, dict) and isinstance(role_spec.get("expected_pin_file"), str):
            paths.append(role_spec["expected_pin_file"])
    current = spec.get("current")
    if isinstance(current, dict) and isinstance(current.get("expected_pin_file"), str):
        paths.append(current["expected_pin_file"])
    return sorted(set(paths))


def verify_boot_artifacts(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed validation of pinned preserved/current boot/out artifacts and archives."""
    spec = config["boot_artifacts"]
    out_dir = _safe_relative(root, spec["out_dir"], "boot_artifacts.out_dir")
    if not _is_safe_basename(spec["manifest"]):
        return {
            "status": "failure",
            "reason": "unsafe_manifest_name",
            "scope": spec.get("scope", BOOT_SCOPE),
            "current_source_rebuild": False,
            "files": [],
            "errors": ["unsafe_manifest_name"],
        }
    archives = spec.get("archives", {})
    current = spec.get("current")
    errors: list[str] = _boot_role_pin_collision_errors(spec)
    checks: list[dict[str, Any]] = []
    expected_entries: set[str] = {spec["manifest"]} | set(spec["files"]) | set(archives)
    for arch_name, arch_spec in archives.items():
        expected_entries.add(f"{arch_name}/{arch_spec['manifest']}")
        for fname in arch_spec["files"]:
            expected_entries.add(f"{arch_name}/{fname}")
    if current is not None:
        current_dir = current["dir"]
        expected_entries.add(current_dir)
        expected_entries.add(f"{current_dir}/{current['manifest']}")
        for fname in current["files"]:
            expected_entries.add(f"{current_dir}/{fname}")
    actual_entries: list[str] = []
    if not out_dir.is_dir() or out_dir.is_symlink():
        errors.append("missing_or_symlink_boot_out_dir")
    else:
        for dirpath, dirnames, filenames in os.walk(out_dir, followlinks=False):
            base = Path(dirpath)
            for d in list(dirnames):
                p = base / d
                rel = p.relative_to(out_dir).as_posix()
                actual_entries.append(rel)
                if p.is_symlink():
                    errors.append(f"symlink_boot_entry:{rel}")
                elif rel not in expected_entries:
                    errors.append(f"unexpected_boot_entry:{rel}")
            for f in filenames:
                p = base / f
                rel = p.relative_to(out_dir).as_posix()
                actual_entries.append(rel)
                if p.is_symlink():
                    errors.append(f"symlink_boot_entry:{rel}")
                elif rel not in expected_entries:
                    errors.append(f"unexpected_boot_entry:{rel}")
        for expected in sorted(expected_entries):
            if expected not in actual_entries:
                # Directories may not carry a separate marker, but files are handled below.
                if "/" not in expected and expected in archives:
                    errors.append(f"missing_archive_dir:{expected}")
    top_result = _calculate_manifest_tree(out_dir, spec, "boot/out", errors, checks)
    expected_pin_files: list[dict[str, Any]] = []
    top_pin = _verify_expected_pin_file(root, spec, "boot/out", errors)
    if top_pin is not None:
        expected_pin_files.append(top_pin)
    current_result = None
    if current is not None:
        current_dir = current["dir"]
        current_path = out_dir / current_dir
        if current_path.is_symlink() or not current_path.is_dir():
            errors.append(f"current:{current_dir}:missing_or_symlink_directory")
            current_result = {
                "label": current_dir,
                "manifest": current["manifest"],
                "manifest_sha256": None,
                "expected_manifest_sha256": current["manifest_sha256"],
                "status": "failure",
                "files": [],
            }
        else:
            current_result = _calculate_manifest_tree(
                current_path, current, current_dir, errors, checks
            )
        current_pin = _verify_expected_pin_file(root, current, current_dir, errors)
        if current_pin is not None:
            expected_pin_files.append(current_pin)
    archive_results = []
    for arch_name, arch_spec in sorted(archives.items()):
        arch_dir = out_dir / arch_name
        if arch_dir.is_symlink() or not arch_dir.is_dir():
            errors.append(f"archive:{arch_name}:missing_or_symlink_directory")
            archive_results.append({
                "label": arch_name,
                "manifest": arch_spec["manifest"],
                "status": "failure",
                "files": [],
            })
            continue
        archive_results.append(
            _calculate_manifest_tree(arch_dir, arch_spec, arch_name, errors, checks)
        )
        arch_pin = _verify_expected_pin_file(root, arch_spec, arch_name, errors)
        if arch_pin is not None:
            expected_pin_files.append(arch_pin)
    result = {
        "status": "pass" if not errors else "failure",
        "reason": "verified" if not errors else ";".join(errors),
        "scope": spec.get("scope", BOOT_SCOPE),
        "current_source_rebuild": False,
        "historical_artifacts_only": False,
        "out_dir": str(out_dir),
        "manifest": spec["manifest"],
        "manifest_sha256": top_result["manifest_sha256"],
        "expected_manifest_sha256": spec["manifest_sha256"],
        "verified_entries": sorted(actual_entries),
        "files": checks,
        "current": current_result,
        "archives": archive_results,
        "expected_pin_files": expected_pin_files,
        "errors": errors,
    }
    if isinstance(spec.get("preserved_role"), str):
        result["preserved_role"] = spec["preserved_role"]
    return result


def _prepare_run_scratch(scratch_root: Path, prefix: str) -> tuple[Path, dict[str, Any]]:
    original = Path(scratch_root)
    if original.is_symlink():
        raise OrchestrationError(f"scratch root must not be a symlink: {original}")
    scratch_root = _check_contained_in_bloodos_root(original, "scratch root")
    existed = scratch_root.exists()
    if existed:
        if not scratch_root.is_dir():
            raise OrchestrationError(f"scratch root exists but is not a directory: {scratch_root}")
        mode_before = stat.S_IMODE(scratch_root.stat().st_mode)
        created_by_run = False
        chmod_applied = False
    else:
        scratch_root.mkdir(parents=True, exist_ok=True)
        if scratch_root.is_symlink():
            raise OrchestrationError(f"scratch root became symlink: {scratch_root}")
        os.chmod(scratch_root, 0o700)
        mode_before = None
        created_by_run = True
        chmod_applied = True
    run_dir = Path(tempfile.mkdtemp(prefix=prefix, dir=str(scratch_root))).resolve()
    if run_dir.is_symlink() or not _is_within(scratch_root, run_dir):
        shutil.rmtree(run_dir, ignore_errors=True)
        raise OrchestrationError(f"created run dir escapes scratch root: {run_dir}")
    os.chmod(run_dir, 0o700)
    ownership = {
        "scratch_root_existed_before": existed,
        "scratch_root_created_by_run": created_by_run,
        "scratch_root_chmod_applied": chmod_applied,
        "scratch_root_mode_before": oct(mode_before) if mode_before is not None else None,
    }
    return run_dir, ownership


def _cleanup_run_dir(run_dir: Path, scratch_root: Path, ownership: dict[str, Any]) -> dict[str, Any]:
    error = None
    try:
        root_real = _check_contained_in_bloodos_root(Path(scratch_root), "scratch root")
        if run_dir.is_symlink() or not _is_within(root_real, run_dir.resolve()):
            raise OrchestrationError(f"refusing cleanup outside scratch root: {run_dir}")
        if run_dir.exists():
            shutil.rmtree(run_dir)
    except (OSError, OrchestrationError) as exc:
        error = f"{type(exc).__name__}: {exc}"
    removed = not run_dir.exists()
    origin_created = bool(ownership.get("scratch_root_created_by_run"))
    root_removed_by_run = False
    if removed and origin_created:
        try:
            if scratch_root.is_dir() and not any(scratch_root.iterdir()):
                scratch_root.rmdir()
            root_removed_by_run = not scratch_root.exists()
        except OSError as exc:
            error = error or f"{type(exc).__name__}: {exc}"
        if not root_removed_by_run and error is None:
            error = "scratch_root_not_removed"
    root_exists_after = scratch_root.exists()
    mode_after = None
    if root_exists_after and scratch_root.is_dir():
        mode_after = oct(stat.S_IMODE(scratch_root.stat().st_mode))
    preserved_existing = bool(
        ownership.get("scratch_root_existed_before")
        and root_exists_after
        and mode_after == ownership.get("scratch_root_mode_before")
    )
    return {
        **ownership,
        "run_dir": str(run_dir),
        "run_dir_removed": removed,
        "scratch_root_exists_after": root_exists_after,
        "scratch_root_mode_after": mode_after,
        "scratch_root_removed_by_run": root_removed_by_run,
        "scratch_root_preserved_existing": preserved_existing,
        "error": error,
    }


def _execute_suite(
    suite: dict[str, Any],
    *,
    root: Path,
    config: dict[str, Any],
    run_dir: Path,
    blood: str,
    llvm_bin: str,
    toolchain: str,
    timeout_override: float | None,
    max_tail_chars: int,
    deadline: float,
    config_sha256: str,
    orchestrator_sha256: str,
    git_head: str | None,
) -> dict[str, Any]:
    start = time.monotonic()
    bounds = config["bounds"]
    max_timeout = float(bounds["max_timeout_s"])
    suite_timeout = float(suite.get("timeout_s", bounds["default_timeout_s"]))
    if timeout_override is not None:
        if timeout_override <= 0 or timeout_override > max_timeout:
            raise OrchestrationError(f"timeout override must be in (0, {max_timeout}]")
        suite_timeout = min(suite_timeout, timeout_override)
    suite_timeout = min(suite_timeout, max_timeout)
    suite_deadline = min(start + suite_timeout, deadline)
    effective_timeout = max(0.0, suite_deadline - start)

    result: dict[str, Any] = {
        "suite_id": suite["id"],
        "title": suite["title"],
        "kind": suite["kind"],
        "scope": suite.get("scope", "unspecified_scope"),
        "status": "failure",
        "reason": "",
        "duration_ms": 0.0,
        "timeout_s": suite_timeout,
        "effective_timeout_s": round(effective_timeout, 3),
        "prerequisites": [],
        "steps": [],
        "source_integrity": None,
        "input_freshness": {
            "config_sha256": config_sha256,
            "orchestrator_sha256": orchestrator_sha256,
            "git_head": git_head,
        },
        "scratch_removed": True,
    }

    prereqs = []
    missing_required = []
    missing_optional = []
    try:
        for name in suite.get("required_prerequisites", []):
            p = resolve_prerequisite(name, root, blood, llvm_bin, toolchain)
            p["required"] = True
            prereqs.append(p)
            if not p["available"]:
                missing_required.append(name)
        for name in suite.get("optional_prerequisites", []):
            p = resolve_prerequisite(name, root, blood, llvm_bin, toolchain)
            p["required"] = False
            prereqs.append(p)
            if not p["available"]:
                missing_optional.append(name)
    except OrchestrationError as exc:
        result["prerequisites"] = prereqs
        result["status"] = "blocked"
        result["reason"] = f"invalid_prerequisite:{exc}"
        result["duration_ms"] = round((time.monotonic() - start) * 1000, 2)
        return result
    result["prerequisites"] = prereqs
    if missing_required:
        result["status"] = "blocked"
        result["reason"] = "required_prerequisite_missing:" + ",".join(missing_required)
        result["duration_ms"] = round((time.monotonic() - start) * 1000, 2)
        return result
    if missing_optional:
        result["status"] = "skipped"
        result["reason"] = "optional_prerequisite_missing:" + ",".join(missing_optional)
        result["duration_ms"] = round((time.monotonic() - start) * 1000, 2)
        return result

    if suite["kind"] == "boot_artifact_integrity":
        preserve_paths = suite.get("preserve_paths", [])
        before_integrity = tree_hash(root, preserve_paths) if preserve_paths else None
        verify = verify_boot_artifacts(root, config)
        result["boot_verification"] = verify
        result["status"] = verify["status"]
        result["reason"] = verify["reason"]
        if before_integrity is not None:
            after_integrity = tree_hash(root, preserve_paths)
            integrity_ok = before_integrity == after_integrity
            result["source_integrity"] = {
                "paths": preserve_paths,
                "before_sha256": before_integrity["sha256"],
                "after_sha256": after_integrity["sha256"],
                "unchanged": integrity_ok,
                "bytes": before_integrity["bytes"],
            }
            result["input_freshness"].update({
                "preserve_paths": preserve_paths,
                "source_before_sha256": before_integrity["sha256"],
                "source_after_sha256": after_integrity["sha256"],
                "source_unchanged": integrity_ok,
                "boot_manifest_sha256": verify.get("manifest_sha256"),
                "boot_scope": verify.get("scope"),
            })
            if not integrity_ok:
                result["status"] = "failure"
                result["reason"] = result["reason"] + ";source_tree_modified"
        result["scratch_removed"] = True
        result["duration_ms"] = round((time.monotonic() - start) * 1000, 2)
        return result

    preserve_paths = suite.get("preserve_paths", [])
    before_integrity = tree_hash(root, preserve_paths) if preserve_paths else None
    if before_integrity is not None:
        result["input_freshness"].update({
            "preserve_paths": preserve_paths,
            "source_before_sha256": before_integrity["sha256"],
            "source_bytes": before_integrity["bytes"],
        })
    if run_dir.is_symlink():
        raise OrchestrationError(f"run_dir must not be a symlink: {run_dir}")
    run_dir_real = _check_contained_in_bloodos_root(run_dir, "run_dir")
    suite_root = run_dir_real / suite["id"]
    if suite_root.is_symlink():
        raise OrchestrationError(f"suite scratch must not be a symlink: {suite_root}")
    suite_root.mkdir(parents=True, exist_ok=False)
    os.chmod(suite_root, 0o700)
    repo_root = suite_root / "repo"
    cache_dir = suite_root / "cache"
    db_dir = suite_root / "db"
    pkgcache_dir = suite_root / "pkgcache"
    tmp_dir = suite_root / "tmp"
    home_dir = suite_root / "home"
    for d in (repo_root, cache_dir, db_dir, pkgcache_dir, tmp_dir, home_dir):
        d.mkdir(parents=True, exist_ok=True)
    for d in (cache_dir, db_dir, pkgcache_dir, tmp_dir, home_dir):
        os.chmod(d, 0o700)
    isolated_bloodos = repo_root / BLOODOS_DIRNAME
    for sub in (BLOODOS_TMP, BLOODOS_CACHE, BLOODOS_WORK, "toolchains"):
        subdir = isolated_bloodos / sub
        subdir.mkdir(parents=True, exist_ok=True)
        os.chmod(subdir, 0o700)
    if isolated_bloodos.is_symlink() or not _is_within(repo_root.resolve(), isolated_bloodos.resolve()):
        raise OrchestrationError(f"isolated workspace .bloodos escapes repo copy: {isolated_bloodos}")
    suite_root_real = suite_root.resolve()
    _check_contained_in_bloodos_root(suite_root_real, "suite scratch")
    if not _is_within(run_dir_real, suite_root_real):
        raise OrchestrationError(f"suite scratch escapes run_dir: {suite_root}")

    workspace_root = repo_root.resolve()
    work_rel = suite["copies"][0]
    git_dir = str(root / ".git") if (root / ".git").exists() else ""
    ctx = {
        "root": str(root),
        "scratch": str(run_dir_real),
        "suite_root": str(suite_root_real),
        "workspace_root": str(workspace_root),
        "repo": str(repo_root.resolve()),
        "bloodos": str((repo_root / BLOODOS_DIRNAME).resolve()),
        "work": str((repo_root / work_rel).resolve(strict=False)),
        "cache": str(cache_dir.resolve()),
        "db": str(db_dir.resolve()),
        "pkgcache": str(pkgcache_dir.resolve()),
        "tmp": str(tmp_dir.resolve()),
        "home": str(home_dir.resolve()),
        "blood": blood,
        "llvm_bin": llvm_bin,
        "toolchain": toolchain,
        "python": sys.executable,
        "git_dir": git_dir,
        "git_head": git_head or "",
    }
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "HOME": str(home_dir.resolve()),
        "TMPDIR": str(tmp_dir.resolve()),
        "BLOODOS_WORKSPACE_ROOT": str(workspace_root),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    # Preserve verified heavy-job scope markers/serial env for nested boot/test.sh
    # gate checks; children still validate their own cgroup scope before trusting them.
    for heavy_env in (
        "BLOODOS_HEAVY_SERIAL",
        "BLOODOS_BUILD_JOBS",
        "MAKEFLAGS",
        "MFLAGS",
        "CMAKE_BUILD_PARALLEL_LEVEL",
        "CARGO_BUILD_JOBS",
        "GOMAXPROCS",
    ):
        if heavy_env in os.environ:
            env[heavy_env] = os.environ[heavy_env]
    for path_item in suite.get("prepend_path", []):
        expanded = _expand(path_item, ctx)
        env["PATH"] = expanded + os.pathsep + env["PATH"]
    for key, value in suite.get("env", {}).items():
        env[key] = _expand(str(value), ctx)
    env.setdefault("BLOODOS_TOOLCHAIN", toolchain)
    if "BLOODOS_TOOLCHAIN" not in env or not env["BLOODOS_TOOLCHAIN"]:
        env["BLOODOS_TOOLCHAIN"] = toolchain
    toolchain_env = env.get("BLOODOS_TOOLCHAIN")
    if toolchain_env:
        tc_path = Path(toolchain_env)
        if tc_path.is_absolute():
            _check_contained_in_bloodos_root(tc_path, "BLOODOS_TOOLCHAIN")
    # Always pin the isolated copy root, even if caller HOME/TMPDIR point elsewhere.
    env["BLOODOS_WORKSPACE_ROOT"] = str(workspace_root)
    if git_dir and "GIT_DIR" not in env:
        env["GIT_DIR"] = git_dir

    cleanup_ok = True
    try:
        copied = _copy_into_scratch(root, repo_root, suite["copies"])
        result["copied_paths"] = copied
        setup_dirs = suite.get("setup_dirs", [])
        created_dirs = []
        for template in setup_dirs:
            expanded = _expand(template, ctx)
            p = Path(expanded).resolve(strict=False)
            try:
                p.relative_to(suite_root_real)
            except ValueError as exc:
                raise OrchestrationError(f"setup_dir escapes suite scratch: {template!r}") from exc
            p.mkdir(parents=True, exist_ok=True)
            if not _is_within(suite_root_real, p.resolve()):
                raise OrchestrationError(f"setup_dir symlink escape: {template!r}")
            os.chmod(p, 0o700)
            created_dirs.append(str(p))
        if created_dirs:
            result["setup_dirs_created"] = created_dirs
        cwd = Path(_expand(suite["workdir"], ctx)).resolve()
        if not _is_within(suite_root_real, cwd):
            raise OrchestrationError(f"{suite['id']}: workdir escapes suite scratch: {cwd}")
        if not cwd.is_dir():
            raise OrchestrationError(f"{suite['id']}: workdir missing after copy: {cwd}")
        logs_dir = suite_root_real / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        steps = suite["steps"]
        for idx, step in enumerate(steps):
            now = time.monotonic()
            remaining_suite = suite_deadline - now
            remaining_global = deadline - now
            remaining = min(remaining_suite, remaining_global)
            if remaining <= 0.01:
                result["status"] = "failure"
                result["reason"] = (
                    "global_deadline_exhausted" if remaining_global <= 0.01 else "suite_deadline_exhausted"
                )
                result["steps_not_run_after_deadline"] = [s["name"] for s in steps[idx:]]
                break
            requested = float(step.get("timeout_s", suite_timeout))
            step_timeout = min(requested, suite_timeout, remaining, max_timeout)
            if timeout_override is not None:
                step_timeout = min(step_timeout, timeout_override)
            step_timeout = max(0.01, step_timeout)
            log_path = logs_dir / f"{idx:02d}-{step['name']}.log"
            step_result = _run_step(
                step,
                cwd=cwd,
                env=env,
                log_path=log_path,
                timeout_s=step_timeout,
                max_output_bytes=int(bounds["max_output_bytes"]),
                max_tail_chars=max_tail_chars,
                ctx=ctx,
            )
            result["steps"].append(step_result)
            if step_result["status"] != "pass":
                result["status"] = "failure"
                if step_result["timed_out"]:
                    result["reason"] = f"step_timeout:{step['name']}"
                elif step_result["launch_error"]:
                    result["reason"] = f"step_launch_error:{step['name']}"
                elif step_result.get("output_limit_exceeded"):
                    result["reason"] = f"step_output_limit_exceeded:{step['name']}"
                else:
                    result["reason"] = f"step_failed:{step['name']}:exit={step_result['exit_code']}"
                skipped_steps = [s["name"] for s in steps[idx + 1 :]]
                if skipped_steps:
                    result["steps_not_run_after_failure"] = skipped_steps
                break
        if not result["reason"]:
            now = time.monotonic()
            if now > deadline + 0.02:
                result["status"] = "failure"
                result["reason"] = "global_deadline_exceeded"
            elif now > suite_deadline + 0.02:
                result["status"] = "failure"
                result["reason"] = "suite_deadline_exceeded"
            else:
                result["status"] = "pass"
                result["reason"] = "all_steps_passed"
    except OrchestrationError as exc:
        result["status"] = "failure"
        result["reason"] = f"orchestration_error:{exc}"
    finally:
        if before_integrity is not None:
            after_integrity = tree_hash(root, preserve_paths)
            integrity_ok = before_integrity == after_integrity
            result["source_integrity"] = {
                "paths": preserve_paths,
                "before_sha256": before_integrity["sha256"],
                "after_sha256": after_integrity["sha256"],
                "unchanged": integrity_ok,
                "bytes": before_integrity["bytes"],
            }
            result["input_freshness"].update({
                "preserve_paths": preserve_paths,
                "source_before_sha256": before_integrity["sha256"],
                "source_after_sha256": after_integrity["sha256"],
                "source_unchanged": integrity_ok,
                "source_bytes": before_integrity["bytes"],
            })
            if not integrity_ok:
                result["status"] = "failure"
                result["reason"] = (result["reason"] + ";" if result["reason"] else "") + "source_tree_modified"
        try:
            if suite_root.is_symlink() or not _is_within(run_dir_real, suite_root.resolve()):
                raise OrchestrationError(f"refusing unsafe suite scratch cleanup: {suite_root}")
            shutil.rmtree(suite_root)
        except (OSError, OrchestrationError):
            cleanup_ok = False
        result["scratch_removed"] = cleanup_ok and not suite_root.exists() and not suite_root.is_symlink()
        if not result["scratch_removed"]:
            result["status"] = "failure"
            result["reason"] = (result["reason"] + ";" if result["reason"] else "") + "scratch_cleanup_failed"
    result["duration_ms"] = round((time.monotonic() - start) * 1000, 2)
    return result


def _summary_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"pass": 0, "failure": 0, "blocked": 0, "skipped": 0}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {
        "pass": counts["pass"],
        "failure": counts["failure"],
        "blocked": counts["blocked"],
        "skipped": counts["skipped"],
        "total": len(results),
    }


def _overall_status(counts: dict[str, int]) -> str:
    if counts["failure"] > 0:
        return "failure"
    if counts["blocked"] > 0:
        return "blocked"
    if counts["pass"] == 0 and counts["skipped"] > 0:
        return "skipped"
    return "pass"


def run_orchestration(
    root: Path,
    config: dict[str, Any],
    *,
    suite_ids: list[str] | None,
    select_all: bool,
    scratch_root_override: str | None,
    timeout_override: float | None,
    blood: str,
    llvm_bin: str,
    toolchain: str,
    output_path: Path | None,
    log_path: Path | None,
    invocation: list[str],
    config_path: Path | None = None,
) -> dict[str, Any]:
    suites = config["suites"]
    by_id = {s["id"]: s for s in suites}
    if suite_ids:
        unknown = [s for s in suite_ids if s not in by_id]
        if unknown:
            raise OrchestrationError(f"unknown suites: {unknown}")
        selected = [by_id[s] for s in dict.fromkeys(suite_ids)]
    elif select_all:
        selected = list(suites)
    else:
        selected = [s for s in suites if s.get("default_enabled")]
    if not selected:
        raise OrchestrationError("no suites selected")
    bounds = config["bounds"]
    if timeout_override is not None:
        if timeout_override <= 0 or timeout_override > float(bounds["max_timeout_s"]):
            raise OrchestrationError(f"timeout override must be in (0, {bounds['max_timeout_s']}]")
    scratch_root = _resolve_scratch_root(root, config, scratch_root_override)
    run_dir, ownership = _prepare_run_scratch(scratch_root, "run-")
    max_total = float(bounds["max_total_duration_s"])
    max_tail_chars = int(bounds.get("max_log_tail_chars", 8000))
    cfg_path = config_path or (root / "coordination" / "orchestration.json")
    if not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    config_sha256 = _file_sha256(cfg_path)
    orchestrator_sha256 = _file_sha256(Path(__file__).resolve())
    git_head = _current_git_head(root)
    started = time.monotonic()
    deadline = started + max_total
    results: list[dict[str, Any]] = []
    selected_source_paths = sorted({
        rel for suite in selected for rel in suite.get("preserve_paths", [])
    })
    source_before = _source_identities(root, selected_source_paths)
    try:
        for suite in selected:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0.02:
                results.append({
                    "suite_id": suite["id"],
                    "title": suite["title"],
                    "kind": suite["kind"],
                    "scope": suite.get("scope", "unspecified_scope"),
                    "status": "blocked",
                    "reason": "global_time_budget_exhausted",
                    "duration_ms": 0.0,
                    "timeout_s": 0.0,
                    "effective_timeout_s": 0.0,
                    "prerequisites": [],
                    "steps": [],
                    "source_integrity": None,
                    "input_freshness": {
                        "config_sha256": config_sha256,
                        "orchestrator_sha256": orchestrator_sha256,
                        "git_head": git_head,
                    },
                    "scratch_removed": True,
                })
                continue
            suite_obj = dict(suite)
            suite_obj["timeout_s"] = min(
                float(suite.get("timeout_s", bounds["default_timeout_s"])),
                remaining,
                float(bounds["max_timeout_s"]),
            )
            results.append(_execute_suite(
                suite_obj,
                root=root,
                config=config,
                run_dir=run_dir,
                blood=blood,
                llvm_bin=llvm_bin,
                toolchain=toolchain,
                timeout_override=timeout_override,
                max_tail_chars=max_tail_chars,
                deadline=deadline,
                config_sha256=config_sha256,
                orchestrator_sha256=orchestrator_sha256,
                git_head=git_head,
            ))
    finally:
        scratch_info = _cleanup_run_dir(run_dir, scratch_root, ownership)
    source_after = _source_identities(root, selected_source_paths)
    source_identity_record = _source_identity_record(source_before, source_after)
    counts = _summary_counts(results)
    overall = _overall_status(counts)
    source_unchanged = source_identity_record["unchanged"]
    if not source_unchanged:
        overall = "failure"
    if not scratch_info["run_dir_removed"] or scratch_info.get("error"):
        overall = "failure"
        counts["failure"] += 1
    summary = {
        "schema": SCHEMA_VERSION,
        "type": "orchestration_summary",
        "mode": "run",
        "orchestrator_version": ORCHESTRATOR_VERSION,
        "config_version": config.get("config_version"),
        "timestamp_utc": _utc_now(),
        "invocation": invocation,
        "root": str(root),
        "input_profile": detect_input_profile(root, config),
        "input_freshness": {
            "config_sha256": config_sha256,
            "orchestrator_sha256": orchestrator_sha256,
            "git_head": git_head,
        },
        "source_identities": source_identity_record,
        "bounds": {
            "max_total_duration_s": max_total,
            "max_timeout_s": bounds["max_timeout_s"],
            "max_output_bytes": bounds["max_output_bytes"],
            "total_duration_ms": round((time.monotonic() - started) * 1000, 2),
        },
        "scratch": {
            "root": str(scratch_root),
            **scratch_info,
        },
        "selection": [s["id"] for s in selected],
        "results": results,
        "source_tree_preserved": source_unchanged and all(
            (r.get("source_integrity") is None or r["source_integrity"]["unchanged"])
            for r in results
        ),
        "summary": counts,
        "overall_status": overall,
    }
    if not summary["scratch"]["run_dir_removed"] or summary["scratch"].get("error"):
        summary["reason"] = "scratch_cleanup_failed"
    elif not source_unchanged:
        summary["reason"] = "source_identities_changed_during_run"
    _write_outputs(summary, output_path, log_path)
    return summary


def _write_fixture_boot(
    fixture_root: Path,
    files: dict[str, bytes] | None = None,
    *,
    include_archive: bool = False,
    include_current: bool = False,
    include_pin_files: bool = False,
) -> dict[str, Any]:
    out = fixture_root / "boot/out"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    files = files or {"boot-image.elf": b"boot-image-payload", "kernel-payload.elf": b"kernel-payload"}

    def write_tree(tree_dir: Path, payloads: dict[str, bytes]) -> tuple[bytes, dict[str, str]]:
        tree_dir.mkdir(parents=True, exist_ok=True)
        lines = []
        pins: dict[str, str] = {}
        for name, data in sorted(payloads.items()):
            (tree_dir / name).write_bytes(data)
            digest = _bytes_sha256(data)
            pins[name] = digest
            lines.append(f"{digest}  {name}")
        manifest = ("\n".join(lines) + "\n").encode("utf-8")
        (tree_dir / "SHA256SUMS").write_bytes(manifest)
        return manifest, pins

    top_manifest, top_pins = write_tree(out, dict(files))
    boot_cfg: dict[str, Any] = {
        "out_dir": "boot/out",
        "manifest": "SHA256SUMS",
        "manifest_sha256": _bytes_sha256(top_manifest),
        "files": top_pins,
        "archives": {},
        "scope": BOOT_SCOPE,
        "preserved_role": "preserved_fixture_role",
    }
    if include_pin_files:
        pin_path = fixture_root / "boot/expected-sha256sums"
        pin_path.write_bytes(top_manifest)
        boot_cfg["expected_pin_file"] = "boot/expected-sha256sums"
    if include_archive:
        archive_name = "legacy-v1"
        archive_payloads = {name: b"legacy-v1:" + data for name, data in files.items()}
        archive_manifest, archive_pins = write_tree(out / archive_name, archive_payloads)
        boot_cfg["archives"][archive_name] = {
            "manifest": "SHA256SUMS",
            "manifest_sha256": _bytes_sha256(archive_manifest),
            "files": archive_pins,
        }
    if include_current:
        current_dir = "v3"
        current_payloads = {name: b"v3-current:" + data for name, data in files.items()}
        current_manifest, current_pins = write_tree(out / current_dir, current_payloads)
        current_cfg: dict[str, Any] = {
            "dir": current_dir,
            "role": "fixture_current_candidate_not_independently_verified",
            "scope": "fixture_local_candidate_artifacts_only",
            "manifest": "SHA256SUMS",
            "manifest_sha256": _bytes_sha256(current_manifest),
            "files": current_pins,
        }
        if include_pin_files:
            current_pin = fixture_root / "boot/expected-sha256sums.v3"
            current_pin.write_bytes(current_manifest)
            current_cfg["expected_pin_file"] = "boot/expected-sha256sums.v3"
        boot_cfg["current"] = current_cfg
    return {
        "schema": 1,
        "type": "orchestration_config",
        "bounds": {
            "default_timeout_s": 5,
            "max_timeout_s": 10,
            "max_total_duration_s": 30,
            "max_output_bytes": 100000,
            "max_log_tail_chars": 4000,
        },
        "boot_artifacts": boot_cfg,
    }


def run_self_test(
    root: Path,
    config: dict[str, Any],
    *,
    scratch_root_override: str | None,
    output_path: Path | None,
    log_path: Path | None,
    invocation: list[str],
    blood: str,
    llvm_bin: str,
    toolchain: str,
) -> dict[str, Any]:
    """Exercise statuses, deadlines, live output limits, diagnostics, isolation, scratch ownership, and boot faults."""
    bounds = config["bounds"]
    scratch_root = _resolve_scratch_root(root, config, scratch_root_override)
    run_dir, ownership = _prepare_run_scratch(scratch_root, "self-test-")
    cfg_path = root / "coordination" / "orchestration.json"
    config_sha256 = _file_sha256(cfg_path)
    orchestrator_sha256 = _file_sha256(Path(__file__).resolve())
    git_head = _current_git_head(root)
    checks: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    started = time.monotonic()
    max_tail_chars = int(bounds.get("max_log_tail_chars", 8000))
    self_test_paths = _boot_preserve_paths(config["boot_artifacts"])
    source_before = _source_identities(root, self_test_paths)
    try:
        fixture_root = run_dir / "fixture"
        for name in ("fake-pass", "fake-fail", "fake-mutate"):
            d = fixture_root / "components" / name
            d.mkdir(parents=True, exist_ok=True)
            (d / "source.txt").write_text("original\n", encoding="utf-8")
        fake_deadline = time.monotonic() + 30.0
        fake_suites = [
            {
                "id": "self-pass",
                "title": "synthetic passing suite",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/fake-pass"],
                "preserve_paths": ["components/fake-pass"],
                "workdir": "{repo}/components/fake-pass",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "print-pass", "argv": ["{python}", "-c", "print('self-pass')"]}],
            },
            {
                "id": "self-failure",
                "title": "synthetic failing suite",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/fake-fail"],
                "preserve_paths": ["components/fake-fail"],
                "workdir": "{repo}/components/fake-fail",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "exit-7", "argv": ["{python}", "-c", "import sys; sys.exit(7)"]}],
            },
            {
                "id": "self-blocked",
                "title": "synthetic blocked suite",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/fake-fail"],
                "preserve_paths": ["components/fake-fail"],
                "workdir": "{repo}/components/fake-fail",
                "required_prerequisites": ["tool:__bloodos_missing_required_tool__"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "must-not-run", "argv": ["{python}", "-c", "raise SystemExit(0)"]}],
            },
            {
                "id": "self-skipped",
                "title": "synthetic skipped suite",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/fake-pass"],
                "preserve_paths": ["components/fake-pass"],
                "workdir": "{repo}/components/fake-pass",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": ["tool:__bloodos_missing_optional_tool__"],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "must-not-run", "argv": ["{python}", "-c", "raise SystemExit(0)"]}],
            },
            {
                "id": "self-timeout",
                "title": "synthetic bounded timeout suite",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/fake-pass"],
                "preserve_paths": ["components/fake-pass"],
                "workdir": "{repo}/components/fake-pass",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 0.25,
                "env": {},
                "steps": [{"name": "sleep-past-bound", "argv": ["{python}", "-c", "import time; time.sleep(5)"]}],
            },
            {
                "id": "self-source-preserved",
                "title": "synthetic mutation-in-copy isolation suite",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/fake-mutate"],
                "preserve_paths": ["components/fake-mutate"],
                "workdir": "{repo}/components/fake-mutate",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "mutate-copy-only", "argv": ["{python}", "-c", "from pathlib import Path; Path('source.txt').write_text('mutated\\n')"]}],
            },
        ]
        expected_outcomes = {
            "self-pass": ("pass", None),
            "self-failure": ("failure", "step_failed:exit-7:exit=7"),
            "self-blocked": ("blocked", "required_prerequisite_missing:tool:__bloodos_missing_required_tool__"),
            "self-skipped": ("skipped", "optional_prerequisite_missing:tool:__bloodos_missing_optional_tool__"),
            "self-timeout": ("failure", "step_timeout:sleep-past-bound"),
            "self-source-preserved": ("pass", "all_steps_passed"),
        }
        timeout_start = time.monotonic()
        for suite in fake_suites:
            res = _execute_suite(
                suite,
                root=fixture_root,
                config=config,
                run_dir=run_dir,
                blood=blood,
                llvm_bin=llvm_bin,
                toolchain=toolchain,
                timeout_override=None,
                max_tail_chars=max_tail_chars,
                deadline=fake_deadline,
                config_sha256=config_sha256,
                orchestrator_sha256=orchestrator_sha256,
                git_head=git_head,
            )
            results.append(res)
            exp_status, exp_reason = expected_outcomes[suite["id"]]
            reason_ok = exp_reason is None or res["reason"] == exp_reason
            status_ok = res["status"] == exp_status
            integrity_ok = True
            if suite["id"] == "self-source-preserved":
                integrity_ok = bool(res.get("source_integrity") and res["source_integrity"]["unchanged"])
            if res["status"] == "pass":
                integrity_ok = integrity_ok and res.get("source_integrity", {}).get("unchanged", True)
            checks.append({
                "name": suite["id"],
                "expected_status": exp_status,
                "observed_status": res["status"],
                "expected_reason": exp_reason,
                "observed_reason": res["reason"],
                "passed": bool(status_ok and reason_ok and integrity_ok and res.get("scratch_removed")),
            })
        timeout_elapsed = time.monotonic() - timeout_start

        # Cumulative deadline across multiple steps must fail, not pass.
        budget_suite = {
            "id": "self-budget-overrun",
            "title": "synthetic cumulative deadline",
            "kind": "isolated_copy_commands",
            "default_enabled": True,
            "scope": "synthetic_test_only",
            "copies": ["components/fake-pass"],
            "preserve_paths": ["components/fake-pass"],
            "workdir": "{repo}/components/fake-pass",
            "required_prerequisites": ["tool:python3"],
            "optional_prerequisites": [],
            "timeout_s": 0.4,
            "env": {},
            "steps": [
                {"name": "step-a", "argv": ["{python}", "-c", "import time; time.sleep(0.25)"]},
                {"name": "step-b", "argv": ["{python}", "-c", "import time; time.sleep(0.25)"]},
            ],
        }
        budget_start = time.monotonic()
        budget_res = _execute_suite(
            budget_suite,
            root=fixture_root,
            config=config,
            run_dir=run_dir,
            blood=blood,
            llvm_bin=llvm_bin,
            toolchain=toolchain,
            timeout_override=None,
            max_tail_chars=max_tail_chars,
            deadline=budget_start + 0.4,
            config_sha256=config_sha256,
            orchestrator_sha256=orchestrator_sha256,
            git_head=git_head,
        )
        results.append(budget_res)
        checks.append({
            "name": "cumulative-deadline-fails-closed",
            "expected_status": "failure",
            "observed_status": budget_res["status"],
            "observed_reason": budget_res["reason"],
            "passed": budget_res["status"] == "failure"
            and budget_res["duration_ms"] <= 1000
            and ("deadline" in budget_res["reason"] or budget_res["reason"].startswith("step_timeout")),
        })

        # Live output limit: large writer is stopped while running, bounded capture.
        big_script = (
            "import sys; sys.stdout.write('A'*2000000); sys.stdout.flush()"
        )
        log_big = run_dir / "big-output.log"
        big_start = time.monotonic()
        big_res = _run_step(
            {"name": "write-big", "argv": ["{python}", "-c", big_script]},
            cwd=fixture_root,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"},
            log_path=log_big,
            timeout_s=5,
            max_output_bytes=20000,
            max_tail_chars=max_tail_chars,
            ctx={"python": sys.executable},
        )
        big_elapsed = time.monotonic() - big_start
        checks.append({
            "name": "live-output-limit-fails-closed",
            "expected_status": "failure",
            "observed_status": big_res["status"],
            "observed_reason": "output_limit_exceeded" if big_res["output_limit_exceeded"] else "not_exceeded",
            "passed": big_res["status"] == "failure"
            and big_res["output_limit_exceeded"] is True
            and big_res["log_bytes"] <= 20000 + 100
            and big_elapsed < 3.0,
        })

        # Diagnostic excerpt must retain FAIL/assertion/traceback even after large output.
        diag_script = (
            "import sys; "
            "print('FAIL: diagnostic-marker'); "
            "print('x'*30000); "
            "sys.stderr.write('Traceback (most recent call last):\\n'); "
            "sys.stderr.write('AssertionError: boom\\n'); "
            "sys.stderr.flush(); sys.exit(1)"
        )
        diag_res = _run_step(
            {"name": "diag-big", "argv": ["{python}", "-c", diag_script]},
            cwd=fixture_root,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"},
            log_path=run_dir / "diag-big.log",
            timeout_s=5,
            max_output_bytes=200000,
            max_tail_chars=2000,
            ctx={"python": sys.executable},
        )
        diag_text = diag_res["diagnostic_excerpt"]
        checks.append({
            "name": "bounded-diagnostics-preserve-failure-summary",
            "expected_status": "present",
            "observed_status": "present" if ("FAIL: diagnostic-marker" in diag_text and "AssertionError: boom" in diag_text) else "missing",
            "passed": diag_res["status"] == "failure"
            and "FAIL: diagnostic-marker" in diag_text
            and "AssertionError: boom" in diag_text
            and len(diag_text) <= 2300,
        })

        # Preexisting scratch root ownership: never chmod/delete caller-owned dir.
        ownership_root = run_dir / "ownership-probe"
        ownership_root.mkdir(mode=0o755)
        os.chmod(ownership_root, 0o755)
        (ownership_root / "sentinel.txt").write_text("keep\n", encoding="utf-8")
        probe_run_dir, probe_ownership = _prepare_run_scratch(ownership_root, "probe-")
        probe_cleanup = _cleanup_run_dir(probe_run_dir, ownership_root, probe_ownership)
        mode_after_ownership = oct(stat.S_IMODE(ownership_root.stat().st_mode))
        checks.append({
            "name": "preexisting-scratch-preserved",
            "expected_status": "preserved",
            "observed_status": mode_after_ownership if ownership_root.exists() else "missing",
            "passed": ownership_root.is_dir()
            and (ownership_root / "sentinel.txt").read_text(encoding="utf-8") == "keep\n"
            and mode_after_ownership == "0o755"
            and probe_cleanup["scratch_root_created_by_run"] is False
            and probe_cleanup["scratch_root_preserved_existing"] is True
            and probe_cleanup["run_dir_removed"] is True,
        })

        # Boot artifact fail-closed cases on synthetic fixtures (including archive/extra entries).
        boot_cfg = _write_fixture_boot(fixture_root, include_archive=True, include_current=True, include_pin_files=True)
        valid = verify_boot_artifacts(fixture_root, boot_cfg)
        checks.append({
            "name": "boot-fixture-valid-pass",
            "expected_status": "pass",
            "observed_status": valid["status"],
            "passed": valid["status"] == "pass",
        })
        (fixture_root / "boot/out/boot-image.elf").write_bytes(b"tampered")
        tampered = verify_boot_artifacts(fixture_root, boot_cfg)
        checks.append({
            "name": "boot-artifact-tamper-fail-closed",
            "expected_status": "failure",
            "observed_status": tampered["status"],
            "observed_reason": tampered["reason"],
            "passed": tampered["status"] == "failure" and "artifact_pin_mismatch" in tampered["reason"],
        })
        good_cfg = _write_fixture_boot(fixture_root, include_archive=True, include_current=True, include_pin_files=True)
        cfg_stale = json.loads(json.dumps(good_cfg))
        cfg_stale["boot_artifacts"]["files"]["boot-image.elf"] = "0" * 64
        stale = verify_boot_artifacts(fixture_root, cfg_stale)
        checks.append({
            "name": "boot-pin-stale-fail-closed",
            "expected_status": "failure",
            "observed_status": stale["status"],
            "observed_reason": stale["reason"],
            "passed": stale["status"] == "failure" and "pin_mismatch" in stale["reason"],
        })
        good_cfg = _write_fixture_boot(fixture_root, include_archive=True, include_current=True, include_pin_files=True)
        manifest = fixture_root / "boot/out/SHA256SUMS"
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        bad_manifest = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-manifest-hash-fail-closed",
            "expected_status": "failure",
            "observed_status": bad_manifest["status"],
            "observed_reason": bad_manifest["reason"],
            "passed": bad_manifest["status"] == "failure" and "manifest_sha256_mismatch" in bad_manifest["reason"],
        })
        good_cfg = _write_fixture_boot(fixture_root, include_archive=True, include_current=True, include_pin_files=True)
        (fixture_root / "boot/out/extra-unlisted.elf").write_bytes(b"extra")
        extra_res = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-unlisted-entry-fail-closed",
            "expected_status": "failure",
            "observed_status": extra_res["status"],
            "observed_reason": extra_res["reason"],
            "passed": extra_res["status"] == "failure" and "unexpected_boot_entry:extra-unlisted.elf" in extra_res["reason"],
        })
        good_cfg = _write_fixture_boot(fixture_root, include_archive=True, include_current=True, include_pin_files=True)
        (fixture_root / "boot/out/legacy-v1/kernel-payload.elf").write_bytes(b"legacy-tampered")
        legacy_res = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-legacy-archive-tamper-fail-closed",
            "expected_status": "failure",
            "observed_status": legacy_res["status"],
            "observed_reason": legacy_res["reason"],
            "passed": legacy_res["status"] == "failure" and "legacy-v1:artifact_pin_mismatch" in legacy_res["reason"],
        })
        good_cfg = _write_fixture_boot(fixture_root, include_archive=True, include_current=True, include_pin_files=True)
        (fixture_root / "boot/out/kernel-payload.elf").unlink()
        missing_res = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-missing-artifact-fail-closed",
            "expected_status": "failure",
            "observed_status": missing_res["status"],
            "observed_reason": missing_res["reason"],
            "passed": missing_res["status"] == "failure" and "missing_or_symlink_artifact" in missing_res["reason"],
        })
        good_cfg = _write_fixture_boot(
            fixture_root,
            include_archive=True,
            include_current=True,
            include_pin_files=True,
        )
        shutil.copy2(
            fixture_root / "boot/out/v3/boot-image.elf",
            fixture_root / "boot/out/boot-image.elf",
        )
        substituted_v2 = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-v3-into-v2-substitution-fail-closed",
            "expected_status": "failure",
            "observed_status": substituted_v2["status"],
            "observed_reason": substituted_v2["reason"],
            "passed": substituted_v2["status"] == "failure"
            and "boot/out:artifact_pin_mismatch:boot-image.elf" in substituted_v2["reason"],
        })
        good_cfg = _write_fixture_boot(
            fixture_root,
            include_archive=True,
            include_current=True,
            include_pin_files=True,
        )
        shutil.copy2(
            fixture_root / "boot/expected-sha256sums.v3",
            fixture_root / "boot/expected-sha256sums",
        )
        substituted_pin = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-v3-pin-substitution-fail-closed",
            "expected_status": "failure",
            "observed_status": substituted_pin["status"],
            "observed_reason": substituted_pin["reason"],
            "passed": substituted_pin["status"] == "failure"
            and "expected_pin:boot/out:manifest_pin_mismatch" in substituted_pin["reason"],
        })
        good_cfg = _write_fixture_boot(
            fixture_root,
            include_archive=True,
            include_current=True,
            include_pin_files=True,
        )
        shutil.rmtree(fixture_root / "boot/out/v3")
        missing_current = verify_boot_artifacts(fixture_root, good_cfg)
        checks.append({
            "name": "boot-current-v3-missing-fail-closed",
            "expected_status": "failure",
            "observed_status": missing_current["status"],
            "observed_reason": missing_current["reason"],
            "passed": missing_current["status"] == "failure"
            and "current:v3:missing_or_symlink_directory" in missing_current["reason"],
        })
        current = verify_boot_artifacts(root, config)
        checks.append({
            "name": "current-historical-boot-artifacts-pinned-pass",
            "expected_status": "pass",
            "observed_status": current["status"],
            "observed_reason": current["reason"],
            "passed": current["status"] == "pass"
            and current.get("scope") == BOOT_SCOPE
            and current.get("current_source_rebuild") is False
            and isinstance(current.get("current"), dict)
            and current["current"].get("status") == "pass"
            and isinstance(current.get("archives"), list)
            and len(current["archives"]) == 1
            and current["archives"][0].get("status") == "pass"
            and len(current.get("expected_pin_files", [])) == 2
            and all(pin.get("ok") is True for pin in current.get("expected_pin_files", [])),
        })
        boot_suite = next((s for s in config["suites"] if s["id"] == "boot-artifacts"), None)
        rebuild_suite = next((s for s in config["suites"] if s["id"] == "boot-milestone-current"), None)
        checks.append({
            "name": "boot-historical-scope-separated-from-current-rebuild",
            "expected_status": "separated",
            "observed_status": "separated"
            if boot_suite and rebuild_suite
            and boot_suite.get("scope") != rebuild_suite.get("scope")
            and rebuild_suite.get("default_enabled") is False
            else "not_separated",
            "passed": bool(
                boot_suite
                and rebuild_suite
                and boot_suite.get("scope") == BOOT_SCOPE
                and rebuild_suite.get("scope") == CURRENT_BOOT_SCOPE
                and rebuild_suite.get("default_enabled") is False
            ),
        })
        source_text = (fixture_root / "components/fake-mutate/source.txt").read_text(encoding="utf-8")
        checks.append({
            "name": "copied-suite-did-not-mutate-original",
            "expected_status": "original",
            "observed_status": source_text.strip(),
            "passed": source_text == "original\n",
        })
        checks.append({
            "name": "timeout-bounded",
            "expected_status": "<=2s",
            "observed_status": f"{timeout_elapsed:.2f}s",
            "passed": timeout_elapsed <= 3.0,
        })
    finally:
        scratch_info = _cleanup_run_dir(run_dir, scratch_root, ownership)
    source_after = _source_identities(root, self_test_paths)
    source_identity_record = _source_identity_record(source_before, source_after)
    checks.append({
        "name": "source-identities-unchanged",
        "expected_status": "unchanged",
        "observed_status": "unchanged" if source_identity_record["unchanged"] else "changed",
        "observed_reason": source_identity_record["combined_before_sha256"][:16],
        "passed": source_identity_record["unchanged"],
    })
    counts = _summary_counts(results)
    checks_pass = all(c["passed"] for c in checks)
    overall = "pass" if (
        checks_pass
        and source_identity_record["unchanged"]
        and scratch_info["run_dir_removed"]
        and not scratch_info.get("error")
    ) else "failure"
    summary = {
        "schema": SCHEMA_VERSION,
        "type": "orchestration_summary",
        "mode": "self-test",
        "orchestrator_version": ORCHESTRATOR_VERSION,
        "config_version": config.get("config_version"),
        "timestamp_utc": _utc_now(),
        "invocation": invocation,
        "root": str(root),
        "input_profile": detect_input_profile(root, config),
        "input_freshness": {
            "config_sha256": config_sha256,
            "orchestrator_sha256": orchestrator_sha256,
            "git_head": git_head,
        },
        "source_identities": source_identity_record,
        "bounds": {
            "max_total_duration_s": bounds["max_total_duration_s"],
            "max_timeout_s": bounds["max_timeout_s"],
            "max_output_bytes": bounds["max_output_bytes"],
            "total_duration_ms": round((time.monotonic() - started) * 1000, 2),
        },
        "scratch": {
            "root": str(scratch_root),
            **scratch_info,
        },
        "results": results,
        "summary": counts,
        "fault_injection_checks": checks,
        "assertions": {
            "passed": sum(1 for c in checks if c["passed"]),
            "failed": sum(1 for c in checks if not c["passed"]),
            "total": len(checks),
        },
        "overall_status": overall,
    }
    _write_outputs(summary, output_path, log_path)
    return summary


def _render_log(summary: dict[str, Any]) -> str:
    lines = [
        f"orchestration mode={summary['mode']} overall={summary['overall_status']} "
        f"orchestrator={summary['orchestrator_version']} schema={summary['schema']}",
        f"timestamp={summary['timestamp_utc']}",
        f"scratch_existed={summary['scratch'].get('scratch_root_existed_before')} "
        f"scratch_created={summary['scratch'].get('scratch_root_created_by_run')} "
        f"run_dir_removed={summary['scratch'].get('run_dir_removed')} "
        f"scratch_error={summary['scratch'].get('error')}",
    ]
    if "input_freshness" in summary:
        lines.append(
            "config_sha256={config_sha256} orchestrator_sha256={orchestrator_sha256} git_head={git_head}".format(
                **summary["input_freshness"]
            )
        )
    if "source_identities" in summary:
        ident = summary["source_identities"]
        lines.append(
            "source_identities before={combined_before_sha256} after={combined_after_sha256} "
            "paths={paths} unchanged={unchanged}".format(
                combined_before_sha256=ident.get("combined_before_sha256"),
                combined_after_sha256=ident.get("combined_after_sha256"),
                paths=",".join(ident.get("paths", [])),
                unchanged=ident.get("unchanged"),
            )
        )
    if summary["mode"] == "run":
        lines.append(
            "summary pass={pass} failure={failure} blocked={blocked} skipped={skipped} total={total}".format(**summary["summary"])
        )
    if "fault_injection_checks" in summary:
        lines.append(
            "assertions pass={passed} failure={failed} total={total}".format(**summary["assertions"])
        )
    for r in summary.get("results", []):
        lines.append(
            f"[{r['status'].upper()}] {r['suite_id']} ({r['duration_ms']}ms) scope={r.get('scope')} {r.get('reason', '')}"
        )
        for step in r.get("steps", []):
            lines.append(
                f"  - {step['name']}: {step['status']} exit={step['exit_code']} "
                f"timeout={step['timed_out']} output_limit={step.get('output_limit_exceeded')} "
                f"duration_ms={step['duration_ms']}"
            )
            if step.get("status") != "pass":
                excerpt = step.get("diagnostic_excerpt", "")
                if excerpt:
                    lines.append("    diagnostic_excerpt:")
                    for ln in excerpt.splitlines()[-30:]:
                        lines.append(f"      {ln}")
        if r.get("source_integrity"):
            lines.append(
                f"  source_integrity unchanged={r['source_integrity']['unchanged']} sha256={r['source_integrity']['before_sha256'][:16]}"
            )
    for c in summary.get("fault_injection_checks", []):
        lines.append(
            f"{'PASS' if c['passed'] else 'FAIL'} {c['name']}: expected={c.get('expected_status')} "
            f"observed={c.get('observed_status')} reason={c.get('observed_reason', '')}"
        )
    return "\n".join(lines) + "\n"


def _write_outputs(summary: dict[str, Any], output_path: Path | None, log_path: Path | None) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_path.with_name(output_path.name + ".tmp")
        tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(output_path)
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = log_path.with_name(log_path.name + ".tmp")
        tmp.write_text(_render_log(summary), encoding="utf-8")
        tmp.replace(log_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--config", type=Path, default=None)
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list configured suites and bounds")
    p_list.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", help="run selected/default suites in private scratch")
    p_run.add_argument("--suite", action="append", default=[])
    p_run.add_argument("--all", action="store_true")
    p_run.add_argument("--timeout", type=float, default=None)
    p_run.add_argument("--scratch-root", default=None)
    p_run.add_argument("--blood", default=None)
    p_run.add_argument("--llvm-bin", default=None)
    p_run.add_argument("--toolchain", default=None)
    p_run.add_argument("--out", type=Path, default=None)
    p_run.add_argument("--log", type=Path, default=None)
    p_run.add_argument("--json", action="store_true")

    p_self = sub.add_parser("self-test", help="exercise statuses, deadlines, output limits, diagnostics, isolation, ownership, and boot faults")
    p_self.add_argument("--scratch-root", default=None)
    p_self.add_argument("--blood", default=None)
    p_self.add_argument("--llvm-bin", default=None)
    p_self.add_argument("--toolchain", default=None)
    p_self.add_argument("--out", type=Path, default=None)
    p_self.add_argument("--log", type=Path, default=None)
    p_self.add_argument("--json", action="store_true")

    p_boot = sub.add_parser("verify-boot", help="fail-closed validation of pinned historical boot artifacts")
    p_boot.add_argument("--out", type=Path, default=None)
    p_boot.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        config = load_config(root, args.config)
        if args.command == "list":
            listing = {
                "schema": SCHEMA_VERSION,
                "type": "orchestration_listing",
                "orchestrator_version": ORCHESTRATOR_VERSION,
                "config_version": config.get("config_version"),
                "bounds": config["bounds"],
                "suites": [
                    {
                        "id": s["id"],
                        "title": s["title"],
                        "kind": s["kind"],
                        "scope": s.get("scope", "unspecified_scope"),
                        "default_enabled": s["default_enabled"],
                        "required_prerequisites": s.get("required_prerequisites", []),
                        "optional_prerequisites": s.get("optional_prerequisites", []),
                        "timeout_s": s.get("timeout_s", config["bounds"]["default_timeout_s"]),
                    }
                    for s in config["suites"]
                ],
            }
            if getattr(args, "json", False):
                print(json.dumps(listing, indent=2, sort_keys=True))
            else:
                for s in listing["suites"]:
                    flag = "default" if s["default_enabled"] else "optional"
                    print(f"{s['id']}\t{s['kind']}\t{flag}\t{s['scope']}\t{s['title']}")
            return 0

        if args.command == "verify-boot":
            boot_paths = _boot_preserve_paths(config["boot_artifacts"])
            source_before = _source_identities(root, boot_paths)
            result = verify_boot_artifacts(root, config)
            source_after = _source_identities(root, boot_paths)
            source_identity_record = _source_identity_record(source_before, source_after)
            overall_status = result["status"] if source_identity_record["unchanged"] else "failure"
            payload = {
                "schema": SCHEMA_VERSION,
                "type": "boot_artifact_verification",
                "timestamp_utc": _utc_now(),
                "input_freshness": {
                    "config_sha256": _file_sha256(root / "coordination" / "orchestration.json"),
                    "orchestrator_sha256": _file_sha256(Path(__file__).resolve()),
                },
                "source_identities": source_identity_record,
                "boot_verification": result,
                "overall_status": overall_status,
            }
            if args.out is not None:
                _write_outputs(payload, args.out, None)
            if getattr(args, "json", False):
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"boot-artifacts: {overall_status} ({result['reason']})")
            return 0 if overall_status == "pass" else 1

        toolchain, default_blood, default_llvm = _toolchain_defaults(root)
        blood = str(Path(getattr(args, "blood", None) or default_blood))
        llvm_bin = str(Path(getattr(args, "llvm_bin", None) or default_llvm))
        toolchain = str(Path(getattr(args, "toolchain", None) or toolchain))

        if args.command == "run":
            invocation = [sys.executable, "-B", "coordination/scripts/orchestrate.py"] + (argv or sys.argv[1:])
            summary = run_orchestration(
                root,
                config,
                suite_ids=args.suite or None,
                select_all=args.all,
                scratch_root_override=args.scratch_root,
                timeout_override=args.timeout,
                blood=blood,
                llvm_bin=llvm_bin,
                toolchain=toolchain,
                output_path=args.out,
                log_path=args.log,
                invocation=invocation,
                config_path=args.config,
            )
            if args.json:
                print(json.dumps(summary, indent=2, sort_keys=True))
            else:
                print(_render_log(summary), end="")
            return 0 if summary["overall_status"] == "pass" else 1

        if args.command == "self-test":
            invocation = [sys.executable, "-B", "coordination/scripts/orchestrate.py"] + (argv or sys.argv[1:])
            summary = run_self_test(
                root,
                config,
                scratch_root_override=args.scratch_root,
                output_path=args.out,
                log_path=args.log,
                invocation=invocation,
                blood=blood,
                llvm_bin=llvm_bin,
                toolchain=toolchain,
            )
            if args.json:
                print(json.dumps(summary, indent=2, sort_keys=True))
            else:
                print(_render_log(summary), end="")
            return 0 if summary["overall_status"] == "pass" else 1
    except OrchestrationError as exc:
        print(f"orchestrate: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
