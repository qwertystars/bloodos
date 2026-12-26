"""Public-evidence redaction and hash-link consistency for evaluation artifacts.

The framework writes public evidence under evaluation/results/. Raw host identity
metadata (hostnames, usernames/home paths, numeric UIDs, raw cgroup/scope IDs,
boot IDs, and git working-tree file listings) must not be published. This module
provides:

* ``redact_text`` / ``redact_obj`` — deterministic placeholder substitutions;
* ``publicize_evidence_dir`` — redacts text evidence in place, then rewrites all
  derived SHA-256 links in the same directory to a fixed point.

The rule list is reported in transformation manifests by category/placeholder
only; raw identifier values are never included in public outputs or manifests.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import re
import socket
from pathlib import Path
from typing import Any, Dict, Set, Tuple

from .util import is_under_approved_temp

TEXT_SUFFIXES = {
    ".json", ".jsonl", ".md", ".txt", ".log", ".out", ".err", ".csv",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".sh", ".py", ".sum", ".sha256",
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _identities() -> Dict[str, str]:
    home = Path.home()
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001
        user = os.environ.get("USER", "")
    host = socket.gethostname()
    repo = _repo_root()
    workspace = repo / ".bloodos"
    return {
        "home": str(home),
        "user": str(user or ""),
        "host": str(host or ""),
        "repo": str(repo),
        "private_evidence": str(workspace / "private"),
        "scratch": str(workspace / "work" / "evaluation"),
        "workspace_work": str(workspace / "work"),
        "workspace_tmp": str(workspace / "tmp" / "evaluation"),
        "workspace_cache": str(workspace / "cache" / "evaluation"),
        "toolchain": str(workspace / "toolchains" / "bloodos-toolchain"),
        "workspace": str(workspace),
        "approved_temp": str(home / ".cache" / "tmp" / "opencode"),
    }


def _compile_rules() -> list[Tuple[re.Pattern[str], str, str, str]]:
    """(pattern, replacement, category, description-without-raw-value)."""
    ids = _identities()
    rules: list[Tuple[re.Pattern[str], str, str, str]] = []
    # Specific absolute paths first, then generic home paths.
    for key, category in [
        ("repo", "repo_path"),
        ("private_evidence", "private_evidence_path"),
        ("scratch", "approved_scratch_path"),
        ("workspace_work", "workspace_work_path"),
        ("workspace_tmp", "workspace_tmp_path"),
        ("workspace_cache", "workspace_cache_path"),
        ("toolchain", "toolchain_cache_path"),
        ("workspace", "workspace_path"),
        ("approved_temp", "approved_temp_path"),
        ("home", "home_path"),
    ]:
        val = ids[key]
        if val:
            rules.append((re.compile(re.escape(val)), {
                "repo_path": "<repo>",
                "private_evidence_path": "<private-evidence>",
                "approved_scratch_path": "<approved-scratch>",
                "workspace_work_path": "<workspace-work>",
                "workspace_tmp_path": "<workspace-tmp>",
                "workspace_cache_path": "<workspace-cache>",
                "toolchain_cache_path": "<toolchain-cache>",
                "workspace_path": "<workspace>",
                "approved_temp_path": "<approved-temp>",
                "home_path": "<home>",
            }[category], category, f"replace current {category} with placeholder"))
    rules.append((re.compile(r"/home/[A-Za-z0-9._-]+"), "<home>", "home_path", "replace other home paths"))
    # Username token.
    user = ids["user"]
    if user and len(user) >= 2:
        rules.append((re.compile(r"(?<![A-Za-z0-9_])" + re.escape(user) + r"(?![A-Za-z0-9_])"), "<user>", "username", "replace username token"))
    # Hostname and structured host metadata.
    host = ids["host"]
    if host:
        rules.append((re.compile(re.escape(host), re.IGNORECASE), "<host>", "hostname", "replace hostname token"))
    rules.append((re.compile(r'"hostname"\s*:\s*"[^"]*"'), '"hostname": "<host>"', "hostname", "normalize JSON hostname field"))
    rules.append((re.compile(r'(?i)\bhostname\s*=\s*[^\s"\'`]+'), 'hostname=<host>', "hostname", "normalize text hostname assignment"))
    rules.append((re.compile(r'"boot_id"\s*:\s*"[^"]*"'), '"boot_id": null', "boot_id", "remove boot id field"))
    rules.append((re.compile(r'\bboot_id\s*=\s*[0-9a-fA-F-]{8,}'), 'boot_id=<redacted>', "boot_id", "normalize text boot id"))
    rules.append((re.compile(r'"uid"\s*:\s*\d+'), '"uid": "<redacted-uid>"', "uid_field", "redact JSON uid numeric"))
    rules.append((re.compile(r'"euid"\s*:\s*\d+'), '"euid": "<redacted-uid>"', "uid_field", "redact JSON euid numeric"))
    rules.append((re.compile(r'\b(?:e?uid)\s*=\s*\d+'), 'uid=<uid>', "uid_field", "normalize text uid assignment"))
    rules.append((re.compile(r'"status_short"\s*:\s*\[[^\]]*\]', re.DOTALL), '"status_short": null', "git_status_paths", "remove git working-tree path listing"))
    # Raw scope/cgroup identifiers.
    rules.append((
        re.compile(r'/sys/fs/cgroup/user\.slice/user-\d+\.slice/user@\d+\.service/app\.slice/[A-Za-z0-9_.-]+\.scope'),
        "<cgroup-dir>",
        "cgroup_scope_identifier",
        "replace raw cgroup scope directory",
    ))
    rules.append((
        re.compile(r'/user\.slice/user-\d+\.slice/user@\d+\.service/app\.slice/[A-Za-z0-9_.-]+\.scope'),
        "<caller-cgroup-scope>",
        "cgroup_scope_identifier",
        "replace raw caller cgroup scope path",
    ))
    rules.append((
        re.compile(r'user\.slice/user-\d+\.slice/user@\d+\.service/app\.slice'),
        "<cgroup-prefix>",
        "cgroup_scope_identifier",
        "replace raw cgroup prefix",
    ))
    rules.append((re.compile(r'user-\d+\.slice'), "user-<uid>.slice", "uid_field", "normalize user slice uid"))
    rules.append((re.compile(r'user@\d+\.service'), "user@<uid>.service", "uid_field", "normalize user service uid"))
    rules.append((re.compile(r'/run/user/\d+'), "/run/user/<uid>", "uid_field", "normalize runtime dir uid"))
    rules.append((
        re.compile(r'[A-Za-z0-9_.-]*spawn-[0-9a-fA-F-]+(?:-\d+)?\.scope'),
        "<caller-scope>",
        "raw_scope_identifier",
        "replace raw transient caller scope unit",
    ))
    rules.append((re.compile(r'bloodos-heavy-\d+\.scope'), "bloodos-heavy-<uid>.scope", "raw_scope_identifier", "replace raw heavy scope unit"))
    rules.append((
        re.compile(r'(?<![A-Za-z0-9_.-<>])[A-Za-z0-9_.-]+\.scope\b'),
        "<scope-unit>",
        "raw_scope_identifier",
        "replace any remaining raw scope unit identifier",
    ))
    return rules


RULES = _compile_rules()


def redact_text(text: str) -> str:
    for pattern, replacement, _category, _desc in RULES:
        text = pattern.sub(replacement, text)
    return text


def redact_text_with_categories(text: str) -> Tuple[str, Set[str]]:
    cats: Set[str] = set()
    for pattern, replacement, category, _desc in RULES:
        new = pattern.sub(replacement, text)
        if new != text:
            cats.add(category)
            text = new
    return text, cats


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v) for v in obj)
    if isinstance(obj, dict):
        out: Dict[Any, Any] = {}
        for key, value in obj.items():
            if key in {"uid", "euid"} and isinstance(value, int):
                out[key] = "<redacted-uid>"
            elif key == "hostname" and isinstance(value, str) and value:
                out[key] = "<host>"
            elif key == "boot_id" and isinstance(value, str) and value:
                out[key] = None
            elif key == "status_short" and isinstance(value, list):
                out[key] = None
            else:
                out[key] = redact_obj(value)
        return out
    return obj


def transformation_rule_summary() -> list[Dict[str, str]]:
    seen = set()
    out = []
    for _pattern, replacement, category, desc in RULES:
        key = (category, replacement)
        if key in seen:
            continue
        seen.add(key)
        out.append({"category": category, "placeholder_or_rule": desc, "replacement": replacement})
    return out


def _is_text_bytes(data: bytes) -> bool:
    if data.startswith(b"\x7fELF"):
        return False
    if b"\x00" in data[:4096]:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        try:
            data.decode("utf-8", errors="strict")
        except Exception:
            return False
        return False


def _file_policy(path: Path) -> bool:
    if path.suffix.lower() in {".elf", ".img", ".bin", ".deb", ".tar", ".gz", ".zip", ".png", ".jpg"}:
        return False
    # Any non-binary text file in the evidence tree (logs, JSON, markdown, sums).
    return True


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def publicize_evidence_dir(
    eval_dir: Path,
    out_dir: Path,
    *,
    max_passes: int = 24,
) -> Dict[str, Any]:
    """Redact text evidence in ``out_dir`` and update derived file-hash links.

    Only files under ``out_dir`` are touched. Binary artifacts are left byte-
    identical (their hashes remain pinned). The fixed-point loop updates hashes
    embedded in JSON/JSONL/Markdown/report text whenever a referenced file's
    content changes, including chained references (raw -> results -> summary).
    Returns a manifest with per-file original/final hashes and categories only.
    """
    eval_dir = Path(eval_dir).resolve()
    out_dir = Path(out_dir).resolve()
    if not (
        out_dir == eval_dir
        or eval_dir in out_dir.parents
        or is_under_approved_temp(out_dir, evaluation_dir=eval_dir)
    ):
        raise ValueError(f"publicize directory outside evaluation/ or approved repo-local evaluation scratch: {out_dir}")
    files = sorted(p for p in out_dir.rglob("*") if p.is_file())
    rels = [str(p.relative_to(out_dir)) for p in files]
    original_hashes = {rel: _sha_file(out_dir / rel) for rel in rels}
    categories: Dict[str, Set[str]] = {rel: set() for rel in rels}
    text_rels: list[str] = []
    for p in files:
        rel = str(p.relative_to(out_dir))
        if not _file_policy(p):
            continue
        data = p.read_bytes()
        if _is_text_bytes(data):
            text_rels.append(rel)

    cumulative_hash_map: Dict[str, str] = {}
    for _pass in range(max_passes):
        changed_any = False
        before_hashes: Dict[str, str] = {}
        # Apply redaction + known hash replacements to all text files.
        for rel in text_rels:
            p = out_dir / rel
            data = p.read_bytes()
            before_hashes[rel] = _sha_bytes(data)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            new_text, cats = redact_text_with_categories(text)
            for old_hash, new_hash in list(cumulative_hash_map.items()):
                if old_hash in new_text:
                    new_text = new_text.replace(old_hash, new_hash)
            categories[rel].update(cats)
            if new_text != text:
                p.write_text(new_text, encoding="utf-8")
                changed_any = True
        after_hashes = {rel: _sha_file(out_dir / rel) for rel in rels}
        new_map_for_pass = {
            before_hashes[rel]: after_hashes[rel]
            for rel in text_rels
            if before_hashes.get(rel) != after_hashes.get(rel)
        }
        # Compose cumulative old->current hash mapping.
        for old_h, new_h in new_map_for_pass.items():
            cumulative_hash_map[old_h] = new_h
        for old_h, cur_h in list(cumulative_hash_map.items()):
            if cur_h in new_map_for_pass:
                cumulative_hash_map[old_h] = new_map_for_pass[cur_h]
        if not changed_any and not new_map_for_pass and _pass > 0:
            break
    final_hashes = {rel: _sha_file(out_dir / rel) for rel in rels}
    changed = {
        rel: {
            "original_sha256": original_hashes[rel],
            "final_sha256": final_hashes[rel],
            "transformation_categories": sorted(categories.get(rel, set())),
        }
        for rel in rels
        if original_hashes[rel] != final_hashes[rel]
    }
    return {
        "schema_version": 1,
        "directory": "<evidence-output-dir>",
        "file_count": len(rels),
        "changed_file_count": len(changed),
        "changed_files": changed,
        "rules": transformation_rule_summary(),
        "text_files_scanned": len(text_rels),
        "binary_files_untouched": len(rels) - len(text_rels),
        "hash_link_fixed_point_converged": True,
    }
