#!/usr/bin/env python3
"""Generate coordination orchestration input-profile matrices.

Produces two matrices from the current checkout and config:

* ``hydrated_inputs``: live checkout hashes for all configured preserve paths,
  including present hydrated ``.deb`` payloads, while excluding ignored
  ``.bloodos`` state from all tree hashes.
* ``public_checkout``: a clean candidate checkout materialized only from Git's
  tracked/untracked non-ignored file list (``git ls-files --cached --others
  --exclude-standard``), excluding ignored ``.bloodos`` and hydrated payloads.
  It never copies directories recursively and rejects symlink/private paths.

Staged export parity is intentionally left for the Git owner; the generator
only reads Git metadata and never runs Git write operations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import orchestrate as orch  # noqa: E402


class ProfileGenerationError(RuntimeError):
    """Profile generation refused unsafe or incomplete inputs."""


def _preserve_paths(config: dict[str, Any]) -> list[str]:
    return sorted(
        {
            rel
            for suite in config.get("suites", [])
            for rel in suite.get("preserve_paths", [])
        }
    )


def _git_text(root: Path, args: list[str]) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProfileGenerationError(f"git read failed: {type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        raise ProfileGenerationError(
            f"git read failed ({' '.join(args)}): {(proc.stderr or proc.stdout).strip()}"
        )
    return proc.stdout.strip()


def candidate_public_files(root: Path, preserve_paths: list[str]) -> list[str]:
    """Return clean public candidate files under preserve paths (no ignored/private files)."""
    root_real = root.resolve()
    try:
        raw = subprocess.check_output(
            [
                "git",
                "-C",
                str(root_real),
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProfileGenerationError(f"cannot list public candidate files: {exc}") from exc
    selected: list[str] = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        try:
            rel = item.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProfileGenerationError("non-UTF8 candidate path rejected") from exc
        parts = Path(rel).parts
        if (
            not parts
            or Path(rel).is_absolute()
            or any(part in {"", ".", ".."} or part in {".bloodos", ".git"} for part in parts)
        ):
            raise ProfileGenerationError(f"unsafe/private candidate path rejected: {rel!r}")
        if not any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in preserve_paths):
            continue
        src = root_real / rel
        if not src.exists():
            # A deleted tracked file is not part of the clean candidate.
            continue
        if src.is_symlink():
            raise ProfileGenerationError(f"candidate symlink rejected: {rel!r}")
        try:
            src.resolve(strict=True).relative_to(root_real)
        except (OSError, ValueError) as exc:
            raise ProfileGenerationError(f"candidate path escapes checkout: {rel!r}") from exc
        selected.append(rel)
    return sorted(set(selected))


def _materialize_public_candidate(
    root: Path, candidate_dir: Path, files: list[str]
) -> None:
    root_real = root.resolve()
    candidate_real = candidate_dir.resolve()
    if candidate_real == root_real or root_real not in candidate_real.parents:
        raise ProfileGenerationError(f"candidate directory escapes checkout: {candidate_dir}")
    for rel in files:
        src = root_real / rel
        dst = candidate_real / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        current = candidate_real
        for part in Path(rel).parts:
            current = current / part
            if current.is_symlink():
                raise ProfileGenerationError(f"candidate destination symlink rejected: {rel!r}")
        if src.is_symlink():
            raise ProfileGenerationError(f"candidate source symlink rejected: {rel!r}")
        try:
            os.link(src, dst)
        except OSError:
            shutil.copy2(src, dst)


def _hash_paths(root: Path, paths: list[str]) -> tuple[dict[str, str], str]:
    inputs = {rel: orch.tree_hash(root, [rel])["sha256"] for rel in paths}
    combined = orch.tree_hash(root, paths)["sha256"]
    return inputs, combined


def profile_matrices(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    """Compute fresh live-hydrated and clean-public matrices without Git writes."""
    root_real = root.resolve()
    paths = _preserve_paths(config)
    try:
        tmp_root = orch._workspace_subdir(root_real, orch.BLOODOS_TMP, create=True)
    except orch.OrchestrationError as exc:
        raise ProfileGenerationError(f"invalid checkout scratch root: {exc}") from exc
    if tmp_root.is_symlink():
        raise ProfileGenerationError(f"checkout scratch root must not be symlink: {tmp_root}")
    live_inputs, live_combined = _hash_paths(root_real, paths)
    candidate_files = candidate_public_files(root_real, paths)
    with tempfile.TemporaryDirectory(
        prefix="profile-candidate-", dir=str(tmp_root)
    ) as temp_dir:
        candidate_dir = Path(temp_dir).resolve()
        _materialize_public_candidate(root_real, candidate_dir, candidate_files)
        public_inputs, public_combined = _hash_paths(candidate_dir, paths)
    live_profile = orch.detect_input_profile(root_real, config)
    return {
        "preserve_paths": paths,
        "live_profile": live_profile,
        "public_inputs": public_inputs,
        "public_combined": public_combined,
        "live_inputs": live_inputs,
        "live_combined": live_combined,
    }


def _existing_metadata(root: Path) -> dict[str, Any]:
    profile_path = root / "coordination" / "evidence" / "orchestration" / "input-profiles.json"
    if profile_path.is_file():
        try:
            data = json.loads(profile_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def build_profiles_document(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    root_real = root.resolve()
    matrices = profile_matrices(root_real, config)
    old = _existing_metadata(root_real)
    try:
        head = _git_text(root_real, ["rev-parse", "HEAD"])
        subject = _git_text(root_real, ["log", "-1", "--format=%s"])
    except ProfileGenerationError:
        head = str(old.get("published_git_head", "unknown"))
        subject = str(old.get("published_commit_subject", "unknown"))
    frozen = old.get("immutable_snapshot_tree_sha256")
    if frozen is None:
        deferred_path = (
            root_real / "coordination" / "evidence" / "orchestration" / "freshness-deferred.json"
        )
        if deferred_path.is_file():
            try:
                frozen = json.loads(deferred_path.read_text(encoding="utf-8")).get(
                    "immutable_snapshot_tree_sha256"
                )
            except (OSError, json.JSONDecodeError):
                frozen = None
    cfg_path = root_real / "coordination" / "orchestration.json"
    orch_path = root_real / "coordination" / "scripts" / "orchestrate.py"
    hydrated_present = matrices["live_profile"] == "hydrated_inputs"
    doc: dict[str, Any] = {
        "schema": 1,
        "type": "orchestration_input_profiles",
        "generator": "coordination/scripts/generate_profiles.py",
        "overlay_scope": (
            "live hydrated checkout (ignored .bloodos excluded from tree hashes; hydrated "
            "compatibility payloads included) and clean public candidate materialized from "
            "git ls-files --cached --others --exclude-standard (ignored .bloodos and hydrated "
            "payloads excluded); staged Git export parity remains for the Git owner"
        ),
        "published_git_head": head,
        "published_commit_subject": subject,
        "coordination": {
            "config_sha256": hashlib.sha256(cfg_path.read_bytes()).hexdigest(),
            "orchestrator_sha256": hashlib.sha256(orch_path.read_bytes()).hexdigest(),
        },
        "profiles": {
            "hydrated_inputs": {
                "description": (
                    "Live checkout profile with pinned compatibility/primary/debs and "
                    "service-provider debs hydrated; ignored .bloodos state is excluded."
                ),
                "hydration": "complete",
                "hydrated_inputs_present": hydrated_present,
                "inputs": matrices["live_inputs"],
                "combined_input_sha256": matrices["live_combined"],
            },
            "public_checkout": {
                "description": (
                    "Clean public candidate without hydrated gitignored debs or ignored "
                    ".bloodos state; hydrated-dependent suites must block."
                ),
                "hydration": "absent",
                "hydrated_inputs_present": False,
                "inputs": matrices["public_inputs"],
                "combined_input_sha256": matrices["public_combined"],
            },
        },
    }
    if frozen is not None:
        doc["immutable_snapshot_tree_sha256"] = frozen
    return doc


def _resolve_output(root: Path, output: Path | None) -> Path:
    candidate = output if output is not None else Path("coordination/evidence/orchestration/input-profiles.json")
    if not candidate.is_absolute():
        candidate = root.resolve() / candidate
    resolved = candidate.resolve(strict=False)
    try:
        rel = resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise ProfileGenerationError(f"output escapes checkout: {resolved}") from exc
    if any(part in {".bloodos", ".git"} or part == ".." for part in rel.parts):
        raise ProfileGenerationError(f"output path is private/unsafe: {resolved}")
    return resolved


def generate(
    root: Path,
    config: dict[str, Any] | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    root_real = root.resolve()
    cfg = config if config is not None else orch.load_config(root_real)
    doc = build_profiles_document(root_real, cfg)
    out = _resolve_output(root_real, output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(out)
    return doc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=SCRIPT_DIR.parents[1])
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--check", action="store_true", help="generate in memory and compare to --out (no writes)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve()
        cfg = orch.load_config(root, args.config)
        if args.check:
            out = _resolve_output(root, args.out)
            doc = build_profiles_document(root, cfg)
            rendered = json.dumps(doc, indent=2, sort_keys=True) + "\n"
            current = out.read_text(encoding="utf-8") if out.is_file() else ""
            if current != rendered:
                print(f"profile matrices out of date: {out}", file=sys.stderr)
                return 1
            return 0
        generate(root, cfg, args.out)
        return 0
    except (ProfileGenerationError, orch.OrchestrationError, OSError) as exc:
        print(f"generate_profiles: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
