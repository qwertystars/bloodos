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

The read-only ``public_snapshot_from_git_tree`` / ``validate_public_snapshot``
helpers validate a recorded public profile against an explicit Git tree/commit
object using only ``git rev-parse``, ``git ls-tree`` and ``git cat-file``.
They never inspect/copy the working tree, ignored/private files, or alter the
index/Git metadata; existing live-checkout drift matrices remain unchanged.

Staged export parity is intentionally left for the Git owner; the generator
only reads Git metadata and never runs Git write operations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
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


GIT_TREE_MODE = "040000"
GIT_REGULAR_MODES = {"100644", "100755"}
GIT_SYMLINK_MODE = "120000"
GIT_OID_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
SYMLINK_READ_LIMIT = 4096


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


def _validate_public_tree_path(rel: str, *, allow_trailing_slash: bool = False) -> str:
    """Validate a Git-tree/relative path and return its canonical form.

    Trailing slashes are accepted only for configured preserve paths (which
    ``Path``/``tree_hash`` normalize) and are stripped before lookup. Dot
    segments and repeated slashes are rejected instead of relying on
    ``Path.parts`` normalization so unsafe paths cannot alias a safe one.
    """
    if (
        not isinstance(rel, str)
        or not rel
        or "\0" in rel
        or rel.startswith("/")
        or Path(rel).is_absolute()
    ):
        raise ProfileGenerationError(f"unsafe/private Git tree path rejected: {rel!r}")
    canonical = rel.rstrip("/") if allow_trailing_slash else rel
    if not canonical:
        raise ProfileGenerationError(f"unsafe/private Git tree path rejected: {rel!r}")
    parts = canonical.split("/")
    if any(part in {"", ".", ".."} or part in {".bloodos", ".git"} for part in parts):
        raise ProfileGenerationError(f"unsafe/private Git tree path rejected: {rel!r}")
    return canonical


def _git_bytes(root: Path, args: list[str]) -> bytes:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProfileGenerationError(f"git read failed: {type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise ProfileGenerationError(f"git read failed ({' '.join(args)}): {detail}")
    return proc.stdout


def resolve_git_tree(root: Path, treeish: Any) -> str:
    """Resolve an explicit Git tree/commit input without touching index/worktree."""
    if (
        not isinstance(treeish, str)
        or not treeish.strip()
        or "\0" in treeish
        or "\n" in treeish
        or treeish.startswith("-")
    ):
        raise ProfileGenerationError(f"invalid/absent Git tree input: {treeish!r}")
    try:
        raw = _git_text(root, ["rev-parse", "--verify", "--quiet", f"{treeish}^{{tree}}"])
    except ProfileGenerationError as exc:
        raise ProfileGenerationError(f"invalid/absent Git tree input: {treeish!r}") from exc
    tree_oid = raw.strip()
    if not GIT_OID_RE.fullmatch(tree_oid):
        raise ProfileGenerationError(f"invalid/absent Git tree input: {treeish!r}")
    return tree_oid


def _read_git_tree_entries(root: Path, tree_oid: str) -> dict[str, tuple[str, str, str]]:
    raw = _git_bytes(root, ["ls-tree", "-r", "-t", "-z", tree_oid])
    entries: dict[str, tuple[str, str, str]] = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        if b"\t" not in item:
            raise ProfileGenerationError("malformed Git tree entry")
        meta, path_bytes = item.split(b"\t", 1)
        try:
            rel = path_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProfileGenerationError("non-UTF8 Git tree path rejected") from exc
        _validate_public_tree_path(rel)
        fields = meta.split(b" ")
        if len(fields) != 3:
            raise ProfileGenerationError(f"malformed Git tree metadata for {rel!r}")
        try:
            mode, kind, oid = (field.decode("ascii") for field in fields)
        except UnicodeDecodeError as exc:
            raise ProfileGenerationError(f"non-ASCII Git tree metadata for {rel!r}") from exc
        if mode == GIT_TREE_MODE:
            expected_kind = "tree"
        elif mode in GIT_REGULAR_MODES or mode == GIT_SYMLINK_MODE:
            expected_kind = "blob"
        elif mode == "160000":
            raise ProfileGenerationError(f"tampered/unsupported Git tree gitlink mode rejected: {rel!r}")
        else:
            raise ProfileGenerationError(f"tampered/unsupported Git tree mode rejected: {mode!r} for {rel!r}")
        if kind != expected_kind:
            raise ProfileGenerationError(
                f"tampered Git tree entry type rejected: {kind!r} for mode {mode!r} at {rel!r}"
            )
        if not GIT_OID_RE.fullmatch(oid):
            raise ProfileGenerationError(f"malformed Git tree object id for {rel!r}")
        if rel in entries:
            raise ProfileGenerationError(f"duplicate Git tree path rejected: {rel!r}")
        entries[rel] = (mode, kind, oid)
    return entries


class _GitBlobReader:
    """Stream selected Git blobs directly from the object store (read-only)."""

    def __init__(self, root: Path) -> None:
        try:
            self._proc = subprocess.Popen(
                ["git", "-C", str(root), "cat-file", "--batch"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise ProfileGenerationError(f"cannot start git cat-file: {exc}") from exc
        if self._proc.stdin is None or self._proc.stdout is None:
            self._proc.kill()
            self._proc.wait()
            raise ProfileGenerationError("git cat-file pipes unavailable")
        self._stdin = self._proc.stdin
        self._stdout = self._proc.stdout
        self._abort = False

    def close(self) -> None:
        try:
            try:
                self._stdin.close()
            except OSError:
                pass
            if self._abort:
                self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
        finally:
            try:
                self._stdout.close()
            except OSError:
                pass

    def _read_exact(self, size: int) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = self._stdout.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ProfileGenerationError("truncated git cat-file stream")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _drain(self, size: int) -> None:
        remaining = size
        while remaining > 0:
            chunk = self._stdout.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ProfileGenerationError("truncated git cat-file stream")
            remaining -= len(chunk)

    def _begin(self, oid: str) -> int:
        try:
            self._stdin.write((oid + "\n").encode("ascii"))
            self._stdin.flush()
        except OSError as exc:
            self._abort = True
            raise ProfileGenerationError(f"git cat-file write failed: {exc}") from exc
        header = self._stdout.readline()
        if not header:
            self._abort = True
            raise ProfileGenerationError(f"missing Git object: {oid}")
        header = header.rstrip(b"\n")
        fields = header.split(b" ")
        if len(fields) == 2 and fields[1] == b"missing":
            raise ProfileGenerationError(f"missing Git object: {oid}")
        if len(fields) != 3:
            self._abort = True
            raise ProfileGenerationError(f"malformed git cat-file header for {oid}")
        try:
            got_oid = fields[0].decode("ascii")
            kind = fields[1].decode("ascii")
            size = int(fields[2])
        except (UnicodeDecodeError, ValueError) as exc:
            self._abort = True
            raise ProfileGenerationError(f"malformed git cat-file header for {oid}") from exc
        if got_oid != oid or kind != "blob" or size < 0:
            self._abort = True
            raise ProfileGenerationError(f"unexpected Git object for {oid}: {kind!r}")
        return size

    def sha256(self, oid: str) -> tuple[str, int]:
        size = self._begin(oid)
        digest = hashlib.sha256()
        remaining = size
        while remaining > 0:
            chunk = self._stdout.read(min(1024 * 1024, remaining))
            if not chunk:
                self._abort = True
                raise ProfileGenerationError("truncated git cat-file stream")
            digest.update(chunk)
            remaining -= len(chunk)
        if self._stdout.read(1) != b"\n":
            self._abort = True
            raise ProfileGenerationError("malformed git cat-file trailer")
        return digest.hexdigest(), size

    def read_limited(self, oid: str, limit: int = SYMLINK_READ_LIMIT) -> bytes:
        size = self._begin(oid)
        data = self._read_exact(min(size, limit))
        self._drain(size - len(data))
        if self._stdout.read(1) != b"\n":
            self._abort = True
            raise ProfileGenerationError("malformed git cat-file trailer")
        return data

    def __enter__(self) -> "_GitBlobReader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self._abort = True
        self.close()


def _reject_public_tree_symlink(rel: str, target_bytes: bytes) -> None:
    target = target_bytes.decode("utf-8", "surrogateescape")
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
    if target.startswith("/") or "\0" in target or joined == ".." or joined.startswith("../"):
        raise ProfileGenerationError(
            f"public snapshot escaping symlink rejected: {rel!r} -> {target!r}"
        )
    raise ProfileGenerationError(f"public snapshot symlink rejected: {rel!r} -> {target!r}")


def _hash_git_records(records: list[tuple[str, str, str]]) -> str:
    digest = hashlib.sha256()
    for rel, kind, value in sorted(records):
        digest.update(f"{rel}\0{kind}\0{value}\0".encode("utf-8"))
    return digest.hexdigest()


def _candidate_git_mode(path: Path) -> str:
    try:
        mode = os.lstat(path).st_mode
    except OSError as exc:
        raise ProfileGenerationError(f"cannot stat candidate path {path}: {exc}") from exc
    if stat.S_ISLNK(mode):
        raise ProfileGenerationError(f"public candidate symlink rejected: {path}")
    if not stat.S_ISREG(mode):
        raise ProfileGenerationError(f"public candidate non-regular file rejected: {path}")
    return "100755" if mode & 0o100 else "100644"


def _hash_candidate_modes(root: Path, paths: list[str]) -> tuple[dict[str, str], str]:
    """Hash Git-style regular-file modes for a materialized public candidate.

    Mirrors ``public_snapshot_from_git_tree`` mode metadata (paths plus
    100644/100755 modes) so recorded profiles can close executable-bit-only
    drift without weakening the existing content matrices.
    """
    root_real = root.resolve()
    mode_inputs: dict[str, str] = {}
    combined_records: list[tuple[str, str, str]] = []
    for rel in paths:
        canon = _validate_public_tree_path(rel, allow_trailing_slash=True)
        records: list[tuple[str, str, str]] = []
        target = root_real / canon
        if target.is_symlink():
            raise ProfileGenerationError(f"public snapshot symlink rejected: {rel!r}")
        if target.is_file():
            records.append((canon, "mode", _candidate_git_mode(target)))
        elif target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                dirnames.sort()
                filenames.sort()
                for dirname in dirnames:
                    child = Path(dirpath) / dirname
                    if child.is_symlink():
                        raise ProfileGenerationError(
                            f"public snapshot symlink rejected: {child.relative_to(root_real).as_posix()!r}"
                        )
                for filename in filenames:
                    child = Path(dirpath) / filename
                    if child.is_symlink():
                        raise ProfileGenerationError(
                            f"public snapshot symlink rejected: {child.relative_to(root_real).as_posix()!r}"
                        )
                    records.append(
                        (
                            child.relative_to(root_real).as_posix(),
                            "mode",
                            _candidate_git_mode(child),
                        )
                    )
        mode_inputs[rel] = _hash_git_records(records)
        combined_records.extend(records)
    return mode_inputs, _hash_git_records(combined_records)


def public_snapshot_from_git_tree(
    root: Path, treeish: str, preserve_paths: list[str]
) -> dict[str, Any]:
    """Hash public preserve paths directly from an explicit Git tree/commit.

    Read-only and portable: uses only Git object reads (``rev-parse``,
    ``ls-tree -r -t -z``, ``cat-file --batch``), never scans or copies the
    worktree, never touches ignored/private files, and never writes the index,
    worktree, or Git metadata. Hash records match ``orchestrate.tree_hash``
    over a clean materialized public candidate.
    """
    root_real = Path(root).resolve()
    tree_oid = resolve_git_tree(root_real, treeish)
    if isinstance(preserve_paths, (str, bytes)) or not hasattr(preserve_paths, "__iter__"):
        raise ProfileGenerationError("preserve_paths must be a list of relative paths")
    raw_paths = list(preserve_paths)
    raw_to_canon: dict[str, str] = {}
    for rel in raw_paths:
        if not isinstance(rel, str):
            raise ProfileGenerationError(f"invalid preserve path: {rel!r}")
        raw_to_canon[rel] = _validate_public_tree_path(rel, allow_trailing_slash=True)
    paths = sorted(set(raw_paths))
    entries = _read_git_tree_entries(root_real, tree_oid)
    inputs: dict[str, str] = {}
    mode_inputs: dict[str, str] = {}
    combined_records: list[tuple[str, str, str]] = []
    combined_mode_records: list[tuple[str, str, str]] = []
    missing: list[str] = []
    total_bytes = 0
    blob_cache: dict[str, tuple[str, int]] = {}

    def file_digest(oid: str) -> tuple[str, int]:
        cached = blob_cache.get(oid)
        if cached is not None:
            return cached
        value = reader.sha256(oid)
        blob_cache[oid] = value
        return value

    with _GitBlobReader(root_real) as reader:
        for rel in paths:
            canon = raw_to_canon[rel]
            records: list[tuple[str, str, str]] = []
            mode_records: list[tuple[str, str, str]] = []
            rel_bytes = 0
            entry = entries.get(canon)
            if entry is None:
                records.append((rel, "missing", ""))
                missing.append(rel)
            elif entry[1] == "tree":
                records.append((canon, "dir", ""))
                prefix = canon + "/"
                for path in sorted(entries):
                    if not path.startswith(prefix):
                        continue
                    mode, kind, oid = entries[path]
                    if kind == "tree":
                        records.append((path, "dir", ""))
                    elif mode == GIT_SYMLINK_MODE:
                        _reject_public_tree_symlink(path, reader.read_limited(oid))
                    elif mode in GIT_REGULAR_MODES:
                        digest, size = file_digest(oid)
                        records.append((path, "file", digest))
                        mode_records.append((path, "mode", mode))
                        rel_bytes += size
                    else:
                        raise ProfileGenerationError(
                            f"tampered/unsupported Git tree mode rejected: {mode!r} for {path!r}"
                        )
            elif entry[1] == "blob":
                mode, _kind, oid = entry
                if mode == GIT_SYMLINK_MODE:
                    _reject_public_tree_symlink(rel, reader.read_limited(oid))
                elif mode in GIT_REGULAR_MODES:
                    digest, size = file_digest(oid)
                    records.append((rel, "file", digest))
                    mode_records.append((canon, "mode", mode))
                    rel_bytes += size
                else:
                    raise ProfileGenerationError(
                        f"tampered/unsupported Git tree mode rejected: {mode!r} for {rel!r}"
                    )
            else:
                raise ProfileGenerationError(f"unsupported Git tree entry for {rel!r}")
            inputs[rel] = _hash_git_records(records)
            mode_inputs[rel] = _hash_git_records(mode_records)
            combined_records.extend(records)
            combined_mode_records.extend(mode_records)
            total_bytes += rel_bytes
    return {
        "tree": tree_oid,
        "treeish": treeish,
        "source": "explicit_git_tree",
        "preserve_paths": paths,
        "inputs": inputs,
        "combined_input_sha256": _hash_git_records(combined_records),
        "mode_inputs": mode_inputs,
        "combined_mode_sha256": _hash_git_records(combined_mode_records),
        "entries": len(combined_records),
        "bytes": total_bytes,
        "missing": sorted(missing),
    }


def _load_expected_public_profile(expected: Any) -> dict[str, Any]:
    if isinstance(expected, (str, Path)):
        path = Path(expected)
        try:
            expected = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProfileGenerationError(f"cannot read public snapshot profile: {exc}") from exc
    if not isinstance(expected, dict):
        raise ProfileGenerationError("public snapshot profile must be a JSON object")
    if "type" in expected and expected.get("type") != "orchestration_input_profiles":
        raise ProfileGenerationError("public snapshot type mismatch")
    if "schema" in expected and (
        isinstance(expected.get("schema"), bool) or expected.get("schema") != 1
    ):
        raise ProfileGenerationError("public snapshot schema mismatch")
    if "profiles" in expected:
        if expected.get("type") != "orchestration_input_profiles":
            raise ProfileGenerationError("public snapshot type mismatch")
        if expected.get("schema") != 1:
            raise ProfileGenerationError("public snapshot schema mismatch")
        profiles = expected.get("profiles")
        if not isinstance(profiles, dict):
            raise ProfileGenerationError("public snapshot profiles missing")
        profile = profiles.get("public_checkout")
    else:
        profile = expected
    if not isinstance(profile, dict):
        raise ProfileGenerationError("public snapshot public_checkout profile missing")
    if profile.get("hydration") != "absent":
        raise ProfileGenerationError("public snapshot hydration must be 'absent'")
    if "hydrated_inputs_present" in profile and profile.get("hydrated_inputs_present") is not False:
        raise ProfileGenerationError("public snapshot hydrated_inputs_present must be false")
    if not isinstance(profile.get("inputs"), dict):
        raise ProfileGenerationError("public snapshot inputs missing")
    if any(not isinstance(key, str) for key in profile["inputs"]):
        raise ProfileGenerationError("public snapshot inputs keys must be strings")
    if not isinstance(profile.get("combined_input_sha256"), str):
        raise ProfileGenerationError("public snapshot combined hash missing")
    return profile


def validate_public_snapshot(
    root: Path,
    treeish: str,
    expected: Any,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a recorded public profile against an explicit Git tree/commit.

    This is exclusively an explicit Git-tree snapshot check. It never validates
    or excuses the live checkout; callers that need live freshness must use
    ``profile_matrices``/``--check`` separately. The result records that scope
    explicitly so a snapshot pass cannot be mistaken for live validation.
    """
    root_real = Path(root).resolve()
    cfg = config if config is not None else orch.load_config(root_real)
    if isinstance(expected, (str, Path)):
        expected_path = Path(expected)
        if not expected_path.is_absolute():
            expected_path = root_real / expected_path
        expected = expected_path
    profile = _load_expected_public_profile(expected)
    paths = _preserve_paths(cfg)
    snapshot = public_snapshot_from_git_tree(root_real, treeish, paths)
    if snapshot["missing"]:
        raise ProfileGenerationError(
            "public snapshot absent preserve paths: " + ", ".join(snapshot["missing"])
        )
    expected_inputs = profile["inputs"]
    expected_paths = sorted(expected_inputs)
    if expected_paths != paths:
        missing_expected = sorted(set(paths) - set(expected_inputs))
        extra_expected = sorted(set(expected_inputs) - set(paths))
        raise ProfileGenerationError(
            "public snapshot path set mismatch: "
            f"missing={missing_expected[:8]} extra={extra_expected[:8]}"
        )
    mismatched = [
        rel
        for rel in paths
        if not isinstance(expected_inputs.get(rel), str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_inputs[rel])
        or expected_inputs[rel] != snapshot["inputs"][rel]
    ]
    if mismatched:
        raise ProfileGenerationError(
            "public snapshot hash tamper/mismatch: " + ", ".join(mismatched[:8])
        )
    expected_combined = profile["combined_input_sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", expected_combined):
        raise ProfileGenerationError(
            "public snapshot hash tamper/mismatch: combined_input_sha256 malformed"
        )
    if expected_combined != snapshot["combined_input_sha256"]:
        raise ProfileGenerationError(
            "public snapshot hash tamper/mismatch: combined_input_sha256 "
            f"expected={expected_combined} actual={snapshot['combined_input_sha256']}"
        )
    mode_checked = False
    expected_mode_inputs = profile.get("mode_inputs")
    expected_combined_mode = profile.get("combined_mode_sha256")
    if expected_mode_inputs is not None or expected_combined_mode is not None:
        if not isinstance(expected_mode_inputs, dict) or not isinstance(expected_combined_mode, str):
            raise ProfileGenerationError("public snapshot mode metadata incomplete")
        if any(not isinstance(key, str) for key in expected_mode_inputs):
            raise ProfileGenerationError("public snapshot mode inputs keys must be strings")
        if sorted(expected_mode_inputs) != paths:
            raise ProfileGenerationError("public snapshot mode path set mismatch")
        mode_mismatch = [
            rel
            for rel in paths
            if not isinstance(expected_mode_inputs.get(rel), str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_mode_inputs[rel])
            or expected_mode_inputs[rel] != snapshot["mode_inputs"][rel]
        ]
        if mode_mismatch:
            raise ProfileGenerationError(
                "public snapshot mode hash tamper/mismatch: " + ", ".join(mode_mismatch[:8])
            )
        if not re.fullmatch(r"[0-9a-f]{64}", expected_combined_mode) or (
            expected_combined_mode != snapshot["combined_mode_sha256"]
        ):
            raise ProfileGenerationError(
                "public snapshot mode hash tamper/mismatch: combined_mode_sha256"
            )
        mode_checked = True
    return {
        "status": "pass",
        "source": "explicit_git_tree",
        "profile": "public_checkout",
        "validation_mode": "explicit_git_tree_snapshot",
        "live_worktree_checked": False,
        "mode_metadata_checked": mode_checked,
        "tree": snapshot["tree"],
        "treeish": treeish,
        "paths": paths,
        "inputs": snapshot["inputs"],
        "combined_input_sha256": snapshot["combined_input_sha256"],
        "combined_mode_sha256": snapshot["combined_mode_sha256"],
        "entries": snapshot["entries"],
        "bytes": snapshot["bytes"],
        "missing": snapshot["missing"],
    }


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
        public_mode_inputs, public_combined_mode = _hash_candidate_modes(candidate_dir, paths)
    live_profile = orch.detect_input_profile(root_real, config)
    return {
        "preserve_paths": paths,
        "live_profile": live_profile,
        "public_inputs": public_inputs,
        "public_combined": public_combined,
        "public_mode_inputs": public_mode_inputs,
        "public_combined_mode": public_combined_mode,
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
                "mode_inputs": matrices["public_mode_inputs"],
                "combined_mode_sha256": matrices["public_combined_mode"],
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
    if resolved == root.resolve() or resolved.is_dir():
        raise ProfileGenerationError(f"output path is not a file: {resolved}")
    return resolved


def _write_text_atomic(out: Path, text: str) -> None:
    """Write via an exclusively created sibling temp file, never a fixed symlink."""
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = -1
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=out.name + ".", suffix=".tmp", dir=str(out.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, out)
        tmp_name = None
    finally:
        if fd != -1:
            os.close(fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def generate(
    root: Path,
    config: dict[str, Any] | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    root_real = root.resolve()
    cfg = config if config is not None else orch.load_config(root_real)
    doc = build_profiles_document(root_real, cfg)
    out = _resolve_output(root_real, output_path)
    _write_text_atomic(out, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=SCRIPT_DIR.parents[1])
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--check", action="store_true", help="generate in memory and compare to --out (no writes)")
    parser.add_argument(
        "--validate-public-snapshot",
        action="store_true",
        help="validate a recorded public_checkout profile against --git-tree (read-only)",
    )
    parser.add_argument(
        "--git-tree",
        default=None,
        help="explicit Git tree/commit input for --validate-public-snapshot",
    )
    parser.add_argument(
        "--snapshot",
        type=Path,
        default=None,
        help="input-profiles JSON path for --validate-public-snapshot "
        "(default: coordination/evidence/orchestration/input-profiles.json)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve()
        if args.validate_public_snapshot:
            if args.check or args.out is not None:
                raise ProfileGenerationError(
                    "--validate-public-snapshot cannot be combined with --check or --out"
                )
            if not args.git_tree:
                raise ProfileGenerationError("--validate-public-snapshot requires --git-tree")
        elif args.git_tree is not None or args.snapshot is not None:
            raise ProfileGenerationError(
                "--git-tree/--snapshot require --validate-public-snapshot"
            )
        cfg = orch.load_config(root, args.config)
        if args.validate_public_snapshot:
            snapshot_path = (
                args.snapshot
                if args.snapshot is not None
                else Path("coordination/evidence/orchestration/input-profiles.json")
            )
            if not snapshot_path.is_absolute():
                snapshot_path = root / snapshot_path
            result = validate_public_snapshot(root, args.git_tree, snapshot_path, cfg)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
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
