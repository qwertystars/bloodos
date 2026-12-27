#!/usr/bin/env python3
"""Shared stdlib-only helpers for the portable isolated host-first comparison lane.

Owns only verification/sessions/bounded-storage/. No compiler, build, QEMU,
scope, Git write, external scratch, or delegation. Reads tracked published host
inputs (components/sessions) plus packaged explicit Blood deltas under this lane
and writes generated artifacts only under this lane.
"""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True

WORK = Path(__file__).resolve().parent.parent
ROOT = WORK.parents[2]
SCRIPTS = WORK / "scripts"
FIXTURES = WORK / "fixtures"
EVIDENCE = WORK / "evidence"
STAGE = WORK / "stage"
MANIFEST_PATH = FIXTURES / "comparison.json"
OUTCOMES_PATH = FIXTURES / "expected-outcomes.json"
PINS_PATH = WORK / "pins.json"
SNAPSHOT_MANIFEST = WORK / "snapshot" / "MANIFEST.sha256"
COMPARISON_SCHEMA = "bloodos.verification.sessions.bounded-storage.comparison.v1"
OUTCOMES_SCHEMA = "bloodos.verification.sessions.bounded-storage.expected-outcomes.v1"
PINS_SCHEMA = "bloodos.verification.sessions.bounded-storage.pins.v1"
ORACLE_SCHEMA = "bloodos.verification.sessions.bounded-storage.oracle.v1"
RESULT_SCHEMA = "bloodos.verification.sessions.bounded-storage.gated-results.v1"
COMPILER_VERSION = "0.0.23"
COMPILER_REL = ".bloodos/toolchains/bloodos-toolchain/v0.0.23/blood"
REQUIRED_COMMANDS = ["check", "lint", "vm", "native"]
ORACLE_FROZEN_MIRRORS = {
    "lifetime/exhaustion-expectations.json": "verification/sessions/bounded-storage/inputs/frozen/lifetime/exhaustion-expectations.json",
    "lifetime/incompatibilities.json": "verification/sessions/bounded-storage/inputs/frozen/lifetime/incompatibilities.json",
    "lifetime/oracle.txt": "verification/sessions/bounded-storage/inputs/frozen/lifetime/oracle.txt",
    "lifetime/transcripts.json": "verification/sessions/bounded-storage/inputs/frozen/lifetime/transcripts.json",
    "state/denial-poststate.txt": "verification/sessions/bounded-storage/inputs/frozen/state/denial-poststate.txt",
    "state/exploration.json": "verification/sessions/bounded-storage/inputs/frozen/state/exploration.json",
    "state/exploration.txt": "verification/sessions/bounded-storage/inputs/frozen/state/exploration.txt",
    "state/minimal-traces.txt": "verification/sessions/bounded-storage/inputs/frozen/state/minimal-traces.txt",
    "state/regression-traces.json": "verification/sessions/bounded-storage/inputs/frozen/state/regression-traces.json",
    "state/stale-handle.txt": "verification/sessions/bounded-storage/inputs/frozen/state/stale-handle.txt",
}
ORACLE_GENERATED_OUTPUTS = ("oracle.json", "quota-model.txt")
COUNT_COMMANDS = ["vm", "native"]
COUNT_KEYS = ["listed", "picked", "executed", "passed", "failed", "skipped", "refused"]
MAX_LOG_BYTES = 65536
LOG_HEADER_START = "=== verification/sessions/bounded-storage gated command ==="
LOG_HEADER_END = "=== stdout ==="
LOG_STDERR_MARK = "=== stderr ==="
TEST_RE = re.compile(r'^test\s+"([^"]+)"[^{]*\{', re.MULTILINE)
COUNT_RE = re.compile(
    r"listed=(\d+)\s+picked=(\d+)\s+executed=(\d+)\s+passed=(\d+)"
    r"\s+failed=(\d+)\s+skipped=(\d+)\s+refused=(\d+)"
)
OK_COUNT_RE = re.compile(
    r"^ok listed=(\d+)\s+picked=(\d+)\s+executed=(\d+)\s+passed=(\d+)"
    r"\s+failed=(\d+)\s+skipped=(\d+)\s+refused=(\d+)\s*$",
    re.MULTILINE,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json_sha(value) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_bytes(data.encode("utf-8"))


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_manifest() -> dict:
    return load_json(MANIFEST_PATH)


def load_outcomes() -> dict:
    return load_json(OUTCOMES_PATH)


def load_pins() -> dict:
    return load_json(PINS_PATH)


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


GENERIC_HOST_USER_NAMES = frozenset(
    {
        "root",
        "home",
        "user",
        "users",
        "admin",
        "guest",
        "test",
        "runner",
        "ubuntu",
        "nobody",
    }
)


def account_username() -> str:
    """Authoritative host account name from UID database; never a HOME basename."""
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except (KeyError, OSError):
        for key in ("LOGNAME", "USER", "USERNAME"):
            value = os.environ.get(key, "")
            if value:
                return value
        try:
            return Path.home().name
        except (RuntimeError, KeyError):
            return ""


def host_username() -> str:
    return account_username()


def _add_home_path(homes: set[str], value: str) -> None:
    if not value:
        return
    candidate = Path(value)
    if not candidate.is_absolute():
        return
    for path in (candidate,):
        text = str(path)
        if text in ("/", "/tmp", "/var/tmp"):
            continue
        homes.add(text.rstrip("/") or "/")
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError):
        resolved = None
    if resolved is not None:
        text = str(resolved)
        if text not in ("/", "/tmp", "/var/tmp"):
            homes.add(text.rstrip("/") or "/")


def host_identity_paths() -> set[str]:
    """Return host home paths (including aliases) forbidden in public artifacts."""
    homes: set[str] = set()
    try:
        env_home = str(Path.home())
    except (RuntimeError, KeyError):
        env_home = ""
    _add_home_path(homes, env_home)
    try:
        account_home = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError):
        account_home = ""
    _add_home_path(homes, account_home)
    return homes


def contains_host_identity(text: str) -> bool:
    """Detect host home paths/usernames without matching redirected HOME prose."""
    if not isinstance(text, str) or not text:
        return False
    for home in host_identity_paths():
        if home in text:
            return True
    user = account_username()
    if user:
        markers = (
            f"/home/{user}",
            f"/Users/{user}",
            f"\\Users\\{user}",
            f"~{user}",
            f"{user}@",
            f"USER={user}",
            f"LOGNAME={user}",
        )
        if any(marker in text for marker in markers):
            return True
        if len(user) >= 4 and user.lower() not in GENERIC_HOST_USER_NAMES:
            if re.search(rf"\b{re.escape(user)}\b", text):
                return True
    return False


def safe_relative(rel_path: str) -> bool:
    p = Path(rel_path)
    return (
        not p.is_absolute()
        and ".." not in p.parts
        and rel_path == p.as_posix()
        and not rel_path.startswith(".bloodos/private/")
        and rel_path != ".bloodos/private"
    )


def source_path(rel_path: str) -> Path:
    if not safe_relative(rel_path):
        raise ValueError(f"unsafe relative input path: {rel_path!r}")
    return ROOT / rel_path


def check_regular_file(path: Path, label: str, failures: list[str]) -> bool:
    if path.is_symlink():
        failures.append(f"symlinked input refused: {label}")
        return False
    if not path.is_file():
        failures.append(f"missing input: {label}")
        return False
    return True


def collect_inputs(comp: dict | None = None) -> dict[str, str]:
    comp = load_manifest() if comp is None else comp
    out: dict[str, str] = {}
    for item in comp["inputs"]:
        if not safe_relative(item):
            raise ValueError(f"unsafe input in manifest: {item!r}")
        path = ROOT / item
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(f"missing/symlink input {item}")
        out[item] = sha256_file(path)
    return dict(sorted(out.items()))


def collect_provenance(comp: dict | None = None) -> dict[str, str]:
    comp = load_manifest() if comp is None else comp
    out: dict[str, str] = {}
    for item in comp.get("provenance_files", []):
        if not safe_relative(item):
            raise ValueError(f"unsafe provenance input in manifest: {item!r}")
        path = ROOT / item
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(f"missing/symlink provenance input {item}")
        out[item] = sha256_file(path)
    return dict(sorted(out.items()))


def extract_tests(text: str) -> dict[str, str]:
    matches = list(TEST_RE.finditer(text))
    result: dict[str, str] = {}
    for index, match in enumerate(matches):
        start = match.start()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        result[match.group(1)] = text[start:end]
    return result


def split_literal_host_identity(text: str) -> bool:
    """Detect host identity reconstructed by adjacent/concatenated string literals."""
    if not isinstance(text, str) or not text:
        return False
    literal = r"""(?:"[^"\n]*"|'[^'\n]*')"""
    joined = re.compile(rf"""{literal}(?:\s*\+\s*{literal})+""")
    piece = re.compile(r"""(?:"([^"\n]*)"|'([^'\n]*)')""")
    for match in joined.finditer(text):
        pieces = [a or b for a, b in piece.findall(match.group(0))]
        if contains_host_identity("".join(pieces)):
            return True
    return False


def expected_test_identities(comp: dict) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Return the complete pinned (variant, file, test-name) identity set."""
    failures: list[str] = []
    records: list[tuple[str, str, str]] = []
    for variant in comp.get("variants", []):
        name = str(variant.get("name", ""))
        seen: set[tuple[str, str, str]] = set()
        for group in variant.get("test_groups", []):
            filename = str(group.get("file", ""))
            expected = group.get("expected_tests")
            required = group.get("required_test_names")
            if (
                not isinstance(expected, int)
                or isinstance(expected, bool)
                or expected <= 0
            ):
                failures.append(f"{name}:{filename}: invalid expected_tests")
                expected = 0
            if not isinstance(required, list) or not all(
                isinstance(item, str) and item for item in required
            ):
                failures.append(
                    f"{name}:{filename}: required_test_names must be a complete string list"
                )
                required = []
            if len(required) != len(set(required)):
                failures.append(f"{name}:{filename}: duplicate required_test_names")
            if len(required) != expected:
                failures.append(
                    f"{name}:{filename}: required_test_names count {len(required)} != expected {expected}"
                )
            for item in required:
                key = (name, filename, item)
                if key in seen:
                    failures.append(f"{name}:{filename}: duplicate test identity {item!r}")
                seen.add(key)
                records.append(key)
    if len(records) != len(set(records)):
        failures.append("duplicate test identities in comparison manifest")
    return sorted(records), failures


def test_identities_sha(comp: dict) -> str:
    records, failures = expected_test_identities(comp)
    if failures:
        raise ValueError("; ".join(failures[:5]))
    payload = json.dumps(
        [[variant, filename, test] for variant, filename, test in records],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return sha256_bytes(payload.encode("utf-8"))


def parse_counts(text: str) -> dict[str, int] | None:
    matches = list(COUNT_RE.finditer(text))
    if not matches:
        return None
    match = matches[-1]
    return {
        key: int(match.group(idx + 1))
        for idx, key in enumerate(COUNT_KEYS)
    }


def parse_ok_counts(text: str) -> dict[str, int] | None:
    """Parse a single final passing `ok listed=... picked=...` stdout summary.

    Only the captured stdout section before the deterministic stderr marker is
    trusted, and exactly one summary is required. This prevents a failing or
    fixture-only run from being accepted via a fabricated summary printed to
    stderr or via an additional trailing summary line.
    """
    stderr_sep = f"\n{LOG_STDERR_MARK}\n"
    if stderr_sep not in text:
        return None
    stdout_text = text.split(stderr_sep, 1)[0]
    matches = list(OK_COUNT_RE.finditer(stdout_text))
    if len(matches) != 1:
        return None
    match = matches[0]
    return {
        key: int(match.group(idx + 1))
        for idx, key in enumerate(COUNT_KEYS)
    }


def bound_log_text(text: str, max_bytes: int = MAX_LOG_BYTES) -> tuple[str, bool]:
    """Bound UTF-8 text to max_bytes, preserving head/tail and a truncation marker."""
    data = text.encode("utf-8")
    if len(data) <= max_bytes:
        return text, False
    marker_base = b"\n... [truncated] ...\n"
    reserve = len(marker_base) + 16
    if max_bytes < reserve + 2:
        raise ValueError("log byte bound too small for truncation marker")
    available = max_bytes - reserve
    head_budget = max(1, available // 2)
    tail_budget = max(1, available - head_budget)
    head_bytes = data[:head_budget].decode("utf-8", "ignore").encode("utf-8")
    tail_bytes = data[-tail_budget:].decode("utf-8", "ignore").encode("utf-8")
    omitted = len(data) - len(head_bytes) - len(tail_bytes)
    marker = f"\n... [truncated {omitted} bytes] ...\n".encode("utf-8")
    out = head_bytes + marker + tail_bytes
    if len(out) > max_bytes:
        # Only possible for very small bounds; never truncate the tail marker.
        excess = len(out) - max_bytes
        head_bytes = head_bytes[: max(0, len(head_bytes) - excess)]
        out = head_bytes + marker + tail_bytes
    return out.decode("utf-8", "ignore"), True


def expected_log_label(variant: str, command: str) -> str:
    return f"evidence/gated/{variant}-{command}.log"


def render_log_header(
    variant: str,
    command: str,
    compiler_sha256: str,
    stage_manifest_sha256: str,
    exit_code: int,
    elapsed_s: float,
    truncated: bool,
) -> str:
    return (
        f"{LOG_HEADER_START}\n"
        f"variant: {variant}\n"
        f"command: {command}\n"
        f"compiler_sha256: {compiler_sha256}\n"
        f"stage_manifest_sha256: {stage_manifest_sha256}\n"
        f"exit={exit_code} elapsed_s={elapsed_s:.2f}\n"
        f"truncated={'true' if truncated else 'false'}\n"
        f"{LOG_HEADER_END}\n"
    )


def staged_root(stage_root: Path, variant: str) -> Path:
    return stage_root / variant / "sessions"


def apply_unified_diff(text: str, patch_text: str) -> str:
    """Apply a strict single-file unified diff (context/exact old/new must match)."""
    src_lines = text.splitlines(keepends=True)
    patch_lines = patch_text.splitlines(keepends=True)
    out: list[str] = []
    src_index = 0
    hunks = 0
    i = 0
    while i < len(patch_lines):
        line = patch_lines[i]
        if line.startswith(("--- ", "+++ ", "diff ")):
            i += 1
            continue
        if line.startswith("@@ "):
            match = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if not match:
                raise ValueError(f"malformed hunk header: {line.rstrip()}")
            old_start = int(match.group(1))
            old_count = int(match.group(2) or "1")
            new_count = int(match.group(4) or "1")
            i += 1
            old_chunk: list[str] = []
            new_chunk: list[str] = []
            while i < len(patch_lines) and not patch_lines[i].startswith("@@ "):
                entry = patch_lines[i]
                if entry.startswith(" "):
                    old_chunk.append(entry[1:])
                    new_chunk.append(entry[1:])
                elif entry.startswith("-"):
                    old_chunk.append(entry[1:])
                elif entry.startswith("+"):
                    new_chunk.append(entry[1:])
                elif entry.startswith("\\"):
                    pass
                else:
                    raise ValueError(f"malformed patch line: {entry.rstrip()}")
                i += 1
            if len(old_chunk) != old_count or len(new_chunk) != new_count:
                raise ValueError("patch hunk counts do not match content")
            start = old_start - 1 if old_count else old_start
            if start < src_index or src_lines[start : start + old_count] != old_chunk:
                raise ValueError("patch context mismatch")
            out.extend(src_lines[src_index:start])
            out.extend(new_chunk)
            src_index = start + old_count
            hunks += 1
        else:
            raise ValueError(f"unexpected patch line: {line.rstrip()}")
    if hunks == 0:
        raise ValueError("patch contains no hunks")
    out.extend(src_lines[src_index:])
    return "".join(out)


def stage_overlay_map(comp: dict) -> dict[tuple[str, str], dict]:
    overlays: dict[tuple[str, str], dict] = {}
    for overlay in comp.get("stage_overlays", []):
        if not isinstance(overlay, dict):
            raise ValueError("stage_overlays entry is not an object")
        key = (overlay.get("variant"), overlay.get("staged_name"))
        if key in overlays:
            raise ValueError(f"duplicate stage overlay for {key}")
        for field in ("base_from", "patch"):
            if not safe_relative(str(overlay.get(field, ""))):
                raise ValueError(f"unsafe stage overlay field {field}: {overlay.get(field)!r}")
        for field in ("base_sha256", "patch_sha256", "patched_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(overlay.get(field, ""))):
                raise ValueError(f"bad stage overlay sha256 field {field}")
        overlays[key] = overlay
    return overlays


def _overlay_expected(overlay: dict) -> tuple[str, bytes, dict]:
    base = source_path(overlay["base_from"])
    if base.is_symlink() or not base.is_file():
        raise ValueError(f"missing/symlink overlay base {overlay['base_from']}")
    base_bytes = base.read_bytes()
    if sha256_bytes(base_bytes) != overlay["base_sha256"]:
        raise ValueError(f"overlay base changed: {overlay['base_from']}")
    patch = source_path(overlay["patch"])
    if patch.is_symlink() or not patch.is_file():
        raise ValueError(f"missing/symlink overlay patch {overlay['patch']}")
    patch_bytes = patch.read_bytes()
    if sha256_bytes(patch_bytes) != overlay["patch_sha256"]:
        raise ValueError(f"overlay patch changed: {overlay['patch']}")
    try:
        patched_text = apply_unified_diff(
            base_bytes.decode("utf-8"), patch_bytes.decode("utf-8")
        )
    except UnicodeDecodeError as exc:
        raise ValueError(f"overlay not valid UTF-8: {exc}") from exc
    patched_bytes = patched_text.encode("utf-8")
    if sha256_bytes(patched_bytes) != overlay["patched_sha256"]:
        raise ValueError("overlay patched bytes differ from pinned patched_sha256")
    return "patched", patched_bytes, overlay


def _delta_patch_expected(spec: dict) -> bytes | None:
    """Validate/apply an explicit package delta patch against published host base."""
    delta = spec.get("delta_patch")
    if delta is None:
        return None
    if not isinstance(delta, dict):
        raise ValueError(f"delta_patch for {spec.get('staged_name')} is not an object")
    for field in ("base_from", "patch"):
        if not safe_relative(str(delta.get(field, ""))):
            raise ValueError(f"unsafe delta_patch field {field}: {delta.get(field)!r}")
    for field in ("base_sha256", "patch_sha256", "patched_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", str(delta.get(field, ""))):
            raise ValueError(f"bad delta_patch sha256 field {field}")
    try:
        _label, patched_bytes, _delta = _overlay_expected(delta)
    except ValueError as exc:
        raise ValueError(f"delta_patch verification failed: {exc}") from exc
    source_rel = spec.get("from")
    if not isinstance(source_rel, str) or not safe_relative(source_rel):
        raise ValueError("delta_patch source path missing/unsafe")
    source = source_path(source_rel)
    if source.is_symlink() or not source.is_file():
        raise ValueError(f"missing/symlink explicit delta source {source_rel}")
    if sha256_bytes(patched_bytes) != sha256_file(source):
        raise ValueError(
            f"explicit delta {source_rel} differs from published host base + delta patch"
        )
    return patched_bytes


def build_stage(comp: dict | None = None, stage_root: Path = STAGE) -> dict[str, str]:
    """Build clean isolated per-variant packages from pinned read-only inputs."""
    comp = load_manifest() if comp is None else comp
    overlays = stage_overlay_map(comp)
    declared_keys = {
        (variant["name"], spec["staged_name"])
        for variant in comp["variants"]
        for spec in variant["files"]
    }
    for key in sorted(set(overlays) - declared_keys):
        raise ValueError(f"stage overlay does not match any staged file: {key}")
    if stage_root.is_symlink():
        raise ValueError("stage root is a symlink")
    if stage_root.exists():
        if stage_root.is_symlink():
            raise ValueError("stage root is a symlink")
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True)
    entries: dict[str, str] = {}
    for variant in comp["variants"]:
        name = variant["name"]
        target = staged_root(stage_root, name)
        target.mkdir(parents=True)
        seen: set[str] = set()
        for spec in variant["files"]:
            src_rel = spec["from"]
            staged_name = spec["staged_name"]
            if not safe_relative(src_rel):
                raise ValueError(f"unsafe source path {src_rel!r}")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", staged_name) or staged_name in (".", ".."):
                raise ValueError(f"unsafe staged filename {staged_name!r}")
            if staged_name in seen:
                raise ValueError(f"duplicate staged filename {name}/{staged_name}")
            seen.add(staged_name)
            src = ROOT / src_rel
            if src.is_symlink() or not src.is_file():
                raise ValueError(f"missing/symlink staged source {src_rel}")
            dest = target / staged_name
            if dest.exists() or dest.is_symlink():
                raise ValueError(f"unexpected staged destination {dest}")
            overlay = overlays.get((name, staged_name))
            if overlay is not None:
                if overlay["base_from"] != src_rel:
                    raise ValueError(
                        f"overlay base_from mismatch for {name}/{staged_name}"
                    )
                _label, staged_bytes, _overlay = _overlay_expected(overlay)
                dest.write_bytes(staged_bytes)
            else:
                delta_bytes = _delta_patch_expected(spec)
                if delta_bytes is not None:
                    dest.write_bytes(delta_bytes)
                else:
                    shutil.copyfile(src, dest)
            entries[f"{name}/sessions/{staged_name}"] = sha256_file(dest)
    manifest_text = "".join(
        f"{digest}  {path}\n" for path, digest in sorted(entries.items())
    )
    (stage_root / "MANIFEST.sha256").write_text(manifest_text, encoding="utf-8")
    return dict(sorted(entries.items()))


def read_stage_manifest(stage_root: Path = STAGE) -> dict[str, str] | None:
    path = stage_root / "MANIFEST.sha256"
    if path.is_symlink() or not path.is_file():
        return None
    entries: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            return None
        digest, rel_path = parts[0], parts[1].strip()
        if not safe_relative(rel_path) or rel_path in entries:
            return None
        entries[rel_path] = digest
    return entries


def stage_manifest_sha(stage_root: Path = STAGE) -> str | None:
    path = stage_root / "MANIFEST.sha256"
    if path.is_symlink() or not path.is_file():
        return None
    return sha256_file(path)


def verify_stage(comp: dict | None = None, stage_root: Path = STAGE) -> list[str]:
    comp = load_manifest() if comp is None else comp
    failures: list[str] = []
    if stage_root.is_symlink() or not stage_root.is_dir():
        return ["stage root missing or symlink"]
    try:
        overlays = stage_overlay_map(comp)
    except ValueError as exc:
        return [f"invalid stage overlay metadata: {exc}"]
    listed = read_stage_manifest(stage_root)
    if listed is None:
        failures.append("stage manifest missing/malformed")
        listed = {}
    expected: dict[str, str] = {}
    for variant in comp["variants"]:
        name = variant["name"]
        target = staged_root(stage_root, name)
        if target.is_symlink() or not target.is_dir():
            failures.append(f"missing staged variant {name}")
            continue
        expected_files = sorted({spec["staged_name"] for spec in variant["files"]})
        actual_files = sorted(p.name for p in target.iterdir())
        if actual_files != expected_files:
            failures.append(
                f"staged file set mismatch for {name}: {actual_files} != {expected_files}"
            )
        spec_by_name = {spec["staged_name"]: spec for spec in variant["files"]}
        for filename in actual_files:
            path = target / filename
            if path.is_symlink() or not path.is_file():
                failures.append(f"non-regular staged file {name}/{filename}")
                continue
            actual_sha = sha256_file(path)
            expected[f"{name}/sessions/{filename}"] = actual_sha
            spec = spec_by_name.get(filename)
            if spec is None:
                continue
            src = source_path(spec["from"])
            if src.is_symlink() or not src.is_file():
                failures.append(f"missing/symlink base input for {name}/{filename}")
                continue
            overlay = overlays.get((name, filename))
            if overlay is not None:
                if overlay["base_from"] != spec["from"]:
                    failures.append(f"overlay base_from mismatch for {name}/{filename}")
                    continue
                try:
                    _label, staged_bytes, _overlay = _overlay_expected(overlay)
                except ValueError as exc:
                    failures.append(f"overlay verify failed for {name}/{filename}: {exc}")
                    continue
                if sha256_bytes(staged_bytes) != overlay["patched_sha256"]:
                    failures.append(f"overlay patched hash mismatch for {name}/{filename}")
                if actual_sha != overlay["patched_sha256"]:
                    failures.append(f"staged overlay bytes differ for {name}/{filename}")
                if sha256_file(src) != overlay["base_sha256"]:
                    failures.append(f"owner base changed for {name}/{filename}")
            else:
                try:
                    delta_bytes = _delta_patch_expected(spec)
                except ValueError as exc:
                    failures.append(f"delta patch verify failed for {name}/{filename}: {exc}")
                    delta_bytes = None
                if delta_bytes is not None:
                    if actual_sha != sha256_bytes(delta_bytes):
                        failures.append(
                            f"staged delta patch result differs for {name}/{filename}"
                        )
                elif actual_sha != sha256_file(src):
                    failures.append(f"staged bytes differ from pinned input for {name}/{filename}")
    if listed != expected:
        failures.append("stage manifest does not match staged bytes")
    for path in sorted(stage_root.rglob("*")):
        if path.is_symlink():
            failures.append(f"symlink in stage: {path.relative_to(stage_root).as_posix()}")
    return failures


def expected_test_inventory(comp: dict | None = None, stage_root: Path = STAGE) -> tuple[dict, list[str]]:
    comp = load_manifest() if comp is None else comp
    _identity_records, identity_failures = expected_test_identities(comp)
    failures: list[str] = list(identity_failures)
    inventory: dict[str, dict] = {}
    for variant in comp["variants"]:
        name = variant["name"]
        target = staged_root(stage_root, name)
        groups = variant["test_groups"]
        group_by_file = {group["file"]: group for group in groups}
        discovered_by_file: dict[str, list[str]] = {}
        if target.is_dir():
            for path in sorted(target.glob("*.blood")):
                discovered_by_file[path.name] = list(extract_tests(path.read_text(encoding="utf-8")))
        all_names: list[str] = []
        group_report: dict[str, dict] = {}
        for group in groups:
            filename = group["file"]
            names = discovered_by_file.get(filename)
            if names is None:
                failures.append(f"{name}: missing test group file {filename}")
                names = []
            required_names = group.get("required_test_names")
            if not isinstance(required_names, list):
                required_names = []
            if len(names) != group["expected_tests"]:
                failures.append(
                    f"{name}:{filename}: discovered {len(names)} tests, expected {group['expected_tests']}"
                )
            for required in required_names:
                if required not in names:
                    failures.append(f"{name}:{filename}: missing discovered test {required!r}")
            for extra in sorted(set(names) - set(required_names)):
                failures.append(f"{name}:{filename}: unexpected discovered test {extra!r}")
            all_names.extend(names)
            group_report[filename] = {
                "count": len(names),
                "expected": group["expected_tests"],
                "tests": names,
            }
        # Any .blood file with test declarations must be declared in test_groups.
        for filename, names in discovered_by_file.items():
            if names and filename not in group_by_file:
                failures.append(f"{name}: undeclared test-bearing file {filename}")
        if len(all_names) != variant["expected_tests"]:
            failures.append(
                f"{name}: total discovered tests {len(all_names)} != expected {variant['expected_tests']}"
            )
        if len(all_names) != len(set(all_names)):
            duplicates = sorted({n for n in all_names if all_names.count(n) > 1})
            failures.append(f"{name}: duplicate test names {duplicates}")
        inventory[name] = {
            "expected_total": variant["expected_tests"],
            "discovered_total": len(all_names),
            "groups": group_report,
        }
    return inventory, failures


def verify_stage_policy(comp: dict | None = None, expected: dict | None = None) -> list[str]:
    """Refuse cross-policy staged sources/fixtures and missing required policy tokens."""
    comp = load_manifest() if comp is None else comp
    expected = load_outcomes() if expected is None else expected
    failures: list[str] = []
    isolation_names = {
        item["fixture"] for item in expected.get("cross_variant_fixture_isolation", [])
    }
    fixture_usage: dict[str, list[str]] = {}
    for variant in comp["variants"]:
        name = variant["name"]
        root = staged_root(STAGE, name)
        if root.is_symlink() or not root.is_dir():
            failures.append(f"{name}: missing/symlink staged variant directory")
            continue
        parts: list[str] = []
        for path in sorted(root.iterdir()):
            if path.is_symlink() or not path.is_file():
                failures.append(f"{name}: non-regular staged entry {path.name}")
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                failures.append(f"{name}/{path.name}: unreadable {type(exc).__name__}")
                continue
            parts.append(text)
            if path.name in isolation_names:
                fixture_usage.setdefault(path.name, []).append(name)
        texts = "\n".join(parts)
        for token in variant.get("forbidden_tokens", []):
            if token in texts:
                failures.append(f"{name}: forbidden policy token present: {token}")
        for token in comp.get("required_tokens_by_variant", {}).get(name, []):
            if token not in texts:
                failures.append(f"{name}: required policy token missing: {token}")
    for isolation in expected.get("cross_variant_fixture_isolation", []):
        fixture = isolation["fixture"]
        allowed = isolation["allowed_variant"]
        observed = fixture_usage.get(fixture, [])
        if observed != [allowed]:
            failures.append(
                f"{fixture}: fixture usage {observed!r} != allowed-only [{allowed!r}]"
            )
        for forbidden in isolation.get("forbidden_variants", []):
            root = staged_root(STAGE, forbidden)
            if root.is_dir() and not root.is_symlink() and (root / fixture).exists():
                failures.append(f"{fixture}: cross-policy fixture present in {forbidden}")
    # Quota-only public API/source symbols must stay out of ready and be present in quota.
    ready_root = staged_root(STAGE, "ready")
    quota_root = staged_root(STAGE, "quota_release")
    quota_symbols = (
        "GenerationExhausted",
        "initial_display_generation",
        "p_reclaim_sessions",
        "p_reclaim_caps",
        "p_revocation_tombstone",
        "GUEST_MAX_REVOCATION_HISTORY",
    )
    source_names = ("sessions.blood", "session_policy.blood", "session_storage.blood")
    if ready_root.is_dir() and not ready_root.is_symlink():
        ready_text = "\n".join(
            (ready_root / filename).read_text(encoding="utf-8")
            for filename in source_names
            if (ready_root / filename).is_file()
            and not (ready_root / filename).is_symlink()
        )
        for token in quota_symbols + ("RevocationTombstone",):
            if token in ready_text:
                failures.append(f"ready: quota-only symbol present: {token}")
    if quota_root.is_dir() and not quota_root.is_symlink():
        quota_text = "\n".join(
            (quota_root / filename).read_text(encoding="utf-8")
            for filename in source_names
            if (quota_root / filename).is_file()
            and not (quota_root / filename).is_symlink()
        )
        for token in quota_symbols:
            if token not in quota_text:
                failures.append(f"quota_release: quota source symbol missing: {token}")
    return failures


def current_compiler() -> dict[str, str] | None:
    path = ROOT / COMPILER_REL
    if path.is_symlink() or not path.is_file():
        return None
    return {"version": COMPILER_VERSION, "sha256": sha256_file(path)}


def result_binding_hashes() -> dict[str, str]:
    return {
        "pins_sha256": sha256_file(PINS_PATH),
        "comparison_manifest_sha256": sha256_file(MANIFEST_PATH),
        "expected_outcomes_sha256": sha256_file(OUTCOMES_PATH),
        "transcript_expectations_sha256": sha256_file(
            FIXTURES / "transcript-expectations.json"
        ),
        "state_transcript_expectations_sha256": sha256_file(
            FIXTURES / "state-transcript-expectations.json"
        ),
        "snapshot_manifest_sha256": sha256_file(SNAPSHOT_MANIFEST),
    }


def synthetic_log_body(
    variant: str,
    command: str,
    total: int,
    compiler_sha256: str,
    stage_sha: str,
) -> str:
    """Deterministic well-formed synthetic log for validator controls (never gated evidence)."""
    header = render_log_header(variant, command, compiler_sha256, stage_sha, 0, 0.00, False)
    if command in COUNT_COMMANDS:
        summary = (
            f"ok listed=0 picked={total} executed={total} passed={total} "
            "failed=0 skipped=0 refused=0\n"
        )
        body = f"variant={variant} command={command} tests={total}\n{summary}"
    else:
        body = f"variant={variant} command={command} ok\n"
    return header + body + LOG_STDERR_MARK + "\n"


def synthetic_pass_result(comp: dict, pins: dict, inputs: dict[str, str], stage_sha: str) -> dict:
    variants: dict[str, dict] = {}
    for variant in comp["variants"]:
        name = variant["name"]
        total = variant["expected_tests"]
        counts = {
            "listed": 0,
            "picked": total,
            "executed": total,
            "passed": total,
            "failed": 0,
            "skipped": 0,
            "refused": 0,
        }
        commands: dict[str, dict] = {}
        for command in REQUIRED_COMMANDS:
            label = expected_log_label(name, command)
            body = synthetic_log_body(
                name, command, total, pins["compiler"]["sha256"], stage_sha
            )
            log_bytes = len(body.encode("utf-8"))
            record = {
                "exit": 0,
                "log": label,
                "log_sha256": sha256_bytes(body.encode("utf-8")),
                "log_bytes": log_bytes,
                "truncated": False,
                "elapsed_s": 0.0,
            }
            if command in COUNT_COMMANDS:
                record["counts"] = dict(counts)
            commands[command] = record
        variants[name] = {
            "classification": variant["expected_classification"],
            "expected_tests": total,
            "commands": commands,
        }
    return {
        "schema": RESULT_SCHEMA,
        "scope": "host-first isolated Blood check/lint/VM/native comparison; no QEMU/guest boot",
        "status": "PASS",
        "compiler": dict(pins["compiler"]),
        "inputs_sha256": dict(inputs),
        "stage_manifest_sha256": stage_sha,
        **result_binding_hashes(),
        "variants": variants,
    }


def _safe_log_label(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    p = Path(value)
    if p.is_absolute() or ".." in p.parts:
        return False
    if value.startswith(".bloodos/private"):
        return False
    if contains_host_identity(value):
        return False
    return True


def pins_provenance_contract_refusals(
    comp: dict, pins: dict, current_inputs: dict[str, str]
) -> list[str]:
    """Validate non-identity pins contract: provenance files and oracle outputs."""
    refusals: list[str] = []
    try:
        provenance = collect_provenance(comp)
    except Exception as exc:  # noqa: BLE001
        refusals.append(
            f"stale_contract: pins provenance cannot be computed: {type(exc).__name__}: {exc}"
        )
    else:
        if pins.get("provenance_sha256") != provenance:
            refusals.append(
                "stale_contract: pins provenance_sha256 differs from current provenance inputs"
            )
    declared = pins.get("oracle_outputs_sha256")
    expected_keys = sorted([*ORACLE_FROZEN_MIRRORS, *ORACLE_GENERATED_OUTPUTS])
    if not isinstance(declared, dict) or sorted(declared) != expected_keys:
        refusals.append(
            "stale_contract: pins oracle_outputs_sha256 does not match current oracle output set"
        )
        return refusals
    oracle_ok = True
    for output_name, input_rel in sorted(ORACLE_FROZEN_MIRRORS.items()):
        want = current_inputs.get(input_rel)
        if want is None or declared.get(output_name) != want:
            oracle_ok = False
    oracle_dir = EVIDENCE / "oracle"
    if oracle_dir.is_symlink() or not oracle_dir.is_dir():
        refusals.append(
            "stale_contract: pinned oracle evidence directory is missing or symlinked"
        )
        oracle_ok = False
        oracle_doc = None
    else:
        oracle_doc = None
        for name in ORACLE_GENERATED_OUTPUTS:
            path = oracle_dir / name
            if path.is_symlink() or not path.is_file():
                refusals.append(
                    f"stale_contract: pinned oracle output {name} is missing or symlinked"
                )
                oracle_ok = False
                continue
            if declared.get(name) != sha256_file(path):
                oracle_ok = False
        oracle_json = oracle_dir / "oracle.json"
        if oracle_json.is_file() and not oracle_json.is_symlink():
            try:
                oracle_doc = load_json(oracle_json)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                refusals.append(
                    f"stale_contract: pinned oracle evidence malformed: {type(exc).__name__}"
                )
                oracle_ok = False
    if isinstance(oracle_doc, dict):
        if oracle_doc.get("schema") != ORACLE_SCHEMA:
            refusals.append("stale_contract: pinned oracle evidence schema mismatch")
            oracle_ok = False
        if oracle_doc.get("input_sha256") != current_inputs:
            refusals.append("stale_contract: pinned oracle evidence input binding stale")
            oracle_ok = False
    elif oracle_doc is None and not any(
        "pinned oracle evidence malformed" in item for item in refusals
    ):
        refusals.append("stale_contract: pinned oracle evidence document missing")
        oracle_ok = False
    if not oracle_ok:
        refusals.append(
            "stale_contract: pins oracle_outputs_sha256 differs from current pinned oracle outputs"
        )
    return refusals


def validate_results_document(
    doc,
    comp: dict,
    expected: dict,
    pins: dict,
    current_inputs: dict[str, str],
    current_stage_sha: str | None,
) -> list[str]:
    """Return fail-closed refusal codes; empty list means accepted fresh PASS result."""
    refusals: list[str] = []
    if not isinstance(doc, dict):
        return ["malformed_result: result document is not a JSON object"]
    if doc.get("schema") != RESULT_SCHEMA:
        refusals.append(f"schema_mismatch: expected {RESULT_SCHEMA}")
    if doc.get("status") != "PASS":
        refusals.append(f"status_not_pass: {doc.get('status')!r}")

    compiler = doc.get("compiler")
    pin_compiler = pins.get("compiler", {})
    if not isinstance(compiler, dict):
        refusals.append("compiler_mismatch: missing compiler object")
    else:
        if compiler.get("version") != pin_compiler.get("version"):
            refusals.append(
                f"compiler_mismatch: version {compiler.get('version')!r} != {pin_compiler.get('version')!r}"
            )
        if compiler.get("sha256") != pin_compiler.get("sha256"):
            refusals.append("compiler_mismatch: blood binary sha256 differs from pin")

    doc_inputs = doc.get("inputs_sha256")
    if not isinstance(doc_inputs, dict):
        refusals.append("stale_inputs: missing inputs_sha256 binding")
    elif doc_inputs != current_inputs:
        missing = sorted(set(current_inputs) - set(doc_inputs))
        extra = sorted(set(doc_inputs) - set(current_inputs))
        changed = sorted(
            k for k in set(doc_inputs) & set(current_inputs)
            if doc_inputs[k] != current_inputs[k]
        )
        refusals.append(
            f"stale_inputs: missing={len(missing)} extra={len(extra)} changed={changed[:5]}"
        )

    if not current_stage_sha:
        refusals.append("stale_stage: current stage manifest missing")
    elif doc.get("stage_manifest_sha256") != current_stage_sha:
        refusals.append("stale_stage: stage manifest sha256 differs from current stage")

    for key, want in result_binding_hashes().items():
        if doc.get(key) != want:
            refusals.append(f"stale_contract: {key} differs from current comparison contract")

    if pins.get("schema") != PINS_SCHEMA:
        refusals.append("stale_contract: pins schema differs from current comparison contract")
    _identity_records, identity_failures = expected_test_identities(comp)
    identity_sha = None if identity_failures else test_identities_sha(comp)
    if identity_failures:
        refusals.append(
            "stale_contract: comparison manifest test identities invalid: "
            + "; ".join(identity_failures[:5])
        )
    elif pins.get("test_identities_sha256") != identity_sha:
        refusals.append(
            "stale_contract: pins test_identities_sha256 differs from current comparison manifest"
        )
    expected_tests = {
        str(variant.get("name", "")): variant.get("expected_tests")
        for variant in comp.get("variants", [])
    }
    if pins.get("expected_tests") != expected_tests:
        refusals.append(
            "stale_contract: pins expected_tests differs from current comparison manifest"
        )
    if pins.get("policy_separation_mode") != comp.get("policy_separation", {}).get("mode"):
        refusals.append(
            "stale_contract: pins policy_separation_mode differs from current comparison manifest"
        )
    refusals.extend(pins_provenance_contract_refusals(comp, pins, current_inputs))

    variants = doc.get("variants")
    if not isinstance(variants, dict):
        refusals.append("missing_variant: variants object missing")
        return refusals
    expected_names = [v["name"] for v in comp["variants"]]
    for name in expected_names:
        if name not in variants:
            refusals.append(f"missing_variant: {name}")
    for name in sorted(set(variants) - set(expected_names)):
        refusals.append(f"unexpected_variant: {name}")

    for variant in comp["variants"]:
        name = variant["name"]
        record = variants.get(name)
        if name in variants and not isinstance(record, dict):
            refusals.append(f"malformed_result: {name} variant record is not an object")
        if not isinstance(record, dict):
            continue
        if record.get("classification") != variant["expected_classification"]:
            refusals.append(
                f"unexpected_classification: {name} {record.get('classification')!r}"
            )
        if record.get("expected_tests") != variant["expected_tests"]:
            refusals.append(
                f"unexpected_outcome: {name} expected_tests {record.get('expected_tests')!r} "
                f"!= {variant['expected_tests']}"
            )
        commands = record.get("commands")
        if not isinstance(commands, dict):
            refusals.append(f"malformed_result: {name} commands is not an object")
            continue
        for command in REQUIRED_COMMANDS:
            if command not in commands:
                refusals.append(f"missing_command: {name}/{command}")
        for command in sorted(set(commands) - set(REQUIRED_COMMANDS)):
            refusals.append(f"unexpected_command: {name}/{command}")
        for command in REQUIRED_COMMANDS:
            cmd = commands.get(command)
            if command in commands and not isinstance(cmd, dict):
                refusals.append(
                    f"malformed_result: {name}/{command} command record is not an object"
                )
            if not isinstance(cmd, dict):
                continue
            exit_code = cmd.get("exit")
            if isinstance(exit_code, bool) or not isinstance(exit_code, int):
                refusals.append(f"malformed_result: {name}/{command} exit not integer")
            elif exit_code != 0:
                refusals.append(f"unexpected_outcome: {name}/{command} exit={exit_code}")
            expected_label = expected_log_label(name, command)
            if cmd.get("log") != expected_label or not _safe_log_label(cmd.get("log")):
                refusals.append(f"unsafe_log_path: {name}/{command}")
            log_sha = cmd.get("log_sha256")
            if not isinstance(log_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", log_sha):
                refusals.append(f"malformed_result: {name}/{command} log_sha256 invalid")
            log_bytes = cmd.get("log_bytes")
            if (
                isinstance(log_bytes, bool)
                or not isinstance(log_bytes, int)
                or log_bytes <= 0
                or log_bytes > MAX_LOG_BYTES
            ):
                refusals.append(f"bounded_log_violation: {name}/{command} log_bytes={log_bytes!r}")
            if not isinstance(cmd.get("truncated"), bool):
                refusals.append(f"malformed_result: {name}/{command} truncated not bool")
            elapsed = cmd.get("elapsed_s")
            if (
                isinstance(elapsed, bool)
                or not isinstance(elapsed, (int, float))
                or not (elapsed >= 0)
                or elapsed != elapsed
                or elapsed in (float("inf"), float("-inf"))
            ):
                refusals.append(f"malformed_result: {name}/{command} elapsed_s invalid")
            if command in COUNT_COMMANDS:
                counts = cmd.get("counts")
                if not isinstance(counts, dict):
                    refusals.append(f"missing_count: {name}/{command}")
                    continue
                if any(key not in counts for key in COUNT_KEYS):
                    refusals.append(f"missing_count: {name}/{command} missing keys")
                    continue
                if any(
                    isinstance(counts[key], bool) or not isinstance(counts[key], int)
                    for key in COUNT_KEYS
                ):
                    refusals.append(f"malformed_result: {name}/{command} count not integer")
                    continue
                if (
                    counts["failed"] != 0
                    or counts["skipped"] != 0
                    or counts["refused"] != 0
                ):
                    refusals.append(
                        f"unexpected_outcome: {name}/{command} failed/skipped/refused nonzero"
                    )
                if (
                    counts["picked"] != variant["expected_tests"]
                    or counts["executed"] != variant["expected_tests"]
                    or counts["passed"] != variant["expected_tests"]
                ):
                    refusals.append(
                        f"unexpected_count: {name}/{command} "
                        f"picked/executed/passed={counts['picked']}/{counts['executed']}/{counts['passed']} "
                        f"!= {variant['expected_tests']}"
                    )
            elif "counts" in cmd:
                refusals.append(f"malformed_result: {name}/{command} unexpected counts")
    # Classification manifests must cover all variant names and all incompatibility classes.
    if set(expected.get("variant_expectations", {})) != set(expected_names):
        refusals.append("classification_manifest: variant set mismatch")
    if len(expected.get("incompatibility_classes", [])) < 8:
        refusals.append("classification_manifest: incomplete incompatibility classes")
    return refusals


def validate_log_files(
    doc,
    comp: dict,
    results_path: Path,
) -> list[str]:
    """Validate referenced gated logs for genuine header/hash/exit/count content."""
    refusals: list[str] = []
    if not isinstance(doc, dict):
        return ["malformed_result: result document is not a JSON object"]
    parents = results_path.parents
    if (
        results_path.name != "results.json"
        or len(parents) < 3
        or parents[0].name != "gated"
        or parents[1].name != "evidence"
    ):
        return ["unsafe_result_layout: results must live at <base>/evidence/gated/results.json"]
    base = parents[2]
    try:
        base.resolve().relative_to(WORK.resolve())
    except ValueError:
        return [
            "unsafe_result_layout: evidence base must stay inside verification/sessions/bounded-storage"
        ]
    work_abs = Path(os.path.abspath(WORK))
    base_abs = Path(os.path.abspath(base))
    try:
        rel_base = base_abs.relative_to(work_abs)
    except ValueError:
        return [
            "unsafe_result_layout: evidence base must stay inside verification/sessions/bounded-storage"
        ]
    cursor = work_abs
    for part in rel_base.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return ["unsafe_result_layout: result evidence base contains a symlink"]
    gated_dir = results_path.parent
    evidence_dir = results_path.parents[1]
    if (
        results_path.is_symlink()
        or base.is_symlink()
        or evidence_dir.is_symlink()
        or gated_dir.is_symlink()
    ):
        return ["unsafe_result_layout: result evidence/gated directory is a symlink"]
    expected_entries = {"results.json"} | {
        Path(expected_log_label(variant["name"], command)).name
        for variant in comp["variants"]
        for command in REQUIRED_COMMANDS
    }
    try:
        actual_entries = sorted(path.name for path in gated_dir.iterdir())
    except OSError:
        return ["unsafe_result_layout: cannot list result gated directory"]
    extra_entries = [name for name in actual_entries if name not in expected_entries]
    if extra_entries:
        refusals.append(f"unexpected_log_entry: {', '.join(extra_entries[:5])}")
    variants = doc.get("variants")
    if not isinstance(variants, dict):
        return ["missing_variant: variants object missing"]
    compiler = doc.get("compiler")
    compiler_sha = compiler.get("sha256") if isinstance(compiler, dict) else None
    stage_sha = doc.get("stage_manifest_sha256")
    for variant in comp["variants"]:
        name = variant["name"]
        record = variants.get(name)
        if not isinstance(record, dict):
            continue
        commands = record.get("commands")
        if not isinstance(commands, dict):
            continue
        for command in REQUIRED_COMMANDS:
            cmd = commands.get(command)
            if not isinstance(cmd, dict):
                continue
            label = expected_log_label(name, command)
            if cmd.get("log") != label:
                refusals.append(f"unsafe_log_path: {name}/{command}")
                continue
            log_path = base / label
            if log_path.is_symlink():
                refusals.append(f"unsafe_log_path: {name}/{command} symlink")
                continue
            if not log_path.is_file():
                refusals.append(f"missing_log: {name}/{command}")
                continue
            try:
                data = log_path.read_bytes()
            except OSError:
                refusals.append(f"malformed_log: {name}/{command} unreadable")
                continue
            if len(data) > MAX_LOG_BYTES:
                refusals.append(
                    f"bounded_log_violation: {name}/{command} bytes={len(data)}"
                )
            if cmd.get("log_bytes") != len(data):
                refusals.append(
                    f"log_size_mismatch: {name}/{command} recorded={cmd.get('log_bytes')!r} actual={len(data)}"
                )
            if cmd.get("log_sha256") != sha256_bytes(data):
                refusals.append(f"log_hash_mismatch: {name}/{command}")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                refusals.append(f"malformed_log: {name}/{command} not utf-8")
                continue
            if contains_host_identity(text):
                refusals.append(f"unsafe_log_content: {name}/{command} host path/user leak")
            prefix = f"{LOG_HEADER_START}\n"
            if not text.startswith(prefix):
                refusals.append(f"log_header_mismatch: {name}/{command} missing header start")
                continue
            marker_pos = text.find(LOG_HEADER_END + "\n")
            if marker_pos < 0:
                refusals.append(f"log_header_mismatch: {name}/{command} missing header end")
                continue
            header = text[len(prefix) : marker_pos]
            header_lines = header.splitlines()
            expected_pairs = [
                f"variant: {name}",
                f"command: {command}",
                f"compiler_sha256: {compiler_sha}",
                f"stage_manifest_sha256: {stage_sha}",
                f"truncated={'true' if cmd.get('truncated') is True else 'false'}",
            ]
            for pair in expected_pairs:
                if header_lines.count(pair) != 1:
                    refusals.append(
                        f"log_header_mismatch: {name}/{command} invalid {pair.split(':', 1)[0]}"
                    )
            if len(header_lines) != 6:
                refusals.append(f"log_header_mismatch: {name}/{command} unexpected header lines")
            exit_lines = [line for line in header_lines if line.startswith("exit=")]
            exit_match = (
                re.fullmatch(r"exit=(-?\d+) elapsed_s=(\d+\.\d+)", exit_lines[0])
                if len(exit_lines) == 1
                else None
            )
            if exit_match is None or int(exit_match.group(1)) != cmd.get("exit"):
                refusals.append(f"log_exit_mismatch: {name}/{command}")
            if exit_match is not None:
                recorded_elapsed = cmd.get("elapsed_s")
                if (
                    isinstance(recorded_elapsed, (int, float))
                    and not isinstance(recorded_elapsed, bool)
                ):
                    header_elapsed = float(exit_match.group(2))
                    if abs(header_elapsed - float(recorded_elapsed)) > 0.006:
                        refusals.append(
                            f"log_elapsed_mismatch: {name}/{command}"
                        )
            if (LOG_STDERR_MARK + "\n") not in text:
                refusals.append(f"malformed_log: {name}/{command} missing stderr marker")
            has_trunc_marker = "... [truncated " in text
            if cmd.get("truncated") is True and not has_trunc_marker:
                refusals.append(f"log_truncation_mismatch: {name}/{command} marker missing")
            if cmd.get("truncated") is False and has_trunc_marker:
                refusals.append(f"log_truncation_mismatch: {name}/{command} unexpected marker")
            if command in COUNT_COMMANDS:
                logged_counts = parse_ok_counts(text)
                if logged_counts is None:
                    refusals.append(f"log_count_mismatch: {name}/{command} no ok summary")
                    continue
                if logged_counts != cmd.get("counts"):
                    refusals.append(
                        f"log_count_mismatch: {name}/{command} log={logged_counts} doc={cmd.get('counts')!r}"
                    )
                if (
                    logged_counts["picked"] != variant["expected_tests"]
                    or logged_counts["executed"] != variant["expected_tests"]
                    or logged_counts["passed"] != variant["expected_tests"]
                    or logged_counts["failed"] != 0
                    or logged_counts["skipped"] != 0
                    or logged_counts["refused"] != 0
                ):
                    refusals.append(
                        f"log_count_mismatch: {name}/{command} counts != expected total {variant['expected_tests']}"
                    )
    return refusals


def validate_results_file(
    path: Path,
    comp: dict,
    expected: dict,
    pins: dict,
    current_inputs: dict[str, str],
    current_stage_sha: str | None,
) -> list[str]:
    if path.is_symlink():
        return ["unsafe_result_symlink: result path is a symlink"]
    if not path.exists() or not path.is_file():
        return ["missing_result: result file does not exist"]
    try:
        doc = load_json(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [f"malformed_result: {type(exc).__name__}"]
    refusals = validate_results_document(
        doc, comp, expected, pins, current_inputs, current_stage_sha
    )
    refusals.extend(validate_log_files(doc, comp, path))
    return refusals
