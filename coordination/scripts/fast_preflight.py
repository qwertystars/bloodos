#!/usr/bin/env python3
"""Cheap read-only preflight checks for VFS, pipe, sessions, and introspection.

Explicit component selection over canonical source roots. Validators stay
owner-local in their component directories; this script only orchestrates them.
No compiler, build, QEMU, heavy gate/preflight command, live scope, Git write,
or delegation. It reads files and runs tiny Python environment probes only.

Introspection requires exact owner-supplied real receipts at the documented
checkout-relative manifest path; it never carries receipt fixtures and fails
closed when requested receipts are missing or malformed.

Examples (from checkout root):
  python3 -B coordination/scripts/fast_preflight.py --list-components
  python3 -B coordination/scripts/fast_preflight.py \
    --check --component pipe --component sessions
  python3 -B coordination/scripts/fast_preflight.py \
    --check --component introspection
  python3 -B coordination/scripts/fast_preflight.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import inspect
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

COORDINATION_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = COORDINATION_ROOT / "tests" / "fixtures" / "early-preflight"
DEFAULT_INTRO_RECEIPTS = (
    "boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json"
)
INTRO_RECEIPTS_SCHEMA = "bloodos.introspection.discovery-receipts.v1"

COMPONENTS: dict[str, dict[str, object]] = {
    "vfs": {
        "root": "boot/vfs-guest-v1",
        "validator": "scripts/static_tests.py",
        "source_root": "staging",
        "env_test": "tests/test_ready_resume_regressions.py",
        "env_overlay": "scripts/overlay_common.py",
    },
    "pipe": {
        "root": "components/pipe",
        "validator": "scripts/compile_conventions.py",
        "validator_dep": "scripts/public_paths.py",
        "lane_files": ("pipe.blood", "demo.blood", "pipe_tests.blood"),
    },
    "sessions": {
        "root": "verification/sessions/bounded-storage",
        "validator": "tests/test_fixture_owner_regressions.py",
        "fixture_roots": ("inputs/deltas", "inputs/frozen"),
        "runner": "scripts/run_gated.py",
        "compare_lib": "scripts/compare_lib.py",
    },
    "introspection": {
        "root": "boot/introspection-guest-v1",
        "validator": "tools/discovery_check.py",
        "overlay": "tools/overlay_common.py",
    },
}


def find_checkout_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "PROJECT.md").is_file() and (
            candidate / "coordination" / "AGENTS.md"
        ).is_file():
            return candidate
    raise SystemExit(f"checkout root not found from {start}; pass --root explicitly")


def display_path(root: Path, path: Path) -> str:
    """Repository-relative display string, never an absolute host path."""
    try:
        rel = path.relative_to(root)
        return rel.as_posix() or "."
    except ValueError:
        try:
            return Path(os.path.relpath(path, root)).as_posix()
        except (TypeError, ValueError):
            return path.name


def _canonical_raw_path(raw: str) -> bool:
    if not raw or "\0" in raw or raw != raw.strip():
        return False
    if raw.startswith("/"):
        segments = raw[1:].split("/")
    else:
        segments = raw.split("/")
    return bool(segments) and all(
        segment not in ("", ".", "..") for segment in segments
    )


def _symlink_component(path: Path) -> Path | None:
    """Return the first symlinked component in an absolute lexical path."""
    current = Path("/")
    for part in path.parts[1:]:
        current = current / part
        if current.is_symlink():
            return current
    return None


def _within(path: Path, base: Path) -> Path | None:
    try:
        return path.relative_to(base)
    except ValueError:
        return None


def validate_checkout_root(raw: str | None, checkout_root: Path) -> Path:
    """Restrict --root to the checkout or approved repo-local isolated copies."""
    checkout_root = checkout_root.resolve()
    if raw is None:
        candidate = checkout_root
    else:
        if not _canonical_raw_path(raw):
            raise ValueError(
                "--root path is non-canonical or contains traversal/duplicate "
                "or dot segments"
            )
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
    symlink = _symlink_component(candidate)
    if symlink is not None:
        raise ValueError(
            f"--root rejected: symlinked path component: {display_path(checkout_root, symlink)}"
        )
    if not candidate.is_dir():
        raise ValueError(f"--root is not an existing directory: {display_path(checkout_root, candidate)}")
    if candidate == checkout_root:
        return candidate
    for allowed_name in ("tmp", "work"):
        allowed_base = checkout_root / ".bloodos" / allowed_name
        rel = _within(candidate, allowed_base)
        if rel is not None:
            if not rel.parts:
                raise ValueError(
                    "--root must be the checkout root or a subdirectory of an "
                    f"approved .bloodos/{allowed_name} isolated copy"
                )
            return candidate
    raise ValueError(
        "--root must be the checkout root or an approved isolated local copy "
        "under checkout .bloodos tmp/work scratch roots"
    )


def validate_under_root(root: Path, path: Path) -> None:
    """Reject traversal, escapes, and symlinked components before any read/import."""
    rel = _within(path, root)
    if rel is None:
        raise ValueError(f"path escapes checkout/isolated root: {display_path(root, path)}")
    if any(part in ("", ".", "..") for part in rel.parts):
        raise ValueError(f"non-canonical path under root: {display_path(root, path)}")
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(
                f"refusing symlinked path component under root: "
                f"{display_path(root, current)}"
            )


def prepare_scratch_root(root: Path) -> Path:
    """Validate and create repository-local <root>/.bloodos/tmp without escapes."""
    validate_under_root(root, root)
    bloodos = root / ".bloodos"
    tmp = bloodos / "tmp"
    for candidate in (bloodos, tmp):
        if candidate.is_symlink():
            raise ValueError(
                f"refusing symlinked repository scratch path: "
                f"{display_path(root, candidate)}"
            )
        if candidate.exists() and not candidate.is_dir():
            raise ValueError(
                f"repository scratch path is not a directory: "
                f"{display_path(root, candidate)}"
            )
    bloodos.mkdir(mode=0o700, exist_ok=True)
    tmp.mkdir(mode=0o700, exist_ok=True)
    for candidate in (bloodos, tmp):
        if candidate.is_symlink() or not candidate.is_dir():
            raise ValueError(
                f"repository scratch path changed/invalid: "
                f"{display_path(root, candidate)}"
            )
        resolved = candidate.resolve()
        if _within(resolved, root.resolve()) is None or resolved != candidate:
            raise ValueError(
                f"repository scratch path escapes or is non-canonical: "
                f"{display_path(root, candidate)}"
            )
    return tmp


def intro_receipts_path(root: Path) -> Path:
    return root / DEFAULT_INTRO_RECEIPTS


def load_module(
    path: Path,
    name: str,
    *,
    dep_dir: Path | None = None,
    deps: tuple[str, ...] = (),
):
    """Load a validator module with isolated shared dependency names."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(f"missing validator/dependency: {path.name}")
    saved = {dep: sys.modules.get(dep) for dep in deps}
    saved_path = list(sys.path)
    try:
        if dep_dir is not None:
            sys.path.insert(0, str(dep_dir))
            for dep in deps:
                dep_path = Path(dep_dir) / f"{dep}.py"
                if dep_path.is_file():
                    spec = importlib.util.spec_from_file_location(dep, dep_path)
                    mod = importlib.util.module_from_spec(spec)
                    sys.modules[dep] = mod
                    assert spec.loader is not None
                    spec.loader.exec_module(mod)
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = saved_path
        for dep, old in saved.items():
            if old is None:
                sys.modules.pop(dep, None)
            else:
                sys.modules[dep] = old


class Reporter:
    def __init__(self, *, quiet: bool = False) -> None:
        self.rows: list[dict[str, object]] = []
        self.quiet = quiet

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.rows.append({"name": name, "ok": bool(ok), "detail": detail})
        if not self.quiet:
            print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {detail}" if detail and not ok else ""))

    def skip(self, name: str, detail: str = "") -> None:
        self.rows.append({"name": name, "ok": True, "skipped": True, "detail": detail})
        if not self.quiet:
            print(f"SKIP {name}" + (f": {detail}" if detail else ""))

    def ok(self) -> bool:
        return all(row["ok"] for row in self.rows)


def component_paths(root: Path, name: str) -> dict[str, Path]:
    spec = COMPONENTS[name]
    base = root / str(spec["root"])
    paths: dict[str, Path] = {"root": base}
    for key in (
        "validator",
        "validator_dep",
        "source_root",
        "env_test",
        "env_overlay",
        "runner",
        "compare_lib",
        "overlay",
    ):
        if key in spec:
            paths[key] = base / str(spec[key])
    if name == "introspection":
        paths["receipts"] = intro_receipts_path(root)
    if "lane_files" in spec:
        for filename in spec["lane_files"]:  # type: ignore[union-attr]
            paths[f"lane:{filename}"] = base / str(filename)
    if "fixture_roots" in spec:
        for rel in spec["fixture_roots"]:  # type: ignore[union-attr]
            paths[f"fixture:{rel}"] = base / str(rel)
    return paths


def missing_component_inputs(root: Path, name: str) -> list[str]:
    missing: list[str] = []
    for label, path in component_paths(root, name).items():
        validate_under_root(root, path)
        if label == "root":
            if not path.is_dir():
                missing.append(f"component root missing: {display_path(root, path)}")
        elif label.startswith("fixture:"):
            if not path.is_dir():
                missing.append(f"fixture root missing: {display_path(root, path)}")
        elif label == "source_root":
            if not path.is_dir():
                missing.append(f"source root missing: {display_path(root, path)}")
        elif label == "receipts":
            if path.is_symlink() or not path.is_file():
                missing.append(
                    f"introspection receipts missing: {display_path(root, path)}"
                )
        elif path.is_symlink() or not path.is_file():
            missing.append(f"required file missing: {display_path(root, path)}")
    return missing


def literal_array_issues(static_tests_path: Path, files: list[Path]) -> list[str]:
    mod = load_module(static_tests_path, "early_static_tests")
    if not hasattr(mod, "array_length_issues"):
        raise AttributeError("stale validator: static_tests.py lacks array_length_issues")
    issues: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for issue in mod.array_length_issues(text):
            issues.append(
                f"{path.name}:{issue['line']}: nonliteral array length "
                f"{issue['length']!r} in {issue['text']}"
            )
    return issues


def pipe_mut_errors(compile_conventions_path: Path, lane: Path) -> list[str]:
    mod = load_module(
        compile_conventions_path,
        "early_compile_conventions",
        dep_dir=compile_conventions_path.parent,
        deps=("public_paths",),
    )
    if not hasattr(mod, "check_lane_sources"):
        raise AttributeError("stale validator: compile_conventions.py lacks check_lane_sources")
    old_lane = mod.LANE
    mod.LANE = Path(lane)
    try:
        _checks, _rows, errors = mod.check_lane_sources()
        return list(errors)
    finally:
        mod.LANE = old_lane


def session_unused_issues(session_test_path: Path, files: list[Path]) -> list[str]:
    mod = load_module(
        session_test_path,
        "early_session_fixture_owner",
        dep_dir=session_test_path.parents[1] / "scripts",
        deps=("compare_lib",),
    )
    if not hasattr(mod, "unused_non_underscore_locals"):
        raise AttributeError(
            "stale validator: test_fixture_owner_regressions.py lacks "
            "unused_non_underscore_locals"
        )
    issues: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for item in mod.unused_non_underscore_locals(text):
            issues.append(f"{path.name}: {item}")
    return issues


def load_discovery_check(path: Path):
    mod = load_module(
        path,
        "early_discovery_check",
        dep_dir=path.parent,
        deps=("overlay_common",),
    )
    for attr in ("validate_guest_output", "validate_probe_output", "POSITIVE_TEST_NAMES"):
        if not hasattr(mod, attr):
            raise AttributeError(f"stale validator: discovery_check.py lacks {attr}")
    return mod


def _safe_receipt_member(directory: Path, name: object) -> Path:
    if not isinstance(name, str) or not name:
        raise ValueError("introspection receipts invalid: file name must be text")
    if "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"introspection receipts invalid: unsafe file name {name!r}")
    path = directory / name
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(f"introspection receipt file missing: {name}")
    return path


def _read_receipt_blob(
    directory: Path,
    name: object,
    *,
    expected_sha: object,
    expected_bytes: object | None = None,
) -> str:
    path = _safe_receipt_member(directory, name)
    data = path.read_bytes()
    if expected_bytes is not None:
        if not isinstance(expected_bytes, int) or isinstance(expected_bytes, bool):
            raise ValueError("introspection receipts invalid: byte count must be an integer")
        if len(data) != expected_bytes:
            raise ValueError(
                f"introspection receipt byte count mismatch: {name} "
                f"got {len(data)}, want {expected_bytes}"
            )
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise ValueError("introspection receipts invalid: sha256 digest malformed")
    got = hashlib.sha256(data).hexdigest()
    if got != expected_sha:
        raise ValueError(
            f"introspection receipt digest mismatch: {name} got {got}, want {expected_sha}"
        )
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"introspection receipt not UTF-8: {name}") from exc


def load_intro_receipts(
    manifest_path: Path,
) -> dict[str, dict[str, object]]:
    """Load digest-bound owner manifest and sibling streams, fail-closed."""
    manifest_path = Path(manifest_path)
    if not manifest_path.is_absolute():
        raise ValueError("introspection receipts manifest path must be absolute")
    symlink = _symlink_component(manifest_path)
    if symlink is not None:
        raise ValueError(
            "introspection receipts path has symlinked component: "
            f"{display_path(manifest_path.parent, symlink)}"
        )
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise FileNotFoundError(
            f"introspection receipts missing: {manifest_path.name}"
        )
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"introspection receipts invalid JSON: {type(exc).__name__}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ValueError("introspection receipts invalid: top-level must be an object")
    if data.get("schema") != INTRO_RECEIPTS_SCHEMA:
        raise ValueError("introspection receipts invalid: unsupported schema")
    entries = data.get("receipts")
    if not isinstance(entries, dict):
        raise ValueError("introspection receipts invalid: missing receipts map")
    directory = manifest_path.parent
    out: dict[str, dict[str, object]] = {}
    for label in ("guest", "positive"):
        entry = entries.get(label)
        if not isinstance(entry, dict):
            raise ValueError(f"introspection receipts invalid: missing {label}")
        required = (
            "returncode",
            "rc_file",
            "rc_sha256",
            "stdout_file",
            "stdout_sha256",
            "stdout_bytes",
            "stderr_file",
            "stderr_sha256",
            "stderr_bytes",
        )
        for key in required:
            if key not in entry:
                raise ValueError(
                    f"introspection receipts invalid: {label}.{key} missing"
                )
        returncode = entry["returncode"]
        if not isinstance(returncode, int) or isinstance(returncode, bool):
            raise ValueError(
                f"introspection receipts invalid: {label}.returncode must be an integer"
            )
        rc_text = _read_receipt_blob(
            directory,
            entry["rc_file"],
            expected_sha=entry["rc_sha256"],
            expected_bytes=entry.get("rc_bytes"),
        )
        if rc_text != f"{returncode}\n":
            raise ValueError(
                f"introspection receipts invalid: {label} rc file/returncode mismatch"
            )
        stdout = _read_receipt_blob(
            directory,
            entry["stdout_file"],
            expected_sha=entry["stdout_sha256"],
            expected_bytes=entry["stdout_bytes"],
        )
        stderr = _read_receipt_blob(
            directory,
            entry["stderr_file"],
            expected_sha=entry["stderr_sha256"],
            expected_bytes=entry["stderr_bytes"],
        )
        out[label] = {
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
        }
    return out


def intro_receipt_errors(
    discovery_check_path: Path,
    manifest_path: Path,
) -> list[str]:
    # Validate/load receipts and paths before importing any owner module.
    receipts = load_intro_receipts(manifest_path)
    mod = load_discovery_check(discovery_check_path)
    guest = receipts["guest"]
    positive = receipts["positive"]
    errors: list[str] = []
    try:
        mod.validate_guest_output(
            guest["returncode"],
            guest["stdout"],
            guest["stderr"],
        )
    except Exception as exc:  # noqa: BLE001 - owner validator owns policy
        errors.append(f"guest zero-test receipt rejected: {type(exc).__name__}: {exc}")
    try:
        mod.validate_probe_output(
            positive["returncode"],
            positive["stdout"],
            mod.POSITIVE_TEST_NAMES,
            positive["stderr"],
        )
    except Exception as exc:  # noqa: BLE001 - owner validator owns policy
        errors.append(f"probe positive receipt rejected: {type(exc).__name__}: {exc}")
    return errors


ENV_PROBE = (
    "import json, os; print(json.dumps({k: os.environ.get(k) for k in "
    "('BLOODOS_HEAVY_SERIAL','BLOODOS_BUILD_JOBS','BLOODOS_ENV_PROBE','EXPLICIT')}))"
)


def run_env_probe(vfs_test_path: Path, replace_env: bool | None) -> dict[str, object]:
    mod = load_module(
        vfs_test_path,
        "early_vfs_test",
        dep_dir=vfs_test_path.parent.parent / "scripts",
        deps=("overlay_common",),
    )
    if not hasattr(mod, "run"):
        raise AttributeError("stale helper: test_ready_resume_regressions.py lacks run")
    saved = {
        key: os.environ.get(key)
        for key in ("BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS", "BLOODOS_ENV_PROBE")
    }
    os.environ["BLOODOS_HEAVY_SERIAL"] = "1"
    os.environ["BLOODOS_BUILD_JOBS"] = "1"
    os.environ["BLOODOS_ENV_PROBE"] = "ambient"
    try:
        kwargs: dict[str, object] = {"env": {"EXPLICIT": "explicit"}}
        if replace_env is not None:
            if "replace_env" not in inspect.signature(mod.run).parameters:
                raise TypeError("stale helper: run() has no replace_env parameter")
            kwargs["replace_env"] = replace_env
        proc = mod.run([sys.executable, "-B", "-c", ENV_PROBE], **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(f"env probe rc={proc.returncode}: {proc.stderr[:200]}")
        return json.loads(proc.stdout)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def vfs_env_errors(
    replace_seen: dict[str, object],
    inherit_seen: dict[str, object],
) -> list[str]:
    errors: list[str] = []
    if (
        replace_seen.get("BLOODOS_HEAVY_SERIAL") is not None
        or replace_seen.get("BLOODOS_BUILD_JOBS") is not None
        or replace_seen.get("BLOODOS_ENV_PROBE") is not None
        or replace_seen.get("EXPLICIT") != "explicit"
    ):
        errors.append(f"replace_env leaked ambient env: {replace_seen}")
    if (
        inherit_seen.get("BLOODOS_HEAVY_SERIAL") != "1"
        or inherit_seen.get("BLOODOS_BUILD_JOBS") != "1"
        or inherit_seen.get("BLOODOS_ENV_PROBE") != "ambient"
    ):
        errors.append(f"default inheritance changed: {inherit_seen}")
    return errors


def session_filtered_env_errors(run_gated_path: Path) -> list[str]:
    mod = load_module(
        run_gated_path,
        "early_run_gated",
        dep_dir=run_gated_path.parent,
        deps=("compare_lib",),
    )
    if not hasattr(mod, "filtered_env"):
        raise AttributeError("stale validator: run_gated.py lacks filtered_env")
    base = {
        "BLOODOS_HEAVY_SERIAL": "1",
        "BLOOD_CACHE_DIR": "/var/empty/synthetic-cache",
        "PYTHONPATH": "/var/empty/synthetic-python",
        "LD_PRELOAD": "/var/empty/synthetic-preload",
        "BASH_ENV": "/var/empty/synthetic-bash-env",
        "SAFE": "keep",
        "HOME": "/var/empty/synthetic-home",
    }
    out = mod.filtered_env(base)
    errors: list[str] = []
    for key in (
        "BLOODOS_HEAVY_SERIAL",
        "BLOOD_CACHE_DIR",
        "PYTHONPATH",
        "LD_PRELOAD",
        "BASH_ENV",
    ):
        if key in out:
            errors.append(f"inherited override not stripped: {key}")
    for key in ("SAFE", "HOME"):
        if out.get(key) != base[key]:
            errors.append(f"safe env changed: {key}")
    return errors


def check_vfs(root: Path, reporter: Reporter) -> None:
    missing = missing_component_inputs(root, "vfs")
    if missing:
        reporter.add("vfs_inputs_present", False, "; ".join(missing[:3]))
        return
    paths = component_paths(root, "vfs")
    files = sorted(paths["source_root"].rglob("*.blood"))
    for path in files:
        validate_under_root(root, path)
    if not files:
        reporter.add(
            "vfs_literal_array_lengths",
            False,
            f"missing requested inputs: no .blood files under {display_path(root, paths['source_root'])}",
        )
    else:
        try:
            issues = literal_array_issues(paths["validator"], files)
            reporter.add("vfs_literal_array_lengths", not issues, "; ".join(issues[:3]))
        except Exception as exc:  # noqa: BLE001
            reporter.add("vfs_literal_array_lengths", False, f"{type(exc).__name__}: {exc}")
    try:
        replace_seen = run_env_probe(paths["env_test"], True)
        inherit_seen = run_env_probe(paths["env_test"], False)
        errors = vfs_env_errors(replace_seen, inherit_seen)
        reporter.add("vfs_inherited_env", not errors, "; ".join(errors[:3]))
    except Exception as exc:  # noqa: BLE001
        reporter.add("vfs_inherited_env", False, f"{type(exc).__name__}: {exc}")


def check_pipe(root: Path, reporter: Reporter) -> None:
    missing = missing_component_inputs(root, "pipe")
    if missing:
        reporter.add("pipe_inputs_present", False, "; ".join(missing[:3]))
        return
    paths = component_paths(root, "pipe")
    try:
        errors = pipe_mut_errors(paths["validator"], paths["root"])
        reporter.add("pipe_mut_calls", not errors, "; ".join(errors[:3]))
    except Exception as exc:  # noqa: BLE001
        reporter.add("pipe_mut_calls", False, f"{type(exc).__name__}: {exc}")


def check_sessions(root: Path, reporter: Reporter) -> None:
    missing = missing_component_inputs(root, "sessions")
    if missing:
        reporter.add("sessions_inputs_present", False, "; ".join(missing[:3]))
        return
    paths = component_paths(root, "sessions")
    files: list[Path] = []
    empty_roots: list[str] = []
    for label, path in paths.items():
        if label.startswith("fixture:"):
            found = sorted(path.rglob("*.blood"))
            for item in found:
                validate_under_root(root, item)
            if not found:
                empty_roots.append(display_path(root, path))
            files.extend(found)
    if empty_roots:
        reporter.add(
            "sessions_unused_fixture_bindings",
            False,
            f"missing requested inputs: no .blood files under {empty_roots[:2]}",
        )
    else:
        try:
            issues = session_unused_issues(paths["validator"], files)
            reporter.add(
                "sessions_unused_fixture_bindings",
                not issues,
                "; ".join(issues[:3]),
            )
        except Exception as exc:  # noqa: BLE001
            reporter.add(
                "sessions_unused_fixture_bindings",
                False,
                f"{type(exc).__name__}: {exc}",
            )
    try:
        errors = session_filtered_env_errors(paths["runner"])
        reporter.add("sessions_filtered_env", not errors, "; ".join(errors[:3]))
    except Exception as exc:  # noqa: BLE001
        reporter.add("sessions_filtered_env", False, f"{type(exc).__name__}: {exc}")


def check_introspection(root: Path, reporter: Reporter) -> None:
    missing = missing_component_inputs(root, "introspection")
    if missing:
        if all(item.startswith("introspection receipts missing") for item in missing):
            reporter.add("introspection_receipts_missing", False, "; ".join(missing[:3]))
        else:
            reporter.add("introspection_inputs_present", False, "; ".join(missing[:3]))
        return
    paths = component_paths(root, "introspection")
    try:
        errors = intro_receipt_errors(paths["validator"], paths["receipts"])
        reporter.add("introspection_receipt", not errors, "; ".join(errors[:3]))
    except Exception as exc:  # noqa: BLE001
        reporter.add("introspection_receipt", False, f"{type(exc).__name__}: {exc}")


def check_current(root: Path, reporter: Reporter, selected: list[str]) -> None:
    for name in selected:
        if name == "vfs":
            check_vfs(root, reporter)
        elif name == "pipe":
            check_pipe(root, reporter)
        elif name == "sessions":
            check_sessions(root, reporter)
        elif name == "introspection":
            check_introspection(root, reporter)
        else:
            reporter.add(f"component:{name}", False, f"unknown component {name!r}")


def copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


MOCK_INTRO_VALIDATOR = """\
def validate_guest_output(returncode, output, stderr=None):
    if stderr is None:
        raise ValueError("mock requires explicit stream split")
    if returncode != 2 or output != "" or stderr != "mock-guest-stderr\\n":
        raise ValueError("mock guest stream/returncode mismatch")
    return {"status": "mock_listed_zero_tests"}


def validate_probe_output(returncode, output, expected_names, stderr=None):
    if stderr is None:
        raise ValueError("mock requires explicit stream split")
    if returncode != 0 or output != "mock-probe-stdout\\n" or stderr != "":
        raise ValueError("mock probe stream/returncode mismatch")
    if list(expected_names) != ["mock.case"]:
        raise ValueError("mock expected names mismatch")
    return {"names": ["mock.case"]}


POSITIVE_TEST_NAMES = ["mock.case"]
"""


def _write_intro_mock(root: Path) -> Path:
    tools = root / "tools"
    tools.mkdir(parents=True, exist_ok=True)
    validator = tools / "discovery_check.py"
    validator.write_text(MOCK_INTRO_VALIDATOR, encoding="utf-8")
    (tools / "overlay_common.py").write_text(
        "# synthetic mock overlay dependency placeholder\n", encoding="utf-8"
    )
    return validator


def _write_mock_receipt_manifest(
    directory: Path,
    *,
    guest_rc: str = "2\n",
    guest_stdout: str = "",
    guest_stderr: str = "mock-guest-stderr\n",
    positive_rc: str = "0\n",
    positive_stdout: str = "mock-probe-stdout\n",
    positive_stderr: str = "",
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "guest.rc.txt": guest_rc,
        "guest.stdout.txt": guest_stdout,
        "guest.stderr.txt": guest_stderr,
        "positive.rc.txt": positive_rc,
        "positive.stdout.txt": positive_stdout,
        "positive.stderr.txt": positive_stderr,
    }
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    manifest = {
        "schema": INTRO_RECEIPTS_SCHEMA,
        "receipts": {
            "guest": {
                "returncode": int(guest_rc.strip()),
                "rc_file": "guest.rc.txt",
                "rc_sha256": hashlib.sha256(guest_rc.encode()).hexdigest(),
                "stdout_file": "guest.stdout.txt",
                "stdout_sha256": hashlib.sha256(guest_stdout.encode()).hexdigest(),
                "stdout_bytes": len(guest_stdout.encode()),
                "stderr_file": "guest.stderr.txt",
                "stderr_sha256": hashlib.sha256(guest_stderr.encode()).hexdigest(),
                "stderr_bytes": len(guest_stderr.encode()),
            },
            "positive": {
                "returncode": int(positive_rc.strip()),
                "rc_file": "positive.rc.txt",
                "rc_sha256": hashlib.sha256(positive_rc.encode()).hexdigest(),
                "stdout_file": "positive.stdout.txt",
                "stdout_sha256": hashlib.sha256(positive_stdout.encode()).hexdigest(),
                "stdout_bytes": len(positive_stdout.encode()),
                "stderr_file": "positive.stderr.txt",
                "stderr_sha256": hashlib.sha256(positive_stderr.encode()).hexdigest(),
                "stderr_bytes": len(positive_stderr.encode()),
            },
        },
    }
    manifest_path = directory / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest_path


def _self_test_component_state(root: Path, name: str, reporter: Reporter) -> str:
    """Classify a canonical component as absent, incomplete, or ready."""
    base = root / str(COMPONENTS[name]["root"])
    validate_under_root(root, base)
    if not base.exists():
        return "absent"
    missing = missing_component_inputs(root, name)
    if missing:
        reporter.add(f"{name}_inputs_present", False, "; ".join(missing[:3]))
        return "incomplete"
    return "ready"


def self_test(root: Path, fixture_root: Path, reporter: Reporter) -> None:
    fixtures = fixture_root
    broken = fixture_root / "broken"
    scratch = prepare_scratch_root(root)
    with tempfile.TemporaryDirectory(prefix="early-preflight-self-test-", dir=str(scratch)) as td:
        tmp = Path(td)
        vfs_state = _self_test_component_state(root, "vfs", reporter)
        pipe_state = _self_test_component_state(root, "pipe", reporter)
        sessions_state = _self_test_component_state(root, "sessions", reporter)

        # VFS literal array lengths: broken fixture, actual fixed stage, false positive.
        vfs_validator = root / "boot/vfs-guest-v1/scripts/static_tests.py"
        validate_under_root(root, vfs_validator)
        if vfs_state == "absent":
            reporter.skip("vfs_self_test", "VFS component not deployed")
        elif vfs_state == "ready":
            broken_vfs = broken / "vfs/nonliteral_array.blood"
            vfs_staging = root / "boot/vfs-guest-v1/staging"
            validate_under_root(root, vfs_staging)
            fixed_vfs_files = sorted(vfs_staging.rglob("*.blood"))
            for path in fixed_vfs_files:
                validate_under_root(root, path)
            fp_vfs = fixtures / "literal_array_false_positive.blood"
            expected_broken_issues = [
                "nonliteral_array.blood:3: nonliteral array length "
                "'VFS_RESERVATION_CAPACITY' in "
                "[ReservedRange; VFS_RESERVATION_CAPACITY]",
                "nonliteral_array.blood:7: nonliteral array length "
                "'VFS_RESERVATION_CAPACITY' in "
                "[ReservedRange { start: 0u64, end: 0u64 }; "
                "VFS_RESERVATION_CAPACITY]",
                "nonliteral_array.blood:11: nonliteral array length "
                "'vfs.VFS_RESERVATION_CAPACITY' in "
                "[vfs.ReservedRange { start: 0u64, end: 0u64 }; "
                "vfs.VFS_RESERVATION_CAPACITY]",
            ]
            try:
                if not fixed_vfs_files:
                    raise FileNotFoundError("no staged VFS .blood inputs")
                broken_issues = literal_array_issues(vfs_validator, [broken_vfs])
                reporter.add(
                    "literal_array_broken_detected",
                    broken_issues == expected_broken_issues,
                    f"got={broken_issues} want={expected_broken_issues}",
                )
                fixed_issues = literal_array_issues(vfs_validator, fixed_vfs_files)
                reporter.add(
                    "literal_array_fixed_clean",
                    not fixed_issues,
                    "; ".join(fixed_issues[:2]),
                )
                fp_issues = literal_array_issues(vfs_validator, [fp_vfs])
                reporter.add(
                    "literal_array_false_positive_clean",
                    not fp_issues,
                    "; ".join(fp_issues[:2]),
                )
            except Exception as exc:  # noqa: BLE001
                reporter.add("literal_array_self_test", False, f"{type(exc).__name__}: {exc}")

        # Pipe mut-call: canonical components/pipe copied at self-test time and mutated.
        pipe_lane = root / "components/pipe"
        pipe_validator = pipe_lane / "scripts/compile_conventions.py"
        pipe_public_paths = pipe_lane / "scripts/public_paths.py"
        for path in (
            pipe_lane,
            pipe_validator,
            pipe_public_paths,
            pipe_lane / "pipe.blood",
            pipe_lane / "demo.blood",
            pipe_lane / "pipe_tests.blood",
        ):
            validate_under_root(root, path)
        if pipe_state == "absent":
            reporter.skip("pipe_self_test", "pipe component not deployed")
        elif pipe_state == "ready":

            def pipe_case(name: str, filename: str, old: str, new: str) -> list[str]:
                lane = tmp / name / "components/pipe"
                for lane_file in ("pipe.blood", "demo.blood", "pipe_tests.blood"):
                    copy_file(pipe_lane / lane_file, lane / lane_file)
                copy_file(pipe_validator, lane / "scripts/compile_conventions.py")
                copy_file(pipe_public_paths, lane / "scripts/public_paths.py")
                target = lane / filename
                text = target.read_text(encoding="utf-8")
                if old not in text:
                    raise ValueError(f"self-test mutation anchor missing: {filename}")
                target.write_text(text.replace(old, new, 1), encoding="utf-8")
                return pipe_mut_errors(
                    lane / "scripts/compile_conventions.py", lane
                )

            try:
                fixed_pipe_errors = pipe_mut_errors(pipe_validator, pipe_lane)
                reporter.add(
                    "pipe_mut_fixed_clean",
                    not fixed_pipe_errors,
                    "; ".join(fixed_pipe_errors[:2]),
                )
                demo_errors = pipe_case(
                    "pipe-broken-mut",
                    "demo.blood",
                    "p.read(bob, read_b, mut out5)",
                    "p.read(bob, read_b, out5)",
                )
                expected_demo_errors = [
                    "demo.blood:28: missing call-site mut: "
                    "p.read(bob, read_b, out5)",
                    "found .read call without call-site mut",
                ]
                reporter.add(
                    "pipe_mut_broken_detected",
                    demo_errors == expected_demo_errors,
                    f"got={demo_errors} want={expected_demo_errors}",
                )
                annotation_errors = pipe_case(
                    "pipe-broken-annotation",
                    "pipe.blood",
                    "let next: Option<ipc.HandleId> = match find_any_handle(p, cur) {",
                    "let next = match find_any_handle(p, cur) {",
                )
                expected_annotation_errors = [
                    "missing Option<ipc.HandleId> expected-type annotation "
                    "in handle_referenced_by_live",
                    "Option annotation/helper shape mismatch",
                ]
                reporter.add(
                    "pipe_annotation_broken_detected",
                    annotation_errors == expected_annotation_errors,
                    f"got={annotation_errors} want={expected_annotation_errors}",
                )
            except Exception as exc:  # noqa: BLE001
                reporter.add("pipe_mut_self_test", False, f"{type(exc).__name__}: {exc}")

        # Session unused fixture bindings: fixed deltas, broken fixture, false positive.
        session_root = root / "verification/sessions/bounded-storage"
        session_test = session_root / "tests/test_fixture_owner_regressions.py"
        session_deltas = session_root / "inputs/deltas"
        for path in (session_root, session_test, session_deltas):
            validate_under_root(root, path)
        if sessions_state == "absent":
            reporter.skip("session_self_test", "sessions component not deployed")
        elif sessions_state == "ready":
            fixed_session_files = sorted(session_deltas.rglob("*.blood"))
            for path in fixed_session_files:
                validate_under_root(root, path)
            broken_session = broken / "session/unused_binding.blood"
            fp_session = fixtures / "session_unused_false_positive.blood"
            expected_session_issues = [
                "unused_binding.blood: bare unused create_session binding:c0",
                "unused_binding.blood: bare unused create_session binding:cap1",
                "unused_binding.blood: bare unused create_session binding:cap2",
            ]
            try:
                if not fixed_session_files:
                    raise FileNotFoundError("no session delta .blood inputs")
                fixed_session_issues = session_unused_issues(
                    session_test, fixed_session_files
                )
                reporter.add(
                    "session_unused_fixed_clean",
                    not fixed_session_issues,
                    "; ".join(fixed_session_issues[:2]),
                )
                broken_session_issues = session_unused_issues(
                    session_test, [broken_session]
                )
                reporter.add(
                    "session_unused_broken_detected",
                    broken_session_issues == expected_session_issues,
                    f"got={broken_session_issues} want={expected_session_issues}",
                )
                fp_session_issues = session_unused_issues(session_test, [fp_session])
                reporter.add(
                    "session_unused_false_positive_clean",
                    not fp_session_issues,
                    "; ".join(fp_session_issues[:2]),
                )
            except Exception as exc:  # noqa: BLE001
                reporter.add("session_unused_self_test", False, f"{type(exc).__name__}: {exc}")

        # Introspection receipt interface: synthetic mock resources only, no
        # bundled receipts or copied owner policy; missing receipts fail closed.
        try:
            mock_root = tmp / "mock-root/boot/introspection-guest-v1"
            validator_path = _write_intro_mock(mock_root)
            receipts_path = _write_mock_receipt_manifest(tmp / "mock-receipts")
            valid_errors = intro_receipt_errors(validator_path, receipts_path)
            reporter.add(
                "intro_receipt_mock_valid_clean",
                not valid_errors,
                "; ".join(valid_errors[:2]),
            )
            tampered_path = _write_mock_receipt_manifest(
                tmp / "mock-receipts-tampered",
                positive_stdout="mock-probe-tampered\n",
            )
            tampered_errors = intro_receipt_errors(validator_path, tampered_path)
            reporter.add(
                "intro_receipt_mock_tampered_rejected",
                bool(tampered_errors),
                "; ".join(tampered_errors[:2]),
            )
            missing_rejected = False
            try:
                load_intro_receipts(tmp / "missing-receipts/manifest.json")
            except FileNotFoundError as exc:
                missing_rejected = "receipts missing" in str(exc)
            reporter.add("intro_receipt_missing_fails_closed", missing_rejected)
        except Exception as exc:  # noqa: BLE001
            reporter.add("intro_receipt_self_test", False, f"{type(exc).__name__}: {exc}")

        # Inherited env: default still inherits ambient; explicit replace strips it.
        fixed_env = root / "boot/vfs-guest-v1/tests/test_ready_resume_regressions.py"
        fixed_env_overlay = root / "boot/vfs-guest-v1/scripts/overlay_common.py"
        validate_under_root(root, fixed_env)
        validate_under_root(root, fixed_env_overlay)
        if vfs_state == "absent":
            reporter.skip("env_self_test", "VFS component not deployed")
        elif vfs_state == "ready":
            try:
                default_seen = run_env_probe(fixed_env, None)
                reporter.add(
                    "env_default_inherits_ambient",
                    default_seen.get("BLOODOS_HEAVY_SERIAL") == "1"
                    and default_seen.get("BLOODOS_BUILD_JOBS") == "1"
                    and default_seen.get("BLOODOS_ENV_PROBE") == "ambient"
                    and default_seen.get("EXPLICIT") == "explicit",
                    str(default_seen),
                )
                fixed_replace = run_env_probe(fixed_env, True)
                reporter.add(
                    "env_fixed_replace_clean",
                    fixed_replace.get("BLOODOS_HEAVY_SERIAL") is None
                    and fixed_replace.get("BLOODOS_BUILD_JOBS") is None
                    and fixed_replace.get("BLOODOS_ENV_PROBE") is None
                    and fixed_replace.get("EXPLICIT") == "explicit",
                    str(fixed_replace),
                )
                fixed_inherit = run_env_probe(fixed_env, False)
                reporter.add(
                    "env_fixed_inherit_preserved",
                    fixed_inherit.get("BLOODOS_HEAVY_SERIAL") == "1"
                    and fixed_inherit.get("BLOODOS_BUILD_JOBS") == "1"
                    and fixed_inherit.get("BLOODOS_ENV_PROBE") == "ambient"
                    and fixed_inherit.get("EXPLICIT") == "explicit",
                    str(fixed_inherit),
                )
                leaked_replace = dict(fixed_replace)
                leaked_replace["BLOODOS_HEAVY_SERIAL"] = "1"
                leaked_errors = vfs_env_errors(leaked_replace, fixed_inherit)
                reporter.add(
                    "env_replace_leak_rejected",
                    leaked_errors == [f"replace_env leaked ambient env: {leaked_replace}"],
                    str(leaked_errors),
                )
                dropped_inherit = dict(fixed_inherit)
                dropped_inherit["BLOODOS_HEAVY_SERIAL"] = None
                dropped_errors = vfs_env_errors(fixed_replace, dropped_inherit)
                reporter.add(
                    "env_inherit_drop_rejected",
                    dropped_errors == [f"default inheritance changed: {dropped_inherit}"],
                    str(dropped_errors),
                )
            except Exception as exc:  # noqa: BLE001
                reporter.add("env_self_test", False, f"{type(exc).__name__}: {exc}")

        session_runner = root / "verification/sessions/bounded-storage/scripts/run_gated.py"
        validate_under_root(root, session_runner)
        if sessions_state == "absent":
            reporter.skip("session_filtered_env_clean", "sessions component not deployed")
        elif sessions_state == "ready":
            try:
                filtered_errors = session_filtered_env_errors(session_runner)
                reporter.add(
                    "session_filtered_env_clean",
                    not filtered_errors,
                    "; ".join(filtered_errors[:2]),
                )
                leak_runner = tmp / "run-gated-leak.py"
                leak_runner.write_text(
                    "def filtered_env(base_env=None):\n"
                    "    return dict(base_env or {})\n",
                    encoding="utf-8",
                )
                leak_errors = session_filtered_env_errors(leak_runner)
                expected_leak_errors = [
                    "inherited override not stripped: BLOODOS_HEAVY_SERIAL",
                    "inherited override not stripped: BLOOD_CACHE_DIR",
                    "inherited override not stripped: PYTHONPATH",
                    "inherited override not stripped: LD_PRELOAD",
                    "inherited override not stripped: BASH_ENV",
                ]
                reporter.add(
                    "session_filtered_env_leak_rejected",
                    leak_errors == expected_leak_errors,
                    f"got={leak_errors} want={expected_leak_errors}",
                )
                drop_runner = tmp / "run-gated-drop.py"
                drop_runner.write_text(
                    "def filtered_env(base_env=None):\n"
                    "    return {}\n",
                    encoding="utf-8",
                )
                drop_errors = session_filtered_env_errors(drop_runner)
                expected_drop_errors = [
                    "safe env changed: SAFE",
                    "safe env changed: HOME",
                ]
                reporter.add(
                    "session_filtered_env_drop_rejected",
                    drop_errors == expected_drop_errors,
                    f"got={drop_errors} want={expected_drop_errors}",
                )
                stale_runner = tmp / "run-gated-stale.py"
                stale_runner.write_text(
                    "def unrelated():\n"
                    "    return {}\n",
                    encoding="utf-8",
                )
                stale_rejected = False
                try:
                    session_filtered_env_errors(stale_runner)
                except AttributeError as exc:
                    stale_rejected = (
                        "stale validator: run_gated.py lacks filtered_env"
                        in str(exc)
                    )
                reporter.add(
                    "session_filtered_env_stale_fails_closed",
                    stale_rejected,
                )
            except Exception as exc:  # noqa: BLE001
                reporter.add("session_filtered_env_clean", False, f"{type(exc).__name__}: {exc}")


def list_components(
    root: Path,
    *,
    emit: bool = True,
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for name in COMPONENTS:
        missing = missing_component_inputs(root, name)
        status = "present" if not missing else "missing"
        root_rel = display_path(root, root / str(COMPONENTS[name]["root"]))
        rows.append(
            {
                "component": name,
                "root": root_rel,
                "status": status,
                "missing": missing,
            }
        )
        detail = "" if not missing else f" missing={'; '.join(missing[:3])}"
        if emit:
            print(f"{name}: {status} ({root_rel}){detail}")
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--component", action="append", choices=sorted(COMPONENTS), default=None)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--list-components", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    checkout_root = find_checkout_root(Path(__file__).resolve().parent)
    reporter = Reporter(quiet=args.json)
    try:
        raw_root = None if args.root is None else str(args.root)
        root = validate_checkout_root(raw_root, checkout_root)
        if args.list_components:
            rows = list_components(root, emit=not args.json)
            if args.json:
                print(json.dumps({"ok": True, "components": rows}, indent=2, sort_keys=True))
            return 0
        if args.self_test:
            self_test(root, FIXTURE_ROOT, reporter)
        else:
            selected = list(args.component or [])
            if args.all:
                selected = list(COMPONENTS)
            if not selected:
                reporter.add(
                    "component_selection",
                    False,
                    "explicit --component NAME or --all is required",
                )
            else:
                # Preserve explicit order, remove duplicates.
                ordered = list(dict.fromkeys(selected))
                check_current(root, reporter, ordered)
    except Exception as exc:  # noqa: BLE001 - clean fail-closed preflight error
        reporter.add("preflight_exception", False, f"{type(exc).__name__}: {exc}")
    if args.json:
        print(json.dumps({"ok": reporter.ok(), "rows": reporter.rows}, indent=2, sort_keys=True))
    return 0 if reporter.ok() else 1


if __name__ == "__main__":
    raise SystemExit(main())
