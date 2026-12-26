#!/usr/bin/env python3
"""Read-only warm-only preflight for the pinned freestanding compiler/std-store cache.

No build, provisioning, compiler, network, or write occurs here. The gated runner must
reuse only an existing hash-verified warm cache under an allowed checkout .bloodos tree
(root or accepted parent checkout anchor). Missing cache files, stale stamps, hash
mismatches, symlinks, private paths, or malformed overrides fail closed before any scratch,
evidence, build, or QEMU work is started. Failure messages omit absolute host paths.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
sys.path.insert(0, str(HERE))
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)

PINNED_PATCH_SHA = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
PINNED_TARBALL_SHA = "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
PINNED_SEED_ARCHIVE_SHA = "22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"
PINNED_SEED_COMPILER_SHA = "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654"
PINNED_COMPILER_SHA = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
PINNED_STD_STORE_SHA = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"


class PreflightError(RuntimeError):
    """Fail-closed preflight error with a path-safe message."""


def default_constants() -> dict:
    return {
        "patch": PINNED_PATCH_SHA,
        "tarball": PINNED_TARBALL_SHA,
        "seed_archive": PINNED_SEED_ARCHIVE_SHA,
        "seed_compiler": PINNED_SEED_COMPILER_SHA,
        "compiler": PINNED_COMPILER_SHA,
        "std_store": PINNED_STD_STORE_SHA,
    }


def sha256_file(path: Path) -> str:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise PreflightError(f"missing readable pinned input: {path.name}")
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _allowed_bloodos_roots(root: Path, anchor: Path) -> list[Path]:
    out: list[Path] = []
    for base in (root, anchor):
        if base is None:
            continue
        candidate = Path(base) / ".bloodos"
        try:
            resolved = candidate.resolve(strict=False)
        except OSError:
            continue
        if resolved not in out and resolved == candidate:
            out.append(resolved)
    return out


def resolve_allowed(raw: str | Path, roots: list[Path], label: str, anchor: Path) -> Path:
    if not raw:
        raise PreflightError(f"invalid {label}: empty path")
    path = Path(raw)
    if not path.is_absolute():
        if not anchor:
            raise PreflightError(f"invalid {label}: relative path without anchor")
        path = Path(anchor) / path
    text = os.path.normpath(str(path))
    if text != str(path):
        raise PreflightError(f"invalid {label}: non-canonical path")
    try:
        real = os.path.realpath(text)
    except OSError as exc:
        raise PreflightError(f"invalid {label}: cannot resolve") from exc
    if real != text:
        raise PreflightError(f"invalid {label}: symlink or non-canonical path")
    target = Path(text)
    for bloodos_root in roots:
        try:
            rel = target.relative_to(bloodos_root)
        except ValueError:
            continue
        if not rel.parts:
            break
        if any(part in (".bloodos", "private") for part in rel.parts):
            break
        return target
    raise PreflightError(
        f"invalid {label}: must stay inside allowed checkout .bloodos tree (not private/external)"
    )


def _stamp_matches(stamp: Path, constants: dict) -> bool:
    if stamp.is_symlink() or not stamp.is_file() or not os.access(stamp, os.R_OK):
        return False
    try:
        lines = stamp.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    parsed: dict[str, str] = {}
    for line in lines:
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in parsed and parsed[key] != value:
            return False
        parsed[key] = value
    required = {
        "patch_sha256": constants["patch"],
        "source_tarball_sha256": constants["tarball"],
        "seed_archive_sha256": constants["seed_archive"],
        "seed_compiler_sha256": constants["seed_compiler"],
        "compiler_sha256": constants["compiler"],
    }
    for key, want in required.items():
        if parsed.get(key) != want:
            return False
    if "std_store_sysroot_sha256" in parsed:
        if parsed["std_store_sysroot_sha256"] != constants["std_store"]:
            return False
    return True


def _cache_ok(cache_dir: Path, constants: dict) -> bool:
    if cache_dir.is_symlink() or not cache_dir.is_dir():
        return False
    try:
        if cache_dir.resolve(strict=False) != cache_dir:
            return False
    except OSError:
        return False
    blood = cache_dir / "blood"
    store = cache_dir / "std-store" / "sysroot.k2"
    stamp = cache_dir / "stamp"
    if blood.is_symlink() or not blood.is_file() or not os.access(blood, os.X_OK):
        return False
    if store.is_symlink() or not store.is_file() or not os.access(store, os.R_OK):
        return False
    if not _stamp_matches(stamp, constants):
        return False
    try:
        return (sha256_file(blood) == constants["compiler"]
                and sha256_file(store) == constants["std_store"])
    except PreflightError:
        return False


def verify_warm(root: Path, anchor: Path, tool: Path, env: dict[str, str],
                constants: dict | None = None, out_base: Path | None = None) -> dict:
    """Verify an existing warm cache read-only; never create directories or build."""
    constants = dict(default_constants() if constants is None else constants)
    root = Path(root).resolve()
    anchor = Path(anchor).resolve()
    roots = _allowed_bloodos_roots(root, anchor)
    if not roots:
        raise PreflightError("invalid checkout .bloodos roots")
    tool = resolve_allowed(tool, roots, "BLOODOS_TOOLCHAIN", anchor)

    patch = root / "toolchain" / "patches" / "blood-freestanding.patch"
    if patch.is_symlink() or not patch.is_file():
        raise PreflightError("missing pinned input: compiler/std patch")
    try:
        patch.resolve(strict=True).relative_to(root.resolve())
    except (OSError, ValueError) as exc:
        raise PreflightError("invalid pinned input: compiler/std patch") from exc
    if sha256_file(patch) != constants["patch"]:
        raise PreflightError("pinned input hash mismatch: compiler/std patch")

    if out_base is None:
        raw_out = env.get("BLOODOS_PATCHED_TOOLCHAIN")
        out_base = resolve_allowed(
            raw_out if raw_out else tool / "freestanding-toolchain",
            roots, "BLOODOS_PATCHED_TOOLCHAIN", anchor,
        )
    else:
        out_base = resolve_allowed(out_base, roots, "BLOODOS_PATCHED_TOOLCHAIN", anchor)
    if out_base.is_symlink() or not out_base.is_dir():
        raise PreflightError("missing verified warm freestanding toolchain output directory")

    key = (f"{constants['patch'][:16]}-{constants['tarball'][:16]}-"
           f"{constants['seed_compiler'][:16]}")
    legacy_key = f"{constants['patch'][:16]}-{constants['tarball'][:16]}"
    for candidate in (out_base / key, out_base / legacy_key):
        if _cache_ok(candidate, constants):
            return {
                "blood": str(candidate / "blood"),
                "std_store": str(candidate / "std-store"),
                "cache": str(candidate),
                "cache_key": candidate.name,
                "compiler_sha256": constants["compiler"],
                "std_store_sha256": constants["std_store"],
                "stamp_verified": True,
                "read_only": True,
                "cold_provisioning": False,
            }
    raise PreflightError(
        "missing verified warm freestanding cache: expected pinned compiler/std-store/stamp "
        "under allowed checkout toolchain; cold build refused")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--lane", default=str(LANE))
    args = ap.parse_args(argv)
    try:
        root = Path(args.root).resolve()
        lane = Path(args.lane).resolve()
        if lane != root / trace_paths.LANE_REL:
            raise PreflightError("unexpected lane directory")
        env = dict(os.environ)
        tool = env.get("BLOODOS_TOOLCHAIN") or str(
            root / ".bloodos" / "toolchains" / "bloodos-toolchain")
        info = verify_warm(root, root, Path(tool), env)
        print(f"BLOOD={info['blood']}")
        print(f"BLOOD_STD_STORE={info['std_store']}")
        print(f"WARM_CACHE_KEY={info['cache_key']}")
        print("warm_preflight: PASS read_only=True cold_provisioning=False")
        return 0
    except (PreflightError, OSError, ValueError, KeyError) as exc:
        print(f"warm_preflight: FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
