#!/usr/bin/env python3
"""Read-only preflight for pinned toolchain inputs and the warm freestanding cache.

No build, compiler, network, or write occurs here. All inputs live under an
allowed checkout .bloodos tree (isolated root or accepted parent checkout);
the warm cache must already exist and match the pinned provision constants.
Failure messages omit absolute host paths; the runner logs/prints only safe
labels and exits closed before staging or provisioning.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

PINNED_PATCH_SHA = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
PINNED_TARBALL_SHA = "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
PINNED_SEED_ARCHIVE_SHA = "22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"
PINNED_SEED_COMPILER_SHA = "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654"
PINNED_COMPILER_SHA = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
PINNED_STD_STORE_SHA = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"
PINNED_CLANG_SHA = "412bbe8c60571a1eb06f48fde89635033621caeb01a9b4ee76d46711bae8e932"
PINNED_LLD_SHA = "6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c"
PINNED_CLANG_DEB_SHA = "792701d9c82e5f237879cc0bda552d8a127ea24b0c7d520e815aff14bd314b03"
PINNED_LLD_DEB_SHA = "eb4f4208329364938c91d958fcdc3226db032c88ae3529adce13c4f3983c0603"
CLANG_DEB = "clang-21_1%3a21.1.8-6ubuntu1_amd64.deb"
LLD_DEB = "lld-21_1%3a21.1.8-6ubuntu1_amd64.deb"

CACHE_KEY = (
    f"{PINNED_PATCH_SHA[:16]}-{PINNED_TARBALL_SHA[:16]}-{PINNED_SEED_COMPILER_SHA[:16]}"
)
LEGACY_KEY = f"{PINNED_PATCH_SHA[:16]}-{PINNED_TARBALL_SHA[:16]}"


class PreflightError(RuntimeError):
    """Fail-closed preflight error with a path-safe message."""


def sha256_file(path: Path) -> str:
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
        candidate = base / ".bloodos"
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
            raise PreflightError(f"invalid {label}: relative path without checkout anchor")
        path = anchor / path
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
        f"invalid {label}: must stay inside checkout .bloodos tree (not private/external)"
    )


def _resolve_input(
    env_value: str | None,
    default: Path,
    roots: list[Path],
    anchor: Path,
    label: str,
) -> Path:
    raw = env_value if env_value else default
    return resolve_allowed(raw, roots, label, anchor)


def _require_input_file(path: Path, label: str, *, executable: bool = False) -> None:
    if path.is_symlink() or not path.is_file():
        raise PreflightError(f"missing pinned input: {label}")
    if executable and not os.access(path, os.X_OK):
        raise PreflightError(f"missing executable pinned input: {label}")
    if not os.access(path, os.R_OK):
        raise PreflightError(f"missing readable pinned input: {label}")


def _check_inputs_exist(inputs: dict[str, tuple[Path, bool]]) -> None:
    for label, (path, executable) in inputs.items():
        _require_input_file(path, label, executable=executable)
    clang_bin = inputs["temporary Clang"][0].parent
    if clang_bin.is_symlink() or not clang_bin.is_dir():
        raise PreflightError("missing pinned input: temporary Clang directory")
    lld_link = clang_bin / "ld.lld"
    if lld_link.is_symlink():
        try:
            lld_link.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise PreflightError("missing pinned input: temporary ld.lld") from exc
    if not lld_link.exists():
        raise PreflightError("missing pinned input: temporary ld.lld")


def _check_input_hashes(inputs: dict[str, tuple[Path, bool]]) -> None:
    expected = {
        "compiler/std patch": PINNED_PATCH_SHA,
        "Blood source tarball": PINNED_TARBALL_SHA,
        "Blood seed archive": PINNED_SEED_ARCHIVE_SHA,
        "Blood v0.0.23 seed compiler": PINNED_SEED_COMPILER_SHA,
        "temporary Clang": PINNED_CLANG_SHA,
        "temporary LLD": PINNED_LLD_SHA,
        "temporary Clang deb": PINNED_CLANG_DEB_SHA,
        "temporary LLD deb": PINNED_LLD_DEB_SHA,
    }
    for label, want in expected.items():
        path = inputs[label][0]
        if sha256_file(path) != want:
            raise PreflightError(f"pinned input hash mismatch: {label}")


def _stamp_matches(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    required = {
        f"patch_sha256={PINNED_PATCH_SHA}",
        f"source_tarball_sha256={PINNED_TARBALL_SHA}",
        f"seed_archive_sha256={PINNED_SEED_ARCHIVE_SHA}",
        f"seed_compiler_sha256={PINNED_SEED_COMPILER_SHA}",
        f"compiler_sha256={PINNED_COMPILER_SHA}",
    }
    if not required.issubset(set(lines)):
        return False
    store_lines = [line for line in lines if line.startswith("std_store_sysroot_sha256=")]
    if store_lines and store_lines != [f"std_store_sysroot_sha256={PINNED_STD_STORE_SHA}"]:
        return False
    return True


def _cache_structure_ok(cache_dir: Path) -> bool:
    if cache_dir.is_symlink() or not cache_dir.is_dir():
        return False
    resolved = cache_dir.resolve(strict=False)
    if resolved != cache_dir:
        return False
    blood = cache_dir / "blood"
    store = cache_dir / "std-store" / "sysroot.k2"
    stamp = cache_dir / "stamp"
    if blood.is_symlink() or not blood.is_file() or not os.access(blood, os.X_OK):
        return False
    if store.is_symlink() or not store.is_file() or not os.access(store, os.R_OK):
        return False
    return _stamp_matches(stamp)


def _cache_hashes_ok(cache_dir: Path) -> bool:
    try:
        return (
            sha256_file(cache_dir / "blood") == PINNED_COMPILER_SHA
            and sha256_file(cache_dir / "std-store" / "sysroot.k2") == PINNED_STD_STORE_SHA
        )
    except OSError:
        return False


def build_inputs(
    root: Path,
    anchor: Path,
    tool: Path,
    roots: list[Path],
    env: dict[str, str],
) -> tuple[dict[str, tuple[Path, bool]], Path]:
    patch = root / "toolchain" / "patches" / "blood-freestanding.patch"
    if patch.is_symlink() or not patch.is_file():
        raise PreflightError("missing pinned input: compiler/std patch")
    try:
        patch.resolve(strict=True).relative_to(root.resolve())
    except (OSError, ValueError) as exc:
        raise PreflightError("invalid pinned input: compiler/std patch") from exc

    source_env = env.get("BLOOD_SOURCE_TARBALL")
    if source_env:
        tarball = _resolve_input(
            source_env, Path(), roots, anchor, "BLOOD_SOURCE_TARBALL"
        )
    else:
        tool_tarball = tool / "source" / "blood-main-full.tar.gz"
        if tool_tarball.is_file():
            tarball = resolve_allowed(tool_tarball, roots, "BLOOD_SOURCE_TARBALL", anchor)
        else:
            tarball = resolve_allowed(
                root / ".bloodos" / "work" / "bloodos-research" / "blood-main-full.tar.gz",
                roots,
                "BLOOD_SOURCE_TARBALL",
                anchor,
            )

    seed_archive = _resolve_input(
        env.get("BLOOD_SEED_ARCHIVE"),
        tool / "blood-0.0.23-linux-x86_64.tar.gz",
        roots,
        anchor,
        "BLOOD_SEED_ARCHIVE",
    )
    seed_compiler = _resolve_input(
        env.get("BLOOD_SEED_COMPILER"),
        tool / "v0.0.23" / "blood",
        roots,
        anchor,
        "BLOOD_SEED_COMPILER",
    )
    clang_bin = _resolve_input(
        env.get("BLOOD_TEMP_CLANG_BIN"),
        tool / "temp-deps" / "root" / "usr" / "lib" / "llvm-21" / "bin",
        roots,
        anchor,
        "BLOOD_TEMP_CLANG_BIN",
    )
    debs_dir = _resolve_input(
        env.get("BLOOD_TEMP_DEBS_DIR"),
        tool / "temp-deps" / "debs",
        roots,
        anchor,
        "BLOOD_TEMP_DEBS_DIR",
    )
    out_base = _resolve_input(
        env.get("BLOODOS_PATCHED_TOOLCHAIN"),
        tool / "freestanding-toolchain",
        roots,
        anchor,
        "BLOODOS_PATCHED_TOOLCHAIN",
    )
    inputs = {
        "compiler/std patch": (patch, False),
        "Blood source tarball": (tarball, False),
        "Blood seed archive": (seed_archive, False),
        "Blood v0.0.23 seed compiler": (seed_compiler, True),
        "temporary Clang": (clang_bin / "clang", True),
        "temporary LLD": (clang_bin / "lld", True),
        "temporary Clang deb": (debs_dir / CLANG_DEB, False),
        "temporary LLD deb": (debs_dir / LLD_DEB, False),
    }
    return inputs, out_base


def verify(
    root: Path,
    anchor: Path,
    tool: Path,
    env: dict[str, str] | None = None,
) -> Path:
    root = root.resolve()
    anchor = anchor.resolve() if anchor else root
    tool = tool.resolve()
    env = dict(os.environ if env is None else env)
    roots = _allowed_bloodos_roots(root, anchor)
    if not roots:
        raise PreflightError("invalid checkout .bloodos precondition")

    inputs, out_base = build_inputs(root, anchor, tool, roots, env)

    # 1. Structural warm cache presence (no writes, no fallback/cold build).
    candidates = [out_base / CACHE_KEY, out_base / LEGACY_KEY]
    present = False
    structural: list[Path] = []
    for candidate in candidates:
        if candidate.exists() or candidate.is_symlink():
            present = True
            if _cache_structure_ok(candidate):
                structural.append(candidate)
    if not present:
        raise PreflightError(
            "missing verified warm freestanding cache under allowed toolchain .bloodos"
        )
    if not structural:
        raise PreflightError(
            "invalid warm freestanding cache (missing files or pinned stamp mismatch)"
        )

    # 2. Fail closed on missing pinned inputs before any staging/build work.
    _check_inputs_exist(inputs)

    # 3. Verify actual cached compiler/std-store hashes and pinned input hashes.
    verified = [candidate for candidate in structural if _cache_hashes_ok(candidate)]
    if not verified:
        raise PreflightError(
            "invalid warm freestanding cache (pinned compiler or std-store hash mismatch)"
        )
    _check_input_hashes(inputs)
    return verified[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--anchor", default="")
    parser.add_argument("--tool", required=True)
    args = parser.parse_args(argv)
    try:
        cache = verify(
            Path(args.root),
            Path(args.anchor) if args.anchor else Path(args.root),
            Path(args.tool),
            os.environ,
        )
    except (PreflightError, OSError) as exc:
        message = str(exc) if isinstance(exc, PreflightError) else "preflight read failed"
        print(f"map-guest-v1: {message}", file=sys.stderr)
        return 2
    print(str(cache))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
