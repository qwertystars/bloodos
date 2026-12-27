#!/usr/bin/env python3
"""Read-only warm-only precondition for boot/vfs-guest-v1 gated acceptance.

No compiler, build, provisioning, network, or write occurs here (not even scratch
creation). Pinned provision inputs and an existing hash-verified warm freestanding
cache must match the pinned stamp/compiler/std-store hashes under allowed checkout
`.bloodos` paths; otherwise fail closed with exit 2 and path-safe diagnostics so the
heavy runner refuses before staging or any parent-toolchain write. It never invokes
cold provisioning.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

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
KEY = f"{PINNED_PATCH_SHA[:16]}-{PINNED_TARBALL_SHA[:16]}-{PINNED_SEED_COMPILER_SHA[:16]}"
LEGACY_KEY = f"{PINNED_PATCH_SHA[:16]}-{PINNED_TARBALL_SHA[:16]}"


class PreflightError(RuntimeError):
    """Fail-closed path-safe preflight failure."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_bloodos_path(raw: str, root: Path, label: str) -> Path:
    if not raw or "\0" in raw:
        raise PreflightError(f"invalid {label}: empty path")
    p = Path(raw)
    if not p.is_absolute():
        p = root / p
    text = os.path.normpath(str(p))
    if text != str(p):
        raise PreflightError(f"invalid {label}: non-canonical path")
    try:
        real = os.path.realpath(text)
    except OSError as exc:
        raise PreflightError(f"invalid {label}: cannot resolve") from exc
    if real != text:
        raise PreflightError(f"invalid {label}: symlink or non-canonical path")
    target = Path(text)
    bloodos = (root / ".bloodos").resolve()
    if target == bloodos or target == root / ".bloodos" / "private":
        raise PreflightError(f"invalid {label}: .bloodos root/private rejected")
    if (root / ".bloodos" / "private") in target.parents:
        raise PreflightError(f"invalid {label}: private subtree rejected")
    if bloodos != target and bloodos not in target.parents:
        raise PreflightError(f"invalid {label}: must stay inside checkout .bloodos tree")
    return target


def require_file(path: Path, label: str, *, executable: bool = False) -> None:
    if path.is_symlink() or not path.is_file():
        raise PreflightError(f"missing pinned input: {label}")
    if not os.access(path, os.R_OK):
        raise PreflightError(f"missing readable pinned input: {label}")
    if executable and not os.access(path, os.X_OK):
        raise PreflightError(f"missing executable pinned input: {label}")


def no_symlink_between(base: Path, target: Path) -> bool:
    """True iff every path component from base through target is non-symlink."""
    try:
        rel = target.relative_to(base)
    except ValueError:
        return False
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return False
    return True


def check_inputs(root: Path, tool: Path) -> None:
    patch = root / "toolchain" / "patches" / "blood-freestanding.patch"
    require_file(patch, "compiler/std patch")
    if sha256_file(patch) != PINNED_PATCH_SHA:
        raise PreflightError("pinned input hash mismatch: compiler/std patch")

    env_tarball = os.environ.get("BLOOD_SOURCE_TARBALL")
    if env_tarball:
        tarball = resolve_bloodos_path(env_tarball, root, "BLOOD_SOURCE_TARBALL")
    else:
        cand = tool / "source" / "blood-main-full.tar.gz"
        if not cand.exists():
            raise PreflightError(
                "missing pinned input: Blood source tarball "
                "(set BLOOD_SOURCE_TARBALL or place under toolchain source/)")
        tarball = resolve_bloodos_path(str(cand), root, "BLOOD_SOURCE_TARBALL")
    require_file(tarball, "Blood source tarball")
    if sha256_file(tarball) != PINNED_TARBALL_SHA:
        raise PreflightError("pinned input hash mismatch: Blood source tarball")

    seed_archive = tool / "blood-0.0.23-linux-x86_64.tar.gz"
    require_file(seed_archive, "Blood seed archive")
    if sha256_file(seed_archive) != PINNED_SEED_ARCHIVE_SHA:
        raise PreflightError("pinned input hash mismatch: Blood seed archive")

    seed_compiler = tool / "v0.0.23" / "blood"
    if not no_symlink_between(tool, seed_compiler):
        raise PreflightError("symlink in pinned input path: Blood v0.0.23 seed compiler")
    require_file(seed_compiler, "Blood v0.0.23 seed compiler", executable=True)
    if sha256_file(seed_compiler) != PINNED_SEED_COMPILER_SHA:
        raise PreflightError("pinned input hash mismatch: Blood v0.0.23 seed compiler")

    clang_bin = tool / "temp-deps" / "root" / "usr" / "lib" / "llvm-21" / "bin"
    if not no_symlink_between(tool, clang_bin):
        raise PreflightError("symlink in pinned input path: temporary Clang directory")
    if clang_bin.is_symlink() or not clang_bin.is_dir():
        raise PreflightError("missing pinned input: temporary Clang directory")
    clang = clang_bin / "clang"
    require_file(clang, "temporary Clang", executable=True)
    if sha256_file(clang) != PINNED_CLANG_SHA:
        raise PreflightError("pinned input hash mismatch: temporary Clang")
    lld = clang_bin / "lld"
    require_file(lld, "temporary LLD", executable=True)
    if sha256_file(lld) != PINNED_LLD_SHA:
        raise PreflightError("pinned input hash mismatch: temporary LLD")
    lld_link = clang_bin / "ld.lld"
    if not lld_link.exists():
        raise PreflightError("missing pinned input: temporary ld.lld")
    try:
        lld_target = lld_link.resolve(strict=True)
        lld_expected = lld.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PreflightError("missing pinned input: temporary ld.lld") from exc
    if lld_target != lld_expected:
        raise PreflightError("invalid pinned input: temporary ld.lld target")

    debs = tool / "temp-deps" / "debs"
    clang_deb = debs / CLANG_DEB
    lld_deb = debs / LLD_DEB
    for deb in (clang_deb, lld_deb):
        if not no_symlink_between(tool, deb):
            raise PreflightError("symlink in pinned input path: temporary deb")
    require_file(clang_deb, "temporary Clang deb")
    require_file(lld_deb, "temporary LLD deb")
    if sha256_file(clang_deb) != PINNED_CLANG_DEB_SHA:
        raise PreflightError("pinned input hash mismatch: temporary Clang deb")
    if sha256_file(lld_deb) != PINNED_LLD_DEB_SHA:
        raise PreflightError("pinned input hash mismatch: temporary LLD deb")


def validate_cache_dir(cand: Path, *, hash_files: bool = True) -> bool:
    """Validate one warm cache directory fail-closed (no writes)."""
    try:
        if cand.is_symlink() or not cand.is_dir():
            return False
        if cand.resolve(strict=True) != cand:
            return False
        blood = cand / "blood"
        store_dir = cand / "std-store"
        store = store_dir / "sysroot.k2"
        stamp = cand / "stamp"
        if store_dir.is_symlink() or not store_dir.is_dir():
            return False
        if store_dir.resolve(strict=True) != store_dir:
            return False
        for p in (blood, store, stamp):
            if p.is_symlink() or not p.is_file():
                return False
        if not os.access(blood, os.X_OK) or not os.access(store, os.R_OK):
            return False
        lines = stamp.read_text(encoding="utf-8", errors="replace").splitlines()
        required = {
            f"patch_sha256={PINNED_PATCH_SHA}",
            f"source_tarball_sha256={PINNED_TARBALL_SHA}",
            f"seed_archive_sha256={PINNED_SEED_ARCHIVE_SHA}",
            f"seed_compiler_sha256={PINNED_SEED_COMPILER_SHA}",
            f"compiler_sha256={PINNED_COMPILER_SHA}",
        }
        if not required.issubset(set(lines)):
            return False
        store_lines = [x for x in lines if x.startswith("std_store_sysroot_sha256=")]
        if store_lines and store_lines != [f"std_store_sysroot_sha256={PINNED_STD_STORE_SHA}"]:
            return False
        if hash_files:
            if sha256_file(blood) != PINNED_COMPILER_SHA:
                return False
            if sha256_file(store) != PINNED_STD_STORE_SHA:
                return False
    except OSError:
        return False
    return True


def find_warm_cache(root: Path, tool: Path, out_base: Path):
    if out_base.is_symlink() or not out_base.is_dir():
        raise PreflightError(
            "missing verified warm freestanding cache (cold provisioning refused)")
    for name in (KEY, LEGACY_KEY):
        cand = out_base / name
        if cand.exists() and validate_cache_dir(cand):
            return name, cand
    raise PreflightError(
        "missing verified warm freestanding cache or stamp/compiler/std-store hash mismatch "
        "(cold provisioning refused)")


def main(argv) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--print-env", action="store_true")
    args = parser.parse_args(argv[1:])
    try:
        base = SCRIPT.parent
        root = C.find_checkout_root(base)
        tool_raw = os.environ.get("BLOODOS_TOOLCHAIN") or str(
            root / ".bloodos" / "toolchains" / "bloodos-toolchain")
        tool = resolve_bloodos_path(tool_raw, root, "BLOODOS_TOOLCHAIN")
        if tool.is_symlink() or not tool.is_dir():
            raise PreflightError("missing pinned toolchain directory")
        out_raw = os.environ.get("BLOODOS_PATCHED_TOOLCHAIN") or str(
            tool / "freestanding-toolchain")
        out_base = resolve_bloodos_path(out_raw, root, "BLOODOS_PATCHED_TOOLCHAIN")
        check_inputs(root, tool)
        key, cand = find_warm_cache(root, tool, out_base)
        if args.print_env:
            print(f"BLOOD={cand}/blood")
            print(f"BLOOD_STD_STORE={cand}/std-store")
            print(f"CLANG_BIN={tool}/temp-deps/root/usr/lib/llvm-21/bin")
        else:
            print(f"check_warm_cache: PASS warm_cache_key={key} (read-only; no provisioning)")
        return 0
    except (PreflightError, C.OverlayError) as exc:
        print(f"check_warm_cache: FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
