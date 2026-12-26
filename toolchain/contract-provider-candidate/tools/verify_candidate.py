#!/usr/bin/env python3
"""Independent static verifier for the portable opt-in contract-provider candidate.

Verifies package pins, derives baseline/candidate trees in validated checkout scratch from
the pinned Blood source tarball, tracked baseline patch, and packaged candidate delta,
checks the direct-x64 blame/trap semantics and host-target gating, verifies the production
provisioner pins are unchanged, enforces the measured-hash and gated-validation acceptance
gate, checks package privacy and no-duplicated-source boundaries, and reports explicit
uncompiled status. No compiler, cold provisioning, QEMU, heavy scope, Git write, or
external scratch is used.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
ROOT = PKG.parents[1]

WANT_TARBALL = "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
WANT_BASELINE_PATCH = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
WANT_DELTA = "f5bae7d052d8a9b2049398f41ef547f08e8c2fa905fd3ee58aa8601beba0ea76"
WANT_PROVIDER_DELTA = "684578fec6c86834aa1bdaa7ae01c5100b0b26c0d1c2bd5f6af027a727c71e07"
WANT_PROVIDER_COMBINED = "970f1bfc4e30b197b16cbf6793317fb3682aa7ee3890e49df64e9e2cd6d3bf6c"
WANT_RELEASE_COMBINED = "8438c965021ad1910d094a18ec997423f508a80ffb2938bbfb9ac0e54690719f"
WANT_PROVISIONER = "899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1"
WANT_WARM_COMPILER = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
WANT_WARM_STD = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"
WANT_RECOVERY = "82e8b1563df991658c912a1641da99f57bc7522b5f1c2affb051ba91d3338fce"
WANT_RECOVERY_TESTS = "ce60ae90f42a40a809ff2e83e715afe53d254fb0cff4f7e7acdc9f08c0006a6e"
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
SCHEMA = "bloodos.contract-provider-candidate.manifest.v1"
GATED_SCHEMA = "bloodos.contract-provider-candidate.gated-validation.v2"
DELTA_REL = "patches/candidate-delta.patch"
REJECTED_WARM_HASHES = frozenset((WANT_WARM_COMPILER, WANT_WARM_STD))

AFFECTED = [
    "compiler/dev_x64/elf.blood",
    "compiler/dev_x64/elf_tests.blood",
    "compiler/dev_x64/image.blood",
    "compiler/drive/build/product/verify.blood",
    "compiler/drive_core/host.blood",
    "compiler/emit/dev/selection.blood",
    "compiler/emit/dev/x64.blood",
    "std/guest.blood",
]
RAW_EXPECTED = [rel for rel in AFFECTED if rel != "std/guest.blood"]
BASELINE_FILES = {
    "compiler/dev_x64/elf.blood": "717e1f663025dea8c7289526aa3776c0d5e5beef4e9d6bbe5bf994b28b3d9fa6",
    "compiler/dev_x64/elf_tests.blood": "05398c412584e4ca8c0ef26233c7ca791cbd7bed00c170ccf66a73bddf4a8e54",
    "compiler/dev_x64/image.blood": "7385ab6133fbd5f5d0aeb0c85c62532f0da669ca34b5b7a233168ff102cab35f",
    "compiler/drive/build/product/verify.blood": "3ef28087dff50adaf008a585ec1cb6000710595a2e832d846c4cc4c87c5b8b58",
    "compiler/drive_core/host.blood": "dad6429a52c2405b621df86383e51fd610d19a1b765e856403cfcaef290f8e76",
    "compiler/emit/dev/selection.blood": "22ac2350f158f52d1e1c199b3d5a51833cb8ce8520a891756b22820164b0a8c4",
    "compiler/emit/dev/x64.blood": "a714640ffc243e4595ea33db0d32b83aa0f8c193dc9ac53c425bb6b035bd7ed3",
    "std/guest.blood": "6c08b436f7a3917c931459611ea35ce26695ea49c2991ba6c95fd5cef36491aa",
}
CANDIDATE_FILES = {
    "compiler/dev_x64/elf.blood": "c753856eda2f157827165ddbd833b99c6da00d5b294a6128f0ba28e0ebc64992",
    "compiler/dev_x64/elf_tests.blood": "a593e541e8021a3fdb75b177c342e8ed9d7d31bade9228167e3bc6632bc85278",
    "compiler/dev_x64/image.blood": "7385ab6133fbd5f5d0aeb0c85c62532f0da669ca34b5b7a233168ff102cab35f",
    "compiler/drive/build/product/verify.blood": "3ef28087dff50adaf008a585ec1cb6000710595a2e832d846c4cc4c87c5b8b58",
    "compiler/drive_core/host.blood": "dad6429a52c2405b621df86383e51fd610d19a1b765e856403cfcaef290f8e76",
    "compiler/emit/dev/selection.blood": "22ac2350f158f52d1e1c199b3d5a51833cb8ce8520a891756b22820164b0a8c4",
    "compiler/emit/dev/x64.blood": "aa34870fc64ac784d75e7b5a76a532b83c47fe67d6d03db85e35613cf90873a5",
    "std/guest.blood": "6c08b436f7a3917c931459611ea35ce26695ea49c2991ba6c95fd5cef36491aa",
}
CHANGED = [
    "compiler/dev_x64/elf.blood",
    "compiler/dev_x64/elf_tests.blood",
    "compiler/emit/dev/x64.blood",
]
TAR_FILES = [
    "compiler/asm/native.blood",
    "compiler/asm/native/emit.blood",
    "compiler/asm/x64.blood",
    "compiler/dev/adapt.blood",
    "compiler/dev_x64/elf.blood",
    "compiler/dev_x64/elf_tests.blood",
    "compiler/dev_x64/image.blood",
    "compiler/emit/dev/x64.blood",
    "compiler/emit/dev/selection.blood",
    "compiler/emit/dev/projection.blood",
    "compiler/emit/dev/index.blood",
    "compiler/drive/build/product/verify.blood",
    "compiler/drive/cli_parse.blood",
    "compiler/drive_core/host.blood",
    "compiler/check/contracts/requires.blood",
    "compiler/bir/types.blood",
    "compiler/codegen/target_profile.blood",
    "compiler/llvm/runtime/freestanding.blood",
    "compiler/llvm/body/terminators.blood",
    "compiler/resolve/items_more.blood",
    "compiler/ir/export_name.blood",
]


class VerifyFail(Exception):
    pass


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise VerifyFail(msg)


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def fnv1a64(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h = ((h ^ b) * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def is_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_measured_pair(mc: object, ms: object, who: str) -> None:
    require(is_sha256_hex(mc), f"{who} missing valid measured compiler hash")
    require(is_sha256_hex(ms), f"{who} missing valid measured std-store hash")
    require(mc not in REJECTED_WARM_HASHES,
            f"{who} measured compiler hash reuses old warm pin")
    require(ms not in REJECTED_WARM_HASHES,
            f"{who} measured std-store hash reuses old warm pin")
    require(mc != ms, f"{who} measured compiler and std-store hashes must be distinct")


def strip_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving strings and line breaks."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_line = False
    in_block = False
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            if c == "\n":
                in_line = False
                out.append(c)
            i += 1
            continue
        if in_block:
            if c == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            if c == "\n":
                out.append(c)
            i += 1
            continue
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and nxt == "/":
            in_line = True
            i += 2
            continue
        if c == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def validate_scratch(root: Path, arg: str | None) -> Path:
    raw = arg or os.environ.get("BLOODOS_CONTRACT_SCRATCH") or ".bloodos/tmp/contract-provider-candidate"
    p = Path(raw)
    if p.is_absolute():
        try:
            rel = p.relative_to(root)
        except ValueError:
            raise VerifyFail("scratch override must stay under checkout .bloodos/{tmp,work}")
        parts = rel.parts
    else:
        parts = p.parts
    if not parts or ".." in parts or parts[0] != ".bloodos" or len(parts) < 2 or parts[1] not in ("tmp", "work"):
        raise VerifyFail("scratch override must stay under checkout .bloodos/{tmp,work}")
    cur = root
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise VerifyFail("scratch override path contains a symlink")
    try:
        resolved = (root / Path(*parts)).resolve()
        resolved.relative_to(root.resolve())
        resolved.relative_to((root / ".bloodos" / parts[1]).resolve())
    except ValueError:
        raise VerifyFail("scratch override escapes checkout .bloodos/{tmp,work}")
    return root / Path(*parts)


def safe_package_path(pkg: Path, rel: str) -> Path:
    p = Path(rel)
    require(not p.is_absolute() and bool(p.parts) and all(part not in ("", ".", "..") for part in p.parts),
            f"unsafe package path: {rel!r}")
    cur = pkg
    for part in p.parts:
        cur = cur / part
        require(not cur.is_symlink(), f"package path contains symlink: {rel!r}")
    try:
        cur.resolve().relative_to(pkg.resolve())
    except ValueError:
        raise VerifyFail(f"package path escapes package: {rel!r}")
    return cur


def validate_receipt_evidence(pkg: Path, receipt_rel: str, refs: object) -> list[str]:
    require(isinstance(refs, list) and len(refs) > 0,
            "gated validation evidence references missing")
    seen: set[str] = set()
    checked: list[str] = []
    receipt_norm = Path(receipt_rel).as_posix()
    for idx, entry in enumerate(refs):
        require(isinstance(entry, dict),
                f"gated validation evidence[{idx}] must be an object with path and sha256")
        rel = entry.get("path")
        sha = entry.get("sha256")
        require(isinstance(rel, str) and rel != "",
                f"gated validation evidence[{idx}] missing path")
        require(is_sha256_hex(sha),
                f"gated validation evidence[{idx}] missing valid sha256")
        parts = Path(rel).parts
        require(len(parts) >= 2 and parts[0] == "evidence",
                f"gated validation evidence[{idx}] must stay under evidence/")
        norm = Path(*parts).as_posix()
        require(norm != receipt_norm,
                "gated validation evidence must not reference its own receipt")
        require(norm not in seen,
                f"duplicate gated validation evidence reference: {norm}")
        p = safe_package_path(pkg, rel)
        require(p.is_file(), f"gated validation evidence file missing: {norm}")
        require(p.stat().st_size > 0, f"gated validation evidence file is empty: {norm}")
        require(sha_file(p) == sha, f"gated validation evidence hash mismatch: {norm}")
        seen.add(norm)
        checked.append(norm)
    return checked


def apply_patch(tree: Path, data: bytes, label: str, scratch: Path) -> None:
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(scratch),
        "TMP": str(scratch),
        "TEMP": str(scratch),
    }
    r = subprocess.run(
        ["patch", "-p1", "--batch", "--forward", "--fuzz=0"],
        cwd=tree,
        input=data,
        capture_output=True,
        env=env,
    )
    require(
        r.returncode == 0,
        f"{label} failed to apply: {(r.stdout + r.stderr).decode(errors='replace').strip()}",
    )


def extract_raw(tarball: Path, dst: Path, full: bool = False) -> dict[str, bytes]:
    raw: dict[str, bytes] = {}
    names = sorted(set(TAR_FILES) | set(AFFECTED)) if full else list(RAW_EXPECTED)
    with tarfile.open(tarball, "r:gz") as tf:
        for rel in names:
            try:
                m = tf.getmember("blood-dev/" + rel)
            except KeyError:
                if not full:
                    raise VerifyFail(f"pinned tarball missing expected source: {rel}")
                continue
            data = tf.extractfile(m).read()
            raw[rel] = data
            out = dst / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
    if not full and sorted(raw) != sorted(RAW_EXPECTED):
        raise VerifyFail("pinned tarball source set mismatch")
    return raw


def read_affected(tree: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for rel in sorted(AFFECTED):
        p = tree / rel
        require(p.is_file(), f"missing expected source after patching: {rel}")
        out[rel] = p.read_bytes()
    return out


def patch_paths(data: bytes) -> list[str]:
    names: set[str] = set()
    for line in data.decode("utf-8", errors="strict").splitlines():
        if line.startswith("--- /dev/null"):
            continue
        if line.startswith("--- a/") or line.startswith("+++ b/"):
            names.add(line[6:].split(None, 1)[0])
    return sorted(names)


def check_portable_patch(data: bytes, label: str) -> None:
    for line in data.decode("utf-8").splitlines():
        require(not line.startswith("diff "), f"{label} contains non-portable diff header")
        if line.startswith("--- ") or line.startswith("+++ "):
            require("\t" not in line, f"{label} contains timestamped patch header")
            require(
                line.startswith("--- a/") or line.startswith("+++ b/") or line == "--- /dev/null",
                f"{label} contains non-portable header {line!r}",
            )
    require("--- /dev/null" not in data.decode("utf-8"), f"{label} must not add/delete files")
    require(patch_paths(data) == CHANGED, f"{label} target file set differs from pinned three files")


def canonical_delta(base: dict[str, bytes], cand: dict[str, bytes]) -> bytes:
    parts: list[bytes] = []
    for rel in sorted(AFFECTED):
        if base[rel] == cand[rel]:
            continue
        old_lines = base[rel].decode("utf-8").splitlines(keepends=True)
        new_lines = cand[rel].decode("utf-8").splitlines(keepends=True)
        text = "".join(difflib.unified_diff(old_lines, new_lines, f"a/{rel}", f"b/{rel}", n=3))
        parts.append(text.encode("utf-8"))
    return b"".join(parts)


def audit_sources(tar_text: dict[str, str], baseline_text: dict[str, str], cand_text: dict[str, str]) -> dict:
    """Semantic audit over pinned tarball texts and baseline/candidate tree texts."""
    changed = sorted(
        rel for rel in AFFECTED if baseline_text.get(rel) != cand_text.get(rel)
    )
    require(changed == CHANGED, f"unexpected candidate change set: {changed}")

    native = strip_comments(tar_text["compiler/asm/native.blood"])
    call_lines = [
        i + 1 for i, line in enumerate(native.splitlines()) if 'call_sym("__blood_blame")' in line
    ]
    require(call_lines == [164], f"direct x64 __blood_blame call site changed: {call_lines}")
    require(native.count('c.call_sym("__blood_blame")') == 1, "expected one direct-x64 blame call site")
    blame_fn = re.search(
        r"priv fn NativeCode\.blame\b.*?(?=\n(?:priv |fn |@derive|struct |enum |\Z))",
        native,
        re.S,
    )
    require(blame_fn is not None, "NativeCode.blame missing")
    btxt = blame_fn.group(0)
    require(
        "if !b.dev || (kind != .RequiresViolation && kind != .EnsuresViolation) { return }" in btxt,
        "blame gating changed",
    )
    require('c.call_sym("__blood_blame")' in btxt, "blame call not in NativeCode.blame")
    require(native.count(".Trap { kind, .. } =>") == 1, "unexpected Trap terminator arms in lowering")
    trap_term = re.search(r"\.Trap \{ kind, \.\. \} => \{\s*c\.blame\(b, kind\)\?\s*let target = c\.failure\(b, \.Kind\(kind\)\)\s*c\.jump\(target\)\s*\}", native, re.S)
    require(
        trap_term is not None,
        "changed call order: Trap terminator must call blame before failure/jump",
    )
    require(native.count("c.blame(b, kind)") == 1, "unexpected number of blame call sites in lowering")
    require(
        "fn NativeCode.failure(mut c: NativeCode, b: NativeBody, trap: NativeTrap) -> Label {\n    if b.dev { c.edge(trap) } else { c.trap }"
        in native,
        "dev failure edge no longer goes to cold trap",
    )
    emit = strip_comments(tar_text["compiler/asm/native/emit.blood"])
    cold = re.search(r"fn NativeCode\.traps\(mut c: NativeCode, sites: NativeProgram\) \{.*?\n\}", emit, re.S)
    require(cold is not None, "NativeCode.traps missing")
    ctxt = cold.group(0)
    require("c.bind(edge.label)" in ctxt and "c.site(sites, .A0)" in ctxt, "cold trap block setup changed")
    require(
        'if c.x86() { x64_call_got(mut c.x, "__blood_trap_$name"); ud2(mut c.x) }' in ctxt,
        "cold trap block no longer calls trap stub then ud2",
    )
    require(
        'fn NativeCode.call_sym(mut c: NativeCode, move name: str) {\n    if c.x86() { x64_call_got(mut c.x, move name) }'
        in emit,
        "call_sym no longer uses x64_call_got",
    )
    x64asm = strip_comments(tar_text["compiler/asm/x64.blood"])
    call_got = re.search(r"priv fn x64_call_got\(mut a: X64Asm, move symbol: str\) \{.*?\n\}", x64asm, re.S)
    require(call_got is not None, "x64_call_got missing")
    gtxt = call_got.group(0)
    require(
        "a.bytes.push_u8(0xff)" in gtxt
        and "a.bytes.push_u8(0x15)" in gtxt
        and ".GotPcRel, -4" in gtxt,
        "x64_call_got encoding changed",
    )
    require(
        ".GotPcRel => .Slot32" in strip_comments(tar_text["compiler/dev/adapt.blood"]),
        "GotPcRel no longer lowers to Slot32",
    )

    types = strip_comments(tar_text["compiler/bir/types.blood"])
    trap_names = re.findall(r'TrapRow \{ name: "([^"]+)"', types)
    trap_codes = {name: i + 1 for i, name in enumerate(trap_names)}
    require(trap_codes.get("requires_violation") == 5, "requires_violation trap code mismatch")
    require(trap_codes.get("ensures_violation") == 6, "ensures_violation trap code mismatch")
    require(
        "BirTrapKind.RequiresViolation => 4," in types
        and "BirTrapKind.EnsuresViolation => 5," in types,
        "BirTrapKind code mapping mismatch",
    )

    elf = strip_comments(cand_text["compiler/dev_x64/elf.blood"])
    base_elf = strip_comments(baseline_text["compiler/dev_x64/elf.blood"])
    ptest = strip_comments(cand_text["compiler/dev_x64/elf_tests.blood"])
    px64 = strip_comments(cand_text["compiler/emit/dev/x64.blood"])

    for needle in [
        "const STANDALONE_BLAME_BYTES: u64 = 16",
        "priv enum GotTarget { Function(u64), Trap(u64), Const(u64), Blame }",
        "priv blame_needed: bool",
        "blame_needed = true",
        "got_targets.push(.Blame)",
        "if kind is .Freestanding && provider is .Runtime && name == \"__blood_blame\"",
        "if name == \"__blood_blame\" && plan.blame_needed",
        "reserved const name __blood_blame",
        "text_buf.push_byte(0xc3u8)",
        "for _ in 1u64..STANDALONE_BLAME_BYTES { text_buf.push_byte(0xccu8) }",
        ".Blame => layout.blame_vaddr",
        "STANDALONE_BLAME_BYTES > STANDALONE_MAX_BYTES - text_cursor",
        "text_cursor = elf_align_up(text_cursor, 16u64)",
        "standalone_trap_code(plan.trap_names[t])",
        "if blood.drive_core.standalone_freestanding() { StandaloneKind.Freestanding } else { StandaloneKind.Linux }",
    ]:
        require(needle in elf, f"missing freestanding blame support: {needle[:70]}")

    require(
        'if kind is .Freestanding && name == "__blood_blame" {' in elf,
        "host target leakage: __blood_blame acceptance is not restricted to freestanding standalone",
    )
    require(
        "pub enum StandaloneKind {\n    Linux,\n    Freestanding,\n}" in elf,
        "StandaloneKind enum changed",
    )
    blame_patterns = (
        'if kind is .Freestanding && name == "__blood_blame" {',
        'if name == "__blood_blame" && plan.blame_needed {',
        'if kind is .Freestanding && provider is .Runtime && name == "__blood_blame" {',
        'if needs_blame && c.name == "__blood_blame" {',
    )
    for pattern in blame_patterns:
        require(elf.count(pattern) == 1,
                f"freestanding blame target gating changed: {pattern[:70]}")
    masked_elf = elf
    for pattern in blame_patterns:
        masked_elf = masked_elf.replace(pattern, "", 1)
    require('"__blood_blame"' not in masked_elf,
            "host target leakage: unexpected __blood_blame handling path")
    require(elf.count("blame_needed = true") == 1, "unexpected blame_needed assignment")
    require(elf.count("needs_blame = true") == 1, "unexpected needs_blame assignment")
    require(elf.count(".Blame => layout.blame_vaddr") == 1, "unexpected Blame GOT target handling")
    require(elf.count("got_targets.push(.Blame)") == 1, "unexpected Blame GOT target creation")
    fill_fn = re.search(r"priv fn standalone_fill_sections\(.*?\n\}", elf, re.S)
    require(fill_fn is not None, "missing standalone_fill_sections")
    fill_txt = fill_fn.group(0)
    p_traps = fill_txt.find("for t in 0..plan.trap_names.len() {")
    p_blame = fill_txt.find("if plan.blame_needed {")
    require(0 <= p_traps < p_blame, "trap stub emission must precede blame stub emission")

    start_fn = re.search(r"priv fn push_start_stub\(.*?\n\}", elf, re.S)
    base_start_fn = re.search(r"priv fn push_start_stub\(.*?\n\}", base_elf, re.S)
    require(start_fn is not None and base_start_fn is not None, "missing startup stub function")
    sfn = start_fn.group(0)
    require(
        sfn == base_start_fn.group(0),
        "host target leakage: startup stub differs from pinned baseline",
    )
    if_start = sfn.find("if kind is .Freestanding {")
    else_start = sfn.find("} else {")
    require(if_start >= 0 and else_start > if_start, "startup stub freestanding/Linux split missing")
    fs_start = sfn[if_start:else_start]
    require(
        "text.push_bytes([0x0fu8, 0x0bu8, 0xf4u8, 0xebu8, 0xfeu8])" in fs_start,
        "missing freestanding startup ud2/hlt/jmp tail",
    )
    require("0x05u8" not in sfn[:else_start],
            "host target leakage: freestanding startup stub contains Linux syscall opcode")
    require("0x05u8" in sfn[else_start:], "Linux startup stub syscall path lost")

    trap_fn = re.search(r"priv fn push_trap_stub\(.*?\n\}", elf, re.S)
    base_trap_fn = re.search(r"priv fn push_trap_stub\(.*?\n\}", base_elf, re.S)
    require(trap_fn is not None and base_trap_fn is not None,
            "missing freestanding trap stub function")
    tfn = trap_fn.group(0)
    require(
        tfn == base_trap_fn.group(0),
        "host target leakage: freestanding trap stub differs from pinned baseline",
    )
    fs_pos = tfn.find("if kind is .Freestanding {")
    linux_pos = tfn.find("text.push_byte(0xb8u8); text.push_u32_le(1u32)")
    require(fs_pos >= 0, "freestanding trap stub branch missing")
    require(linux_pos > fs_pos, "Linux trap stub branch missing")
    fs_trap = tfn[fs_pos:linux_pos]
    require(
        "text.push_byte(0xbfu8); text.push_u32_le(trap_code)" in fs_trap
        and "text.push_bytes([0x0fu8, 0x0bu8, 0xf4u8, 0xebu8, 0xfeu8])" in fs_trap
        and "for _ in 10u64..STANDALONE_TRAP_BYTES { text.push_byte(0xccu8) }" in fs_trap
        and "return" in fs_trap,
        "missing freestanding requires/ensures trap stub (mov edi, code; ud2; hlt; jmp $)",
    )
    require("0x05u8" not in tfn[:linux_pos],
            "host target leakage: freestanding trap stub contains Linux syscall opcode")
    require(
        "push_trap_stub(mut text_buf, layout.trap_msg_vaddrs[t], layout.trap_msgs[t].len.to_u32(), kind, standalone_trap_code(plan.trap_names[t]))"
        in elf,
        "missing freestanding trap stub emission call",
    )

    for needle in [
        "freestanding standalone supplies returning __blood_blame and preserves requires_violation trap code",
        "assert bytes[blame_off] == 0xc3u8",
        "assert bytes[trap_off] == 0xbfu8 && bytes[trap_off + 1u64] == 5u8",
        "StandaloneKind.Linux",
        "unsupported import __blood_blame",
    ]:
        require(needle in ptest, f"provider elf_tests missing: {needle}")

    scan_sig = "priv fn x64_scan_unit_relocs(units: DevUnits, has_exposures: bool, exposures: Set<str>, freestanding_blame: bool)"
    require(px64.count(scan_sig) == 1, "scan signature missing freestanding_blame")
    skip_line = 'if !has_exposures && freestanding_blame && sym == "__blood_blame" { continue }'
    require(px64.count(skip_line) == 1,
            "host target leakage: blame provider scan skip is not gated to freestanding standalone")
    masked_px64 = px64.replace(skip_line, "", 1)
    require("__blood_blame" not in masked_px64,
            "host target leakage: unexpected __blood_blame scan path")
    require(px64.count("x64_scan_unit_relocs(units, ") == 2,
            "unexpected x64_scan_unit_relocs call site count")
    require(
        px64.count("x64_scan_unit_relocs(units, true, l1_idx.exposures, false)") == 1,
        "host target leakage: layer-1 scan must not skip the blame provider",
    )
    require(
        px64.count("x64_scan_unit_relocs(units, false, Set.new<str>(), blood.drive_core.standalone_freestanding())") == 1,
        "standalone check not gated on standalone_freestanding()",
    )
    require(
        "priv fn x64_standalone_check(prog: blood.query.ClosedBundle, inp: DirectEmitInput, units: DevUnits, simple_main: bool) -> Result<Vec<blood.dev_x64.StandaloneConst>, str> needs { std.os.Libc }"
        in px64,
        "standalone check needs annotation missing",
    )

    tp = strip_comments(tar_text["compiler/codegen/target_profile.blood"])
    require("TargetOsKind.Unknown => true" in tp and "TargetOsKind.Linux" in tp, "freestanding target rule missing")
    fr = strip_comments(tar_text["compiler/llvm/runtime/freestanding.blood"])
    require("if !target_is_freestanding(target)" in fr, "LLVM freestanding target restriction missing")
    require(
        '@__blood_blame(ptr %party, ptr %fn_name, i32 %expr_id)' in fr and "ret void" in fr,
        "LLVM freestanding blame precedent missing",
    )
    req = strip_comments(tar_text["compiler/check/contracts/requires.blood"])
    require("s.b.end(blood.cfg.Term.Trap { kind })?" in req, "contract trap lowering missing")
    cli = strip_comments(tar_text["compiler/drive/cli_parse.blood"])
    require("if dev_mode && strip_blame {" in cli, "strip_blame dev refusal missing")
    vfy = strip_comments(tar_text["compiler/drive/build/product/verify.blood"])
    require("saved.dev_standalone" in vfy and "strip_blame" in vfy, "standalone verify gates missing")
    exn = strip_comments(tar_text["compiler/ir/export_name.blood"])
    require('!name.starts_with("__blood_")' in exn, "reserved export namespace check missing")

    return {
        "trap_codes": trap_codes,
        "stub_hex": "c3" + "cc" * 15,
        "requires_stub_hex": "bf" + (5).to_bytes(4, "little").hex() + "0f0bf4ebfe" + "cc" * 31,
        "ensures_stub_hex": "bf" + (6).to_bytes(4, "little").hex() + "0f0bf4ebfe" + "cc" * 31,
    }


def check_no_duplicated_source(pkg: Path) -> int:
    files = sorted(p for p in pkg.rglob("*") if p.is_file() or p.is_symlink())
    count = 0
    for p in files:
        rel = str(p.relative_to(pkg))
        require(not p.is_symlink(), f"privacy: package symlink refused: {rel}")
        require(not p.suffix == ".blood", f"duplicated upstream source refused: {rel}")
        first = Path(rel).parts[0]
        require(first not in ("staging", "upstream"), f"duplicated source/staging tree refused: {rel}")
        require(all(tok not in rel for tok in ("__pycache__", ".pyc", "with-blame")),
                f"unexpected generated/combined artifact refused: {rel}")
        count += 1
    return count


GENERIC_HOST_USER_NAMES = frozenset({
    "root", "home", "user", "users", "admin", "guest", "test", "runner",
    "ubuntu", "nobody",
})


def _host_privacy_identity(root: Path) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Collect authoritative host account names, home paths, and checkout paths.

    A redirected/synthetic HOME is a scratch/workspace directory, not a host
    identity; deriving a user token from its basename rejects ordinary package
    prose, legitimate workspace-relative values, and symlink aliases.  Use the
    UID's account database entry instead, falling back to OS login variables
    only where pwd is unavailable.  Treat HOME as a private path alias only
    when it actually resolves to the account home directory.
    """
    names: set[str] = set()
    home_paths: set[str] = set()
    getuid = getattr(os, "getuid", None)
    pwd = None
    if getuid is not None:
        try:
            import pwd
        except ImportError:
            pwd = None
    if pwd is not None and getuid is not None:
        try:
            pw = pwd.getpwuid(getuid())
        except (KeyError, OSError, OverflowError):
            pw = None
        if pw is not None:
            if isinstance(pw.pw_name, str) and pw.pw_name:
                names.add(pw.pw_name)
            try:
                pw_home = Path(pw.pw_dir)
            except TypeError:
                pw_home = None
            if pw_home is not None and pw_home.is_absolute() and len(pw_home.parts) > 1:
                home_paths.add(str(pw_home))
                try:
                    home_paths.add(str(pw_home.resolve()))
                except (OSError, RuntimeError):
                    pass
    if not names:
        for key in ("LOGNAME", "USER", "USERNAME"):
            value = os.environ.get(key, "")
            if value:
                names.add(value)
                break
    try:
        home = Path.home()
        resolved_home = home.resolve()
    except (KeyError, OSError, RuntimeError):
        home = None
        resolved_home = None
    if (
        home is not None
        and resolved_home is not None
        and home.is_absolute()
        and len(home.parts) > 1
        and str(resolved_home) in home_paths
    ):
        home_paths.add(str(home))
    root_paths: set[str] = set()
    root_candidates = [root]
    try:
        root_candidates.append(root.resolve())
    except (OSError, RuntimeError):
        pass
    for candidate in root_candidates:
        try:
            if candidate.is_absolute() and len(candidate.parts) > 1:
                root_paths.add(str(candidate))
        except (OSError, RuntimeError):
            pass
    users = tuple(sorted(
        name for name in names
        if name and len(name) >= 4 and name.lower() not in GENERIC_HOST_USER_NAMES
    ))
    return users, tuple(sorted(home_paths)), tuple(sorted(root_paths))


def check_privacy(pkg: Path, root: Path) -> int:
    users, home_paths, root_paths = _host_privacy_identity(root)
    tokens = [
        "/" + "home/",
        "/" + "Users/",
        "/" + "root/",
        ".bloodos/" + "private",
        "team-" + "contract-release",
        "team-" + "contract-provider",
        "team-" + "contract-review",
        "team-" + "contract-integration",
        *home_paths,
    ]
    checked = 0
    for p in sorted(pkg.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(pkg))
        try:
            text = p.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            raise VerifyFail(f"privacy: non-UTF-8 artifact in package: {rel}")
        for token in tokens:
            require(token not in text, f"privacy: forbidden token in package file: {rel}")
        require(
            re.search(
                r"(?:\bteam-[a-z0-9]"
                r"|(?<![A-Za-z0-9_.-])\.bloodos/work/[A-Za-z0-9][A-Za-z0-9_.-]*)",
                text,
                re.IGNORECASE,
            ) is None,
            f"privacy: sibling-lane reference in package file: {rel}",
        )
        for match in re.finditer(r"(?<![A-Za-z0-9_.-])(?:\.\./)+[A-Za-z0-9_.-]+", text):
            resolved = posixpath.normpath(
                posixpath.join(Path(rel).parent.as_posix(), match.group(0))
            )
            require(
                resolved != ".." and not resolved.startswith("../"),
                f"privacy: sibling-lane reference in package file: {rel}",
            )
        for root_path in root_paths:
            if root_path and root_path in text:
                raise VerifyFail(f"privacy: absolute checkout path in package file: {rel}")
        for user in users:
            if re.search(rf"\b{re.escape(user)}\b", text):
                raise VerifyFail(f"privacy: host user name in package file: {rel}")
        checked += 1
    return checked


def validate_acceptance(pkg: Path, manifest: dict, require_acceptance: bool) -> tuple[str, bool]:
    acc = manifest.get("acceptance")
    require(isinstance(acc, dict), "missing acceptance object")
    require(acc.get("active_toolchain_modified") is False, "candidate must not modify active toolchain")
    require(acc.get("owner_activation_performed") is False, "generator must not perform owner activation")
    require(acc.get("requires_new_measured_compiler_std") is True,
            "acceptance must require newly measured compiler/std hashes")
    require(acc.get("requires_gated_validation") is True,
            "acceptance must require gated validation")
    require(acc.get("warm_compiler_sha256_rejected") == WANT_WARM_COMPILER
            and acc.get("warm_std_store_sha256_rejected") == WANT_WARM_STD,
            "acceptance warm-pin rejection guard changed")
    status = acc.get("status")
    require(status in ("blocked_pending_cold_build_and_gated_validation",
                       "accepted_with_measured_hashes_and_gated_validation"),
            f"unknown acceptance status: {status}")
    gated = acc.get("gated_validation")
    require(isinstance(gated, dict), "missing gated_validation object")
    if status == "blocked_pending_cold_build_and_gated_validation":
        require(acc.get("measured_compiler_sha256") is None
                and acc.get("measured_std_store_sha256") is None,
                "blocked acceptance must not claim measured hashes")
        require(gated.get("status") == "not_run"
                and gated.get("evidence_path") is None
                and gated.get("evidence_sha256") is None,
                "blocked acceptance must not claim gated validation")
    else:
        mc = acc.get("measured_compiler_sha256")
        ms = acc.get("measured_std_store_sha256")
        validate_measured_pair(mc, ms, "accepted candidate")
        require(gated.get("status") == "passed", "accepted candidate missing gated validation status")
        ev_rel = gated.get("evidence_path")
        ev_sha = gated.get("evidence_sha256")
        require(isinstance(ev_rel, str) and is_sha256_hex(ev_sha),
                "accepted candidate missing gated validation evidence pin")
        parts = Path(ev_rel).parts
        require(len(parts) >= 2 and parts[0] == "evidence",
                "gated validation evidence must stay under evidence/")
        ev_path = safe_package_path(pkg, ev_rel)
        require(ev_path.is_file(), "gated validation evidence file missing")
        require(ev_path.stat().st_size > 0, "gated validation evidence file is empty")
        require(sha_file(ev_path) == ev_sha, "gated validation evidence hash mismatch")
        try:
            ev = json.loads(ev_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise VerifyFail("gated validation evidence is not valid JSON")
        require(isinstance(ev, dict), "gated validation evidence must be a JSON object")
        require(ev.get("schema") == GATED_SCHEMA, "gated validation schema mismatch")
        require(ev.get("status") == "passed", "gated validation evidence status is not passed")
        require(ev.get("heavy_job_gated") is True, "gated validation evidence not heavy-job gated")
        require(ev.get("package_version") == manifest.get("package_version"),
                "gated validation package version mismatch")
        require(ev.get("candidate_delta_sha256") == WANT_DELTA,
                "gated validation candidate delta binding mismatch (stale receipt)")
        require(ev.get("source_tarball_sha256") == WANT_TARBALL,
                "gated validation source tarball binding mismatch (stale receipt)")
        require(ev.get("tracked_baseline_patch_sha256") == WANT_BASELINE_PATCH,
                "gated validation baseline patch binding mismatch (stale receipt)")
        validate_measured_pair(ev.get("measured_compiler_sha256"),
                               ev.get("measured_std_store_sha256"),
                               "gated validation receipt")
        require(ev.get("measured_compiler_sha256") == mc,
                "gated validation compiler hash mismatch")
        require(ev.get("measured_std_store_sha256") == ms,
                "gated validation std-store hash mismatch")
        validate_receipt_evidence(pkg, ev_rel, ev.get("evidence"))
    if require_acceptance:
        require(status == "accepted_with_measured_hashes_and_gated_validation",
                "candidate acceptance requires newly measured compiler/std hashes and gated validation after cold build")
    return status, status == "accepted_with_measured_hashes_and_gated_validation"


def verify(args: argparse.Namespace) -> int:
    pkg = Path(args.package).resolve()
    root = Path(args.root).resolve()
    tarball = Path(args.tarball).resolve() if args.tarball else root / ".bloodos/toolchains/bloodos-toolchain/source/blood-main-full.tar.gz"
    tracked_patch = Path(args.tracked_patch).resolve() if args.tracked_patch else root / "toolchain/patches/blood-freestanding.patch"
    provisioner = Path(args.provisioner).resolve() if args.provisioner else root / "toolchain/scripts/provision_patched_toolchain.sh"
    recovery = Path(args.recovery).resolve() if args.recovery else root / "components/recovery/recovery.blood"
    recovery_tests = Path(args.recovery_tests).resolve() if args.recovery_tests else root / "components/recovery/recovery_tests.blood"
    provider_delta = Path(args.provider_delta).resolve() if args.provider_delta else None

    scratch = validate_scratch(root, args.scratch or None)
    required_files = [
        "manifest.json",
        "README.md",
        "STATUS.md",
        "patches/candidate-delta.patch",
        "patches/SHA256SUMS",
        "tools/make_candidate.py",
        "tools/verify_candidate.py",
        "tools/tamper_tests.py",
    ]
    for rel in required_files:
        p = safe_package_path(pkg, rel)
        require(p.is_file(), f"missing required package file: {rel}")
    nfiles = check_no_duplicated_source(pkg)
    nprivacy = check_privacy(pkg, root)

    manifest = json.loads(safe_package_path(pkg, "manifest.json").read_text())
    require(manifest.get("schema") == SCHEMA, "manifest schema mismatch")
    require(manifest.get("package_version") == "1.0.0", "manifest package version mismatch")
    require(manifest.get("generated_by") == "tools/make_candidate.py", "manifest generator field mismatch")
    require(manifest.get("build_status") == "uncompiled", "manifest build_status must stay explicit uncompiled")
    require("portable opt-in static candidate delta" in manifest.get("scope", ""),
            "manifest scope mismatch")
    pins = manifest.get("pins", {})
    expected_pins = {
        "source_tarball_sha256": WANT_TARBALL,
        "tracked_baseline_patch_sha256": WANT_BASELINE_PATCH,
        "candidate_delta_sha256": WANT_DELTA,
        "provider_upstream_delta_sha256": WANT_PROVIDER_DELTA,
        "provider_combined_historical_sha256": WANT_PROVIDER_COMBINED,
        "reference_release_combined_patch_sha256": WANT_RELEASE_COMBINED,
        "recovery_blood_sha256": WANT_RECOVERY,
        "recovery_tests_sha256": WANT_RECOVERY_TESTS,
        "baseline_files": BASELINE_FILES,
        "candidate_files": CANDIDATE_FILES,
        "changed_files": CHANGED,
    }
    for key, want in expected_pins.items():
        require(pins.get(key) == want, f"manifest pin mismatch: {key}")

    pfiles = manifest.get("package_files", {})
    expected_pkg_files = {
        DELTA_REL: WANT_DELTA,
        "patches/SHA256SUMS": sha_bytes(f"{WANT_DELTA}  {DELTA_REL}\n".encode("utf-8")),
    }
    require(pfiles == expected_pkg_files, "manifest package_files mismatch")
    for rel, want in sorted(pfiles.items()):
        p = safe_package_path(pkg, rel)
        require(p.is_file(), f"missing package file: {rel}")
        require(sha_file(p) == want, f"package pin mismatch: {rel}")
    patches_dir = safe_package_path(pkg, "patches")
    actual_patch_files = {
        str(p.relative_to(pkg))
        for p in patches_dir.iterdir()
        if p.is_file() or p.is_symlink()
    }
    require(actual_patch_files == set(expected_pkg_files), "unexpected package file in patches/")
    sums_lines = safe_package_path(pkg, "patches/SHA256SUMS").read_text().splitlines()
    require(sums_lines == [f"{WANT_DELTA}  {DELTA_REL}"], "patches/SHA256SUMS content mismatch")

    delta = safe_package_path(pkg, DELTA_REL).read_bytes()
    check_portable_patch(delta, "candidate delta")

    require(tarball.is_file(), "source tarball missing")
    require(sha_file(tarball) == WANT_TARBALL, "source tarball pin mismatch (substituted baseline)")
    require(tracked_patch.is_file(), "tracked baseline patch missing")
    require(sha_file(tracked_patch) == WANT_BASELINE_PATCH,
            "tracked baseline patch pin mismatch (substituted baseline)")
    require(provisioner.is_file(), "production provisioner missing")
    require(sha_file(provisioner) == WANT_PROVISIONER, "production provisioner pin mismatch")
    prov_text = provisioner.read_text()
    for needle in (
        f'PINNED_PATCH_SHA="{WANT_BASELINE_PATCH}"',
        f'PINNED_COMPILER_SHA="{WANT_WARM_COMPILER}"',
        f'PINNED_STD_STORE_SHA="{WANT_WARM_STD}"',
        'grep -qx "compiler_sha256=$PINNED_COMPILER_SHA" "$dir/stamp"',
        "built compiler hash mismatch",
    ):
        require(needle in prov_text, "production provisioner pins/checks changed")
    prov_info = manifest.get("production_provisioner")
    require(prov_info == {
        "path": "toolchain/scripts/provision_patched_toolchain.sh",
        "sha256": WANT_PROVISIONER,
        "unchanged": True,
        "pins_preserved": {
            "patch_sha256": WANT_BASELINE_PATCH,
            "compiler_sha256": WANT_WARM_COMPILER,
            "std_store_sha256": WANT_WARM_STD,
        },
    }, "manifest production_provisioner pins mismatch")
    require(recovery.is_file() and sha_file(recovery) == WANT_RECOVERY, "recovery.blood pin mismatch")
    require(recovery_tests.is_file() and sha_file(recovery_tests) == WANT_RECOVERY_TESTS,
            "recovery_tests.blood pin mismatch")
    if provider_delta is not None:
        require(provider_delta.is_file() and sha_file(provider_delta) == WANT_PROVIDER_DELTA,
                "provider delta patch pin mismatch")

    scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(not scratch.is_symlink() and scratch.is_dir(), "scratch root is not a real directory")
    tmp = Path(tempfile.mkdtemp(prefix="verify-", dir=scratch))
    try:
        raw_dir = tmp / "raw"
        base_dir = tmp / "base"
        cand_dir = tmp / "cand"
        for d in (raw_dir, base_dir, cand_dir):
            d.mkdir()
        raw = extract_raw(tarball, raw_dir, full=False)
        for rel, data in raw.items():
            p = base_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        apply_patch(base_dir, tracked_patch.read_bytes(), "tracked baseline patch", scratch)
        baseline_files = read_affected(base_dir)
        require({rel: sha_bytes(data) for rel, data in baseline_files.items()} == BASELINE_FILES,
                "baseline tree hashes differ from pinned baseline pins")
        shutil.rmtree(cand_dir)
        shutil.copytree(base_dir, cand_dir)
        apply_patch(cand_dir, delta, "packaged candidate delta", scratch)
        cand_files = read_affected(cand_dir)
        require({rel: sha_bytes(data) for rel, data in cand_files.items()} == CANDIDATE_FILES,
                "candidate tree hashes differ from pinned candidate pins")
        changed = sorted(rel for rel in AFFECTED if baseline_files[rel] != cand_files[rel])
        require(changed == CHANGED, f"unexpected candidate change set: {changed}")
        if provider_delta is not None:
            prov_dir = tmp / "prov"
            shutil.copytree(base_dir, prov_dir)
            apply_patch(prov_dir, provider_delta.read_bytes(), "provider delta patch", scratch)
            prov_files = read_affected(prov_dir)
            require(prov_files == cand_files, "provider delta output differs from packaged candidate delta")
            require(canonical_delta(baseline_files, prov_files) == delta,
                    "packaged delta is not the canonical cleaned provider delta")

        tar_text: dict[str, str] = {}
        with tarfile.open(tarball, "r:gz") as tf:
            for rel in TAR_FILES:
                member = tf.getmember("blood-dev/" + rel)
                tar_text[rel] = tf.extractfile(member).read().decode("utf-8")
        baseline_text = {rel: data.decode("utf-8") for rel, data in baseline_files.items()}
        cand_text = {rel: data.decode("utf-8") for rel, data in cand_files.items()}
        semantics = audit_sources(tar_text, baseline_text, cand_text)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    gold_text = recovery_tests.read_text()
    m = re.search(r"let expected: \[u8; 104\] = \[(.*?)\]", gold_text, re.S)
    require(m is not None, "golden vector missing")
    golden = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", m.group(1)))
    require(len(golden) == 104 and int.from_bytes(golden[96:], "little") == fnv1a64(golden[:96]),
            "golden vector/checksum invalid")
    rec_text = recovery.read_text()
    require("pub fn frame_checksum(data: [u8]) -> u64 requires data.len == BODY_BYTES" in rec_text,
            "recovery frame_checksum contract missing")
    require("let computed_checksum = frame_checksum(raw[0..BODY_BYTES])" in rec_text,
            "recovery decode checksum call missing")

    status, accepted = validate_acceptance(pkg, manifest, args.require_acceptance)

    print("verify_candidate: PASS scope=static-portable-no-build uncompiled=true")
    print(f"package: version={manifest['package_version']} manifest_pins={len(pfiles)} files_scanned={nfiles} duplicated_source=0")
    print(
        "pins: tarball="
        f"{WANT_TARBALL[:12]} baseline={WANT_BASELINE_PATCH[:12]} delta={WANT_DELTA[:12]} "
        f"provider_delta={WANT_PROVIDER_DELTA[:12]} reference_combined={WANT_RELEASE_COMBINED[:12]}"
    )
    print(
        "staging: derived_in_validated_scratch=true baseline_files=8 candidate_files=8 changed=3 "
        "package_staging_copies=0 residue=none"
    )
    print(
        "semantic: direct_x64_blame_call_sites=1 line=164 trap_order=blame<failure<jump "
        "trap_codes=requires:5,ensures:6 freestanding_stub=ret+int3 freestanding_trap_emitted=true "
        "host_target_gated=true"
    )
    print(
        "provenance: delta_portable=true baseline_matches=true candidate_matches=true "
        f"provider_delta_reconciled={'true' if provider_delta is not None else 'not-supplied'}"
    )
    print(f"privacy: clean scanned={nprivacy} forbidden_tokens=0 host_paths=0")
    print(f"production_provisioner: unchanged=true sha={WANT_PROVISIONER[:12]} pins_preserved=true")
    if status == "blocked_pending_cold_build_and_gated_validation":
        print(
            "acceptance: BLOCKED pending cold build and gated validation; newly measured "
            "compiler/std hashes and gated evidence required before activation"
        )
    else:
        print("acceptance: ACCEPTED with newly measured compiler/std-store hashes and gated validation")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--package", default=str(PKG))
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--tarball", default="")
    ap.add_argument("--tracked-patch", default="")
    ap.add_argument("--provisioner", default="")
    ap.add_argument("--recovery", default="")
    ap.add_argument("--recovery-tests", default="")
    ap.add_argument("--provider-delta", default="")
    ap.add_argument("--scratch", default="")
    ap.add_argument("--require-acceptance", action="store_true")
    args = ap.parse_args()
    try:
        return verify(args)
    except VerifyFail as exc:
        print(f"verify_candidate: FAIL: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
