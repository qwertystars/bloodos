#!/usr/bin/env python3
"""Owning fixture builder for contract-provider acceptance.

Reads only published recovery sources/pins through the caller-supplied checkout
inputs and produces the three contract fixtures from the published golden
vector. No compiler, QEMU, build, cold provisioning, network, or Git write is
performed here.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

BODY_BYTES = 96
RECORD_BYTES = 104
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
PASS_STATUS = 90
REQUIRES_VIOLATION_TRAP_CODE = 5
ISA_DEBUG_EXIT_FORMULA = "(value << 1) | 1"
VALID_QEMU_EXIT = 181
TRAP_QEMU_EXIT = 11

WANT_RECOVERY = "82e8b1563df991658c912a1641da99f57bc7522b5f1c2affb051ba91d3338fce"
WANT_RECOVERY_TESTS = "ce60ae90f42a40a809ff2e83e715afe53d254fb0cff4f7e7acdc9f08c0006a6e"
GOLDEN_RECORD_SHA256 = "24d14ec34bab0662d56297fcf2e199dc94a5a90fecb8f870e63a02c21e55e216"
GOLDEN_BODY_SHA256 = "db599bf5f8477bf23cebb82dbd4b58be6469515deb583a92d083076308b8ec83"
GOLDEN_CHECKSUM = 0x1B06D1E812DE40B9
MANIFEST_SCHEMA = "bloodos.journal-contract-acceptance.fixtures.v1"
IDENTITY_SCHEMA = "bloodos.journal-contract-acceptance.fixture-identity.v1"


class FixtureError(RuntimeError):
    pass


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixture_identity(files: dict[str, bytes]) -> dict:
    """Return a canonical content identity over every generated fixture file."""
    entries = {
        rel: {"sha256": sha_bytes(data), "bytes": len(data)}
        for rel, data in sorted(files.items())
    }
    if "MANIFEST.json" not in files:
        raise FixtureError("fixture set is missing MANIFEST.json")
    digest = hashlib.sha256()
    digest.update(b"bloodos.journal-contract-acceptance.fixture-identity.v1\n")
    for rel, meta in entries.items():
        digest.update(f"{rel}\0{meta['sha256']}\0{meta['bytes']}\n".encode("utf-8"))
    return {
        "schema": IDENTITY_SCHEMA,
        "identity_sha256": digest.hexdigest(),
        "manifest_sha256": entries["MANIFEST.json"]["sha256"],
        "files": entries,
    }


def fnv1a64(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h = ((h ^ b) * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def parse_golden(recovery_tests_text: str) -> tuple[bytes, bytes, int]:
    m = re.search(r"let expected: \[u8; 104\] = \[(.*?)\]", recovery_tests_text, re.S)
    if not m:
        raise FixtureError("golden vector block missing from recovery_tests.blood")
    golden = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", m.group(1)))
    if len(golden) != RECORD_BYTES:
        raise FixtureError(f"golden vector is {len(golden)} bytes, expected {RECORD_BYTES}")
    stored = int.from_bytes(golden[BODY_BYTES:RECORD_BYTES], "little")
    computed = fnv1a64(golden[:BODY_BYTES])
    if stored != computed:
        raise FixtureError("golden stored checksum does not match computed FNV-1a checksum")
    if sha_bytes(golden) != GOLDEN_RECORD_SHA256:
        raise FixtureError("golden record hash differs from published pin")
    body = golden[:BODY_BYTES]
    if sha_bytes(body) != GOLDEN_BODY_SHA256:
        raise FixtureError("golden body hash differs from published pin")
    if computed != GOLDEN_CHECKSUM:
        raise FixtureError("golden checksum differs from published pin")
    return golden, body, computed


def validate_recovery_inputs(
    recovery: bytes,
    recovery_tests: bytes,
    journal_pins: dict | None = None,
    candidate_manifest: dict | None = None,
) -> tuple[bytes, bytes, int]:
    if sha_bytes(recovery) != WANT_RECOVERY:
        raise FixtureError("published components/recovery/recovery.blood hash mismatch")
    if sha_bytes(recovery_tests) != WANT_RECOVERY_TESTS:
        raise FixtureError("published components/recovery/recovery_tests.blood hash mismatch")
    text = recovery.decode("utf-8", errors="replace")
    required = [
        "pub const RECORD_BYTES: u64 = 104u64;",
        "pub const CHECKSUM_BYTES: u64 = 8u64;",
        "pub const BODY_BYTES: u64 = RECORD_BYTES - CHECKSUM_BYTES;",
        "pub fn frame_checksum(data: [u8]) -> u64 requires data.len == BODY_BYTES {",
    ]
    for needle in required:
        if needle not in text:
            raise FixtureError(f"recovery contract source precondition missing: {needle}")
    if journal_pins is not None:
        files = journal_pins.get("files")
        if not isinstance(files, dict):
            raise FixtureError("journal pins missing files map")
        for rel, want in (
            ("components/recovery/recovery.blood", WANT_RECOVERY),
            ("components/recovery/recovery_tests.blood", WANT_RECOVERY_TESTS),
        ):
            entry = files.get(rel)
            if not isinstance(entry, dict) or entry.get("sha256") != want:
                raise FixtureError(f"journal pin mismatch for {rel}")
    if candidate_manifest is not None:
        pins = candidate_manifest.get("pins")
        if not isinstance(pins, dict):
            raise FixtureError("candidate manifest missing pins map")
        if pins.get("recovery_blood_sha256") != WANT_RECOVERY:
            raise FixtureError("candidate recovery.blood pin mismatch")
        if pins.get("recovery_tests_sha256") != WANT_RECOVERY_TESTS:
            raise FixtureError("candidate recovery_tests.blood pin mismatch")
    return parse_golden(recovery_tests.decode("utf-8"))


def byte_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 12):
        chunk = data[i:i + 12]
        rows.append("    " + ", ".join(f"0x{b:02x}u8" for b in chunk) + ",")
    return f"priv const {name}: [u8; {len(data)}] = [\n" + "\n".join(rows) + "\n];\n"


def main_source(namespace: str, const_name: str, body: bytes, want_sum: int | None) -> str:
    lines = [
        f"namespace {namespace};",
        "",
        "/// Generated contract-provider acceptance fixture.",
        "/// Calls the real published recovery.frame_checksum contract.",
        "",
    ]
    lines.append(byte_array(const_name, body))
    lines.append("")
    if want_sum is not None:
        lines.append(f"priv const WANT_SUM: u64 = 0x{want_sum:016x}u64;")
        lines.append("")
        lines.append("pub fn main() -> u8 {")
        lines.append(f"    let sum = recovery.frame_checksum({const_name});")
        lines.append("    if sum != WANT_SUM { return 1u8 }")
        lines.append(f"    {PASS_STATUS}u8")
        lines.append("}")
    else:
        lines.append("/// If the requires contract were absent this must not produce trap code 5.")
        lines.append("pub fn main() -> u8 {")
        lines.append(f"    let sum = recovery.frame_checksum({const_name});")
        lines.append("    if sum == 0u64 { return 2u8 }")
        lines.append("    1u8")
        lines.append("}")
    lines.append("")
    return "\n".join(lines)


def package_source(name: str) -> str:
    return (
        "/// Generated freestanding contract-provider acceptance fixture package.\n"
        "Package {\n"
        f'    name: "{name}",\n'
        '    src: ".",\n'
        f'    entry: "{name}.main",\n'
        "    caps: [],\n"
        "    ffi: Ffi { symbols: [] },\n"
        "}\n"
    )


def _fixture(
    name: str,
    namespace: str,
    const_name: str,
    body: bytes,
    want_sum: int | None,
    expected_exit: int,
    outcome: str,
    recovery: bytes,
) -> tuple[dict[str, bytes], dict]:
    files = {
        "package.blood": package_source(namespace).encode(),
        "main.blood": main_source(namespace, const_name, body, want_sum).encode(),
        "recovery.blood": recovery,
    }
    meta = {
        "body_bytes": len(body),
        "body_sha256": sha_bytes(body),
        "expected_checksum": f"0x{fnv1a64(body):016x}" if len(body) == BODY_BYTES else None,
        "expected_qemu_exit": expected_exit,
        "expected_outcome": outcome,
        "namespace": namespace,
        "files": {
            fname: {"sha256": sha_bytes(data), "bytes": len(data)}
            for fname, data in sorted(files.items())
        },
    }
    return {f"{name}/{fname}": data for fname, data in files.items()}, meta


def build_files(
    recovery: bytes,
    recovery_tests: bytes,
    journal_pins: dict | None = None,
    candidate_manifest: dict | None = None,
) -> tuple[dict[str, bytes], dict]:
    golden, body, checksum = validate_recovery_inputs(
        recovery, recovery_tests, journal_pins, candidate_manifest
    )
    all_files: dict[str, bytes] = {}
    fixtures_meta: dict[str, dict] = {}
    specs = (
        (
            "valid",
            "fixture.valid",
            "GOLDEN_BODY",
            body,
            checksum,
            VALID_QEMU_EXIT,
            "returns PASS_STATUS 90 only when the golden checksum matches; isa-debug-exit (90 << 1) | 1 = 181",
        ),
        (
            "invalid_short",
            "fixture.invalid_short",
            "TRUNCATED_BODY",
            body[:-1],
            None,
            TRAP_QEMU_EXIT,
            "short slice violates requires data.len == BODY_BYTES; requires_violation trap code 5 -> isa-debug-exit (5 << 1) | 1 = 11",
        ),
        (
            "invalid_long",
            "fixture.invalid_long",
            "OVERSIZED_BODY",
            body + b"\x00",
            None,
            TRAP_QEMU_EXIT,
            "long slice violates requires data.len == BODY_BYTES; requires_violation trap code 5 -> isa-debug-exit (5 << 1) | 1 = 11",
        ),
    )
    for name, namespace, const_name, data, want_sum, expected_exit, outcome in specs:
        files, meta = _fixture(
            name, namespace, const_name, data, want_sum, expected_exit, outcome, recovery
        )
        all_files.update(files)
        fixtures_meta[name] = meta
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "pins": {
            "components/recovery/recovery.blood": WANT_RECOVERY,
            "components/recovery/recovery_tests.blood": WANT_RECOVERY_TESTS,
            "golden_record_sha256": GOLDEN_RECORD_SHA256,
            "golden_body_sha256": GOLDEN_BODY_SHA256,
            "golden_stored_checksum": f"0x{int.from_bytes(golden[BODY_BYTES:RECORD_BYTES], 'little'):016x}",
            "golden_computed_checksum": f"0x{checksum:016x}",
            "fnv1a64_verified": True,
        },
        "abi": {
            "pass_status": PASS_STATUS,
            "requires_violation_trap_code": REQUIRES_VIOLATION_TRAP_CODE,
            "isa_debug_exit_formula": ISA_DEBUG_EXIT_FORMULA,
            "valid_qemu_exit": VALID_QEMU_EXIT,
            "requires_violation_qemu_exit": TRAP_QEMU_EXIT,
            "blame_symbol": "__blood_blame",
            "blame_stub_bytes": "c3 (ret) followed by 0xcc padding to 16-byte slot",
        },
        "fixtures": fixtures_meta,
    }
    all_files["MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return all_files, manifest


def write_files(out_dir: Path, files: dict[str, bytes]) -> None:
    if out_dir.is_symlink():
        raise FixtureError("fixture output directory must not be a symlink")
    out_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in sorted(files.items()):
        target = out_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def check_files(out_dir: Path, files: dict[str, bytes]) -> None:
    if out_dir.is_symlink() or not out_dir.is_dir():
        raise FixtureError("fixture directory missing or symlinked")
    found = {
        p.relative_to(out_dir).as_posix()
        for p in out_dir.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    expected = set(files)
    if found != expected:
        raise FixtureError(
            f"fixture file set differs: missing={sorted(expected - found)} extra={sorted(found - expected)}"
        )
    for rel, want in sorted(files.items()):
        path = out_dir / rel
        if path.is_symlink() or not path.is_file():
            raise FixtureError(f"fixture file missing or symlinked: {rel}")
        if path.read_bytes() != want:
            raise FixtureError(f"generated fixture differs from owning output: {rel}")
