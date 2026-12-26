#!/usr/bin/env python3
"""Read-only reference/evidence checks for the architecture/ lane.

Usage:
  python3 -B architecture/check_references.py [--mode auto|public-metadata-only|hydrated] [--lightweight]

Payload modes:
  auto                 verify compatibility/service-provider .deb bytes only when every pinned
                       ignored payload is present; otherwise enter explicit public metadata-only mode
  public-metadata-only metadata/report checks only; report BLOCKED payload byte/hash checks and
                       retrieval commands from RETRIEVAL.md; does not require ignored .deb files
  hydrated             strict mode: require and hash all pinned baseline + service-provider .deb
                       payloads and fail closed on any missing/mismatched file

--lightweight skips the full inventory graph/relation/edition scans, inventory build-lock output
hash sweep, and inventory-index selection resolution scan. It still validates links, reports,
tracked metadata locks, the privacy-redaction manifest public hashes for exact affected evidence
files (with historical claims preserved) plus separately pinned authorized path-migration
manifests (exact enumerated paths, no directory bypass, exact old/new hashes, overlap
cross-checked), preserved v2 archival artifacts/source-snapshot pins vs current v3 candidate
pins/W^X/self-run labels, recently verified host-model IPC/journal/scheduler/VFS/VM reports,
memory/introspection/recovery/sessions evidence, compatibility metadata (and payloads in
hydrated mode), and stable status links.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARCH = ROOT / "architecture"
FAILURES: list[str] = []
BLOCKED: list[str] = []
DEFERRED: list[str] = []
CHECKS = 0
LIGHTWEIGHT = False
ACTIVE_MODE = "auto"
REDACTION_MANIFEST_REL = Path(
    "verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json"
)
EXPECTED_REDACTION_MANIFEST_SHA256 = (
    "396a0e7a7e54a99cae46ca9914ed67a3de068d8336a668bd91612c5e8d5ea74e"
)
REDACTION_BY_PATH: dict[str, dict] = {}
TRANSITION_BY_PATH: dict[str, dict] = {}
AUTHORIZED_TRANSITION_BY_PATH: dict[str, dict] = {}
TRANSITION_SPECS = (
    {
        "path": "verification/compatibility/privacy-redaction-transitions.json",
        "sha256": "74d922055470b8d8f55e79befb8874ea7cc57276715adf141cc38ddbbd630dc5",
        "mapping_id": "verification-compatibility-redaction-transitions-20261226",
        "prefix": "verification/compatibility/",
        "authorized": {
            "verification/compatibility/run.sh",
            "verification/compatibility/tests/test_recheck.py",
            "verification/compatibility/scripts/verify.py",
            "verification/compatibility/scripts/run-historical.sh",
            "verification/compatibility/scripts/recheck.py",
        },
    },
    {
        "path": "verification/introspection/privacy-redaction-transitions.json",
        "sha256": "97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4",
        "mapping_id": "verification-introspection-redaction-transitions-20261226",
        "prefix": "verification/introspection/",
        "authorized": {
            "verification/introspection/test_recheck.sh",
            "verification/introspection/test_r2.sh",
            "verification/introspection/test.sh",
            "components/introspection/README.md",
            "components/introspection/AGENTS.md",
        },
    },
)


def ok(msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"PASS {msg}")


def fail(msg: str) -> None:
    global CHECKS
    CHECKS += 1
    FAILURES.append(msg)
    print(f"FAIL {msg}")


def block(msg: str) -> None:
    BLOCKED.append(msg)


def defer(msg: str) -> None:
    if msg not in DEFERRED:
        DEFERRED.append(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_redaction_manifest() -> None:
    """Pin public hashes for exact privacy-redacted verification evidence files."""
    global REDACTION_BY_PATH
    manifest = ROOT / REDACTION_MANIFEST_REL
    if not manifest.is_file():
        fail(f"missing {REDACTION_MANIFEST_REL}")
        return
    actual_manifest_hash = sha256_file(manifest)
    if actual_manifest_hash != EXPECTED_REDACTION_MANIFEST_SHA256:
        fail(
            f"privacy redaction manifest tampered: SHA-256 {actual_manifest_hash} != "
            f"{EXPECTED_REDACTION_MANIFEST_SHA256}"
        )
        return
    try:
        doc = read_json(manifest)
    except json.JSONDecodeError as exc:
        fail(f"invalid privacy redaction manifest JSON: {exc}")
        return
    expected_rule_keys = {
        "home_path",
        "user_slice",
        "user_service",
        "run_user",
        "heavy_scope_uid",
        "uid_number",
    }
    if (
        doc.get("schema") != 1
        or doc.get("type") != "verification_privacy_redaction_manifest"
        or doc.get("date") != "2026-12-26"
        or "verification/" not in str(doc.get("scope", ""))
        or set(doc.get("rules", {}).keys()) != expected_rule_keys
    ):
        fail("privacy redaction manifest header/rules schema mismatch")
        return
    modified = doc.get("modified")
    totals = doc.get("totals")
    if not isinstance(modified, list) or not isinstance(totals, dict):
        fail("privacy redaction manifest missing modified/totals structures")
        return
    if doc.get("modified_file_count") != len(modified) or len(modified) != 200:
        fail(
            f"privacy redaction manifest modified_file_count mismatch "
            f"(declared={doc.get('modified_file_count')}, entries={len(modified)}, expected=200)"
        )
        return
    sha_re = re.compile(r"^[0-9a-f]{64}$")
    seen: set[str] = set()
    sum_counts = {key: 0 for key in expected_rule_keys}
    mapping: dict[str, dict] = {}
    bad: list[str] = []
    for entry in modified:
        if not isinstance(entry, dict):
            bad.append("non-object modified entry")
            continue
        rel = entry.get("path")
        old_sha = entry.get("old_sha256")
        new_sha = entry.get("new_sha256")
        counts = entry.get("counts")
        if (
            not isinstance(rel, str)
            or not rel.startswith("verification/")
            or rel.startswith("/")
            or ".." in Path(rel).parts
        ):
            bad.append(f"invalid modified path {rel!r}")
            continue
        if rel in seen:
            bad.append(f"duplicate modified path {rel}")
            continue
        seen.add(rel)
        if (
            not isinstance(old_sha, str)
            or not isinstance(new_sha, str)
            or not sha_re.fullmatch(old_sha)
            or not sha_re.fullmatch(new_sha)
            or old_sha == new_sha
        ):
            bad.append(f"invalid old/new SHA-256 for {rel}")
            continue
        if (
            not isinstance(entry.get("old_bytes"), int)
            or not isinstance(entry.get("new_bytes"), int)
            or entry["old_bytes"] < 0
            or entry["new_bytes"] < 0
        ):
            bad.append(f"invalid byte counts for {rel}")
            continue
        if (
            not isinstance(counts, dict)
            or not counts
            or set(counts) - expected_rule_keys
            or any(not isinstance(v, int) or v <= 0 for v in counts.values())
        ):
            bad.append(f"invalid redaction counts for {rel}")
            continue
        for key, val in counts.items():
            sum_counts[key] += val
        path = ROOT / rel
        if not path.is_file():
            bad.append(f"missing redacted file {rel}")
        else:
            if path.stat().st_size != entry["new_bytes"]:
                bad.append(f"public byte-size mismatch for {rel}")
            current_sha = sha256_file(path)
            if current_sha != new_sha:
                bad.append(f"public SHA-256 tamper/mismatch for {rel}")
        mapping[rel] = entry
    if sum_counts != totals:
        bad.append("manifest totals do not equal summed per-file redaction counts")
    active_refs = (
        doc.get("affected_active_integrity_references", {})
        .get("references", {})
        .get("architecture/check_references.py")
    )
    required_arch_refs = {
        "verification/recovery/evidence/recheck-test-run.log",
        "verification/recovery/evidence/test-run.log",
    }
    if not isinstance(active_refs, list) or not required_arch_refs.issubset(active_refs):
        bad.append("manifest affected_active_integrity_references missing architecture recovery logs")
    if bad:
        fail(f"privacy redaction manifest/evidence validation failed: {bad[:5]}")
        return
    REDACTION_BY_PATH = mapping
    ok(
        f"privacy redaction manifest pinned {len(modified)} exact public evidence hashes "
        f"(200 expected; historical old claims preserved separately; tamper rejected)"
    )


def check_redaction_transitions() -> None:
    """Pin exact authorized script/doc transitions separately from private evidence transforms."""
    global TRANSITION_BY_PATH, AUTHORIZED_TRANSITION_BY_PATH
    if not REDACTION_BY_PATH:
        fail("cannot validate authorized transitions without validated redaction manifest")
        return
    expected_entry_keys = {"path", "old_sha256", "new_sha256", "old_bytes", "new_bytes"}
    sha_re = re.compile(r"^[0-9a-f]{64}$")
    transition_map: dict[str, dict] = {}
    authorized_map: dict[str, dict] = {}
    bad: list[str] = []
    for spec in TRANSITION_SPECS:
        rel_manifest = spec["path"]
        manifest_path = ROOT / rel_manifest
        if not manifest_path.is_file():
            bad.append(f"missing transition manifest {rel_manifest}")
            continue
        actual_sha = sha256_file(manifest_path)
        if actual_sha != spec["sha256"]:
            bad.append(f"transition manifest tampered: {rel_manifest} SHA-256 mismatch")
            continue
        try:
            doc = read_json(manifest_path)
        except json.JSONDecodeError as exc:
            bad.append(f"invalid transition manifest JSON {rel_manifest}: {exc}")
            continue
        if (
            not isinstance(doc, dict)
            or set(doc)
            != {"schema", "type", "mapping_id", "date", "scope", "transitions"}
            or doc.get("schema") != 1
            or doc.get("type") != "verification_redaction_transition_manifest"
            or doc.get("mapping_id") != spec["mapping_id"]
            or doc.get("date") != "2026-12-26"
            or not isinstance(doc.get("scope"), str)
            or not doc.get("scope")
            or not isinstance(doc.get("transitions"), list)
        ):
            bad.append(f"transition manifest schema/identity mismatch: {rel_manifest}")
            continue
        seen_authorized: set[str] = set()
        for index, entry in enumerate(doc["transitions"]):
            if not isinstance(entry, dict) or set(entry) != expected_entry_keys:
                bad.append(f"{rel_manifest}: transition {index} schema mismatch")
                continue
            rel = entry.get("path")
            old_sha = entry.get("old_sha256")
            new_sha = entry.get("new_sha256")
            old_bytes = entry.get("old_bytes")
            new_bytes = entry.get("new_bytes")
            if (
                not isinstance(rel, str)
                or not rel
                or rel.startswith("/")
                or "\\" in rel
                or "\x00" in rel
                or "/home/" in rel
                or any(part in ("", ".", "..") for part in Path(rel).parts)
            ):
                bad.append(f"{rel_manifest}: unsafe/invalid path {rel!r}")
                continue
            if rel in transition_map:
                bad.append(f"{rel_manifest}: duplicate/conflicting transition path {rel}")
                continue
            if (
                not isinstance(old_sha, str)
                or not isinstance(new_sha, str)
                or not sha_re.fullmatch(old_sha)
                or not sha_re.fullmatch(new_sha)
                or old_sha == new_sha
            ):
                bad.append(f"{rel_manifest}: invalid transition hashes for {rel}")
                continue
            if (
                not isinstance(old_bytes, int)
                or isinstance(old_bytes, bool)
                or not isinstance(new_bytes, int)
                or isinstance(new_bytes, bool)
                or old_bytes < 0
                or new_bytes < 0
            ):
                bad.append(f"{rel_manifest}: invalid transition sizes for {rel}")
                continue
            target = ROOT / rel
            if not target.is_file():
                bad.append(f"missing transition target {rel}")
                continue
            if target.stat().st_size != new_bytes or sha256_file(target) != new_sha:
                bad.append(f"authorized transition target tampered/mismatch: {rel}")
                continue
            evidence_entry = REDACTION_BY_PATH.get(rel)
            if evidence_entry is not None:
                if rel in spec["authorized"]:
                    bad.append(f"transition path both evidence and explicit authorized path: {rel}")
                    continue
                if not rel.startswith(spec["prefix"]):
                    bad.append(f"redacted evidence transition outside lane prefix: {rel}")
                    continue
                if (
                    evidence_entry["old_sha256"] != old_sha
                    or evidence_entry["new_sha256"] != new_sha
                    or evidence_entry["old_bytes"] != old_bytes
                    or evidence_entry["new_bytes"] != new_bytes
                ):
                    bad.append(
                        f"transition disagrees with privacy evidence manifest for {rel}"
                    )
            else:
                if rel not in spec["authorized"]:
                    bad.append(
                        f"transition path is neither redacted evidence nor explicitly "
                        f"enumerated authorized path: {rel}"
                    )
                    continue
                seen_authorized.add(rel)
                authorized_map[rel] = entry
            transition_map[rel] = entry
        expected_authorized = set(spec["authorized"])
        if seen_authorized != expected_authorized:
            bad.append(
                f"{rel_manifest}: explicitly enumerated authorized path set mismatch "
                f"(got={sorted(seen_authorized)}, expected={sorted(expected_authorized)})"
            )
    if bad:
        fail(f"authorized transition validation failed: {bad[:5]}")
        return
    TRANSITION_BY_PATH = transition_map
    AUTHORIZED_TRANSITION_BY_PATH = authorized_map
    ok(
        f"authorized script/doc transitions pinned separately ({len(authorized_map)} "
        f"explicit paths, {len(transition_map) - len(authorized_map)} redacted evidence paths "
        f"cross-checked; no directory bypass; tamper rejected)"
    )


def verify_hash_manifest(manifest: Path, label: str) -> None:
    if not manifest.is_file():
        fail(f"missing {manifest.relative_to(ROOT)} for {label}")
        return
    entries = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            fail(f"malformed hash entry in {manifest.relative_to(ROOT)}: {line!r}")
            return
        entries.append((parts[0], parts[1].strip()))
    if not entries:
        fail(f"empty hash manifest {manifest.relative_to(ROOT)}")
        return
    bad = []
    redacted = 0
    authorized_transitions = 0
    historical_preserved = 0
    for expected, rel in entries:
        p = ROOT / rel
        if not p.is_file():
            bad.append(f"missing {rel}")
            continue
        actual = sha256_file(p)
        redaction = REDACTION_BY_PATH.get(rel)
        authorized_transition = AUTHORIZED_TRANSITION_BY_PATH.get(rel)
        if redaction is not None:
            if expected not in (redaction["old_sha256"], redaction["new_sha256"]):
                bad.append(f"unexpected historical hash claim for redacted {rel}")
            elif actual != redaction["new_sha256"]:
                bad.append(f"public hash tamper/mismatch for redacted {rel}")
            else:
                redacted += 1
                if expected == redaction["old_sha256"]:
                    historical_preserved += 1
        elif authorized_transition is not None:
            if expected not in (
                authorized_transition["old_sha256"],
                authorized_transition["new_sha256"],
            ):
                bad.append(f"unexpected historical hash claim for authorized transition {rel}")
            elif actual != authorized_transition["new_sha256"]:
                bad.append(f"authorized transition tamper/mismatch for {rel}")
            else:
                authorized_transitions += 1
                if expected == authorized_transition["old_sha256"]:
                    historical_preserved += 1
        elif actual != expected:
            bad.append(f"changed {rel}")
    if bad:
        fail(f"{label} preserved-hash mismatches: {bad[:3]}")
    else:
        ok(
            f"{label} preserved hashes verified ({len(entries)} files; "
            f"{redacted} redaction-pinned, {authorized_transitions} authorized-transition-pinned, "
            f"{historical_preserved} historical claims preserved)"
        )


def parse_sums(path: Path) -> dict[str, str]:
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2:
            entries[parts[1]] = parts[0]
    return entries


def check_markdown_links() -> None:
    link_re = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    docs = sorted((ARCH / "adr").glob("*.md")) + sorted(ARCH.glob("*.md"))
    found = 0
    for doc in docs:
        text = doc.read_text(encoding="utf-8")
        for match in link_re.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            found += 1
            resolved = (doc.parent / path_part).resolve()
            if not resolved.exists():
                fail(f"broken link in {doc.relative_to(ROOT)}: {target}")
    if found == 0:
        fail("no relative Markdown links found under architecture/")
    else:
        ok(f"relative Markdown links resolved ({found} links in {len(docs)} docs)")


def check_boot() -> None:
    boot_out = ROOT / "boot" / "out"
    sums_path = boot_out / "SHA256SUMS"
    expected_path = ROOT / "boot" / "expected-sha256sums"
    for path in (sums_path, expected_path):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
            return
    published = parse_sums(sums_path)
    expected = parse_sums(expected_path)
    expected_v2 = {
        "boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
        "kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
    }
    v2_manifest_pin = "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6"
    if sha256_file(expected_path) != v2_manifest_pin or sha256_file(sums_path) != v2_manifest_pin:
        fail("preserved v2 expected manifest/SHA256SUMS pin changed")
    if published != expected or published != expected_v2:
        fail("preserved v2 boot/out/SHA256SUMS does not match pinned archival artifacts")
    for name, digest in published.items():
        path = boot_out / name
        if not path.is_file():
            fail(f"missing preserved v2 archival artifact {path.relative_to(ROOT)}")
        elif sha256_file(path) != digest:
            fail(f"preserved v2 archival hash mismatch for {name}")
    if not FAILURES or all("boot" not in f for f in FAILURES):
        ok("preserved v2 archival artifacts match pinned boot/out/SHA256SUMS and expected-sha256sums")

    # Historical v1 preserved separately and never substituted.
    legacy = boot_out / "legacy-v1"
    legacy_sums_path = legacy / "SHA256SUMS"
    if not legacy_sums_path.is_file():
        fail("missing boot/out/legacy-v1/SHA256SUMS")
    else:
        legacy_sums = parse_sums(legacy_sums_path)
        for name, digest in legacy_sums.items():
            path = legacy / name
            if not path.is_file() or sha256_file(path) != digest:
                fail(f"legacy-v1 artifact missing/mismatched: {name}")
        if legacy_sums.get("boot-image.elf") == published.get("boot-image.elf"):
            fail("legacy-v1 artifact equals preserved v2 archival artifact")
        else:
            ok("legacy v1 artifacts preserved separately and hash-verified")

    image = boot_out / "boot-image.elf"
    payload = boot_out / "kernel-payload.elf"
    if image.is_file() and payload.is_file():
        data = image.read_bytes()
        pdata = payload.read_bytes()
        if len(data) < 64 or data[:4] != b"\x7fELF" or (data[4], data[5]) != (1, 1):
            fail("preserved v2 boot-image.elf is not ELF32 little-endian")
        else:
            e_type, e_machine = struct.unpack_from("<HH", data, 16)
            if (e_type, e_machine) != (2, 3):
                fail("preserved v2 boot-image.elf is not ET_EXEC i386")
            else:
                ok("preserved v2 boot-image.elf is ELF32 ET_EXEC i386")
        if len(pdata) < 64 or pdata[:4] != b"\x7fELF" or (pdata[4], pdata[5]) != (2, 1):
            fail("preserved v2 kernel-payload.elf is not ELF64 little-endian")
        else:
            ptype, pmachine = struct.unpack_from("<HH", pdata, 16)
            if (ptype, pmachine) != (2, 62):
                fail("preserved v2 kernel-payload.elf is not ET_EXEC x86-64")
            else:
                ok("preserved v2 kernel-payload.elf is ELF64 ET_EXEC x86-64")
        for name, blob in (("boot-image.elf", data), ("kernel-payload.elf", pdata)):
            if any(tok in blob.lower() for tok in (b"libc.so", b"ld-linux", b"glibc")):
                fail(f"preserved v2 {name} contains forbidden libc/loader strings")
        if b"\x0f\x05" in pdata or b"\x0f\x05" in data:
            fail("preserved v2 boot artifacts contain literal 0f 05 syscall opcode bytes")
        else:
            ok("preserved v2 boot artifacts contain zero literal 0f 05 syscall opcode bytes")
        # Check PT_DYNAMIC absence on image.
        phoff = struct.unpack_from("<I", data, 28)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 42)
        dynamic = False
        for i in range(phnum):
            off = phoff + i * phentsize
            if off + 4 <= len(data) and struct.unpack_from("<I", data, off)[0] == 2:
                dynamic = True
        if dynamic:
            fail("preserved v2 boot-image.elf has PT_DYNAMIC")
        else:
            ok("preserved v2 boot-image.elf has no PT_DYNAMIC segment")

    legacy_payload = legacy / "kernel-payload.elf"
    if legacy_payload.is_file():
        if b"\x0f\x05" not in legacy_payload.read_bytes():
            fail("historical legacy-v1 payload unexpectedly lacks historical Linux syscall/opcode tails")
        else:
            ok("legacy-v1 artifacts retain historical Linux syscall opcode tails (distinct from v2)")

    report_v1 = ROOT / "verification" / "boot" / "REPORT.md"
    static_v2 = ROOT / "verification" / "boot" / "V2-STATIC-REVIEW.md"
    heavy_rerun = ROOT / "verification" / "boot" / "V2-HEAVY-RERUN.md"
    heavy_verify = ROOT / "verification" / "boot" / "V2-HEAVY-VERIFY.md"
    followup = ROOT / "boot" / "V2-RUNTIME-FOLLOWUP.md"
    handoff = ROOT / "boot" / "MEMORY-HANDOFF.md"
    for path in (report_v1, static_v2, heavy_rerun, heavy_verify, followup, handoff):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
    for path, phrases, label in (
        (report_v1, ("What this milestone proves", "Does not prove"), "historical v1 boot REPORT"),
        (static_v2, ("Static pass proves", "Deferred runtime/heavy checks"), "v2 static review"),
        (
            heavy_rerun,
            (
                "heavy-job wrapper exited `0`",
                "53 pass / 0 fail",
                "no cold provisioning rebuild was performed",
                "validated warm patched toolchain",
                "runtime handoff magic",
                "runtime bitmap before/after probe",
                "overflow trap",
            ),
            "v2 heavy rerun",
        ),
        (heavy_verify, ("Harness issues", "No cold rebuild/provisioning"), "prior v2 heavy verification"),
        (followup, ("Remaining hardening/runtime issues",), "v2 runtime follow-up"),
    ):
        if path.is_file():
            text = " ".join(path.read_text(encoding="utf-8").lower().split())
            for phrase in phrases:
                if " ".join(phrase.lower().split()) not in text:
                    fail(f"{label} missing anchor: {phrase}")
    for name in ("v2-test-run.txt", "v2-static-hardening.txt", "v2-provenance.txt", "v2-artifacts.txt", "v2-qemu-manual.txt"):
        if not (ROOT / "boot" / "evidence" / name).is_file():
            fail(f"missing boot/evidence/{name}")
    for name in ("v2-static-structure.log", "v2-disassembly.log", "v2-readelf-strings.log", "v2-static-provenance.log", "v2-syscall-and-legacy.log"):
        if not (ROOT / "verification" / "boot" / "v2-evidence" / name).is_file():
            fail(f"missing verification/boot/v2-evidence/{name}")
    heavy_dir = ROOT / "verification" / "boot" / "v2-heavy-rerun-evidence"
    for name in (
        "job.log",
        "boot-test.log",
        "artifact-compare.log",
        "input-compare.log",
        "input-drift.diff",
        "warm-drift.diff",
        "warm-before.log",
        "warm-after.log",
        "gdb-positive.log",
        "gdb-overflow.log",
        "inputs-before.sha256",
        "inputs-after.sha256",
    ):
        if not (heavy_dir / name).is_file():
            fail(f"missing verification/boot/v2-heavy-rerun-evidence/{name}")
    if (heavy_dir / "boot-test.log").is_file() and "boot/test: 53 passed, 0 failed" not in (heavy_dir / "boot-test.log").read_text(encoding="utf-8"):
        fail("v2 heavy rerun boot-test.log lacks 53 passed, 0 failed")
    for drift in ("input-drift.diff", "warm-drift.diff"):
        p = heavy_dir / drift
        if p.is_file() and p.stat().st_size != 0:
            fail(f"v2 heavy rerun {drift} is non-empty")
    ok("v2 static review, independent warm rerun (cold provisioning pending), runtime-followup, handoff, and preserved historical v1/prior-heavy evidence present")

    # Preserved v2 source snapshot (archival reproduction input, distinct from v3 source).
    v2_source = ROOT / "boot" / "evidence" / "v2-source"
    v2_source_sums = v2_source / "SHA256SUMS"
    v2_source_pin = "bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e"
    if not v2_source_sums.is_file():
        fail("missing boot/evidence/v2-source/SHA256SUMS")
    elif sha256_file(v2_source_sums) != v2_source_pin:
        fail("preserved v2 source snapshot manifest pin changed/tampered")
    else:
        source_entries = parse_sums(v2_source_sums)
        required_source = {
            "boot/kernel/main.blood",
            "boot/kernel/memory.blood",
            "boot/test.sh",
            "boot/expected-sha256sums",
            "toolchain/boot_emit/main.blood",
            "toolchain/scripts/provision_patched_toolchain.sh",
            "toolchain/patches/blood-freestanding.patch",
        }
        if not required_source.issubset(source_entries):
            fail(f"preserved v2 source snapshot missing required entries: {sorted(required_source - set(source_entries))}")
        bad_src = []
        for rel, digest in source_entries.items():
            p = v2_source / rel
            if not rel or rel.startswith("/") or ".." in Path(rel).parts or not p.is_file() or sha256_file(p) != digest:
                bad_src.append(rel)
        if bad_src:
            fail(f"preserved v2 source snapshot hashes mismatch/tamper: {bad_src[:3]}")
        else:
            ok(f"preserved v2 archival source snapshot hashes verified ({len(source_entries)} files)")

    # Current local v3 candidate: separate pins/paths from preserved v2 archive.
    v3_out = boot_out / "v3"
    v3_expected_path = ROOT / "boot" / "expected-sha256sums.v3"
    v3_sums_path = v3_out / "SHA256SUMS"
    v3_manifest_pin = "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790"
    expected_v3 = {
        "boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
        "kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    }
    for path in (v3_expected_path, v3_sums_path):
        if not path.is_file():
            fail(f"missing v3 candidate pin artifact {path.relative_to(ROOT)}")
        elif sha256_file(path) != v3_manifest_pin:
            fail(f"v3 candidate manifest pin changed/tampered: {path.relative_to(ROOT)}")
    if v3_expected_path.is_file() and v3_sums_path.is_file():
        v3_published = parse_sums(v3_sums_path)
        v3_expected = parse_sums(v3_expected_path)
        if v3_published != v3_expected or v3_published != expected_v3:
            fail("v3 candidate boot/out/v3/SHA256SUMS does not match expected-sha256sums.v3 pins")
        for name, digest in expected_v3.items():
            path = v3_out / name
            if not path.is_file():
                fail(f"missing v3 candidate artifact boot/out/v3/{name}")
            elif sha256_file(path) != digest:
                fail(f"v3 candidate artifact hash mismatch: {name}")
        if v3_published.get("boot-image.elf") == published.get("boot-image.elf"):
            fail("v3 candidate artifact equals preserved v2 archival artifact")
        else:
            ok("v3 candidate artifacts match expected-sha256sums.v3, separate from preserved v2 archive")
        v3_image = v3_out / "boot-image.elf"
        v3_payload = v3_out / "kernel-payload.elf"
        if v3_image.is_file() and v3_payload.is_file():
            data = v3_image.read_bytes()
            pdata = v3_payload.read_bytes()
            if len(data) < 64 or data[:4] != b"\x7fELF" or (data[4], data[5]) != (1, 1):
                fail("v3 boot-image.elf is not ELF32 little-endian")
            else:
                e_type, e_machine = struct.unpack_from("<HH", data, 16)
                if (e_type, e_machine) != (2, 3):
                    fail("v3 boot-image.elf is not ET_EXEC i386")
                else:
                    ok("v3 candidate boot-image.elf is ELF32 ET_EXEC i386")
            if len(pdata) < 64 or pdata[:4] != b"\x7fELF" or (pdata[4], pdata[5]) != (2, 1):
                fail("v3 kernel-payload.elf is not ELF64 little-endian")
            else:
                ptype, pmachine = struct.unpack_from("<HH", pdata, 16)
                if (ptype, pmachine) != (2, 62):
                    fail("v3 kernel-payload.elf is not ET_EXEC x86-64")
                else:
                    ok("v3 candidate kernel-payload.elf is ELF64 ET_EXEC x86-64")
            for name, blob in (("boot-image.elf", data), ("kernel-payload.elf", pdata)):
                if any(tok in blob.lower() for tok in (b"libc.so", b"ld-linux", b"glibc")):
                    fail(f"v3 candidate {name} contains forbidden libc/loader strings")
            if b"\x0f\x05" in pdata or b"\x0f\x05" in data:
                fail("v3 candidate artifacts contain literal 0f 05 syscall opcode bytes")
            else:
                ok("v3 candidate artifacts contain zero literal 0f 05 syscall opcode bytes")
            phoff = struct.unpack_from("<I", data, 28)[0]
            phentsize, phnum = struct.unpack_from("<HH", data, 42)
            dynamic = any(
                phoff + i * phentsize + 4 <= len(data)
                and struct.unpack_from("<I", data, phoff + i * phentsize)[0] == 2
                for i in range(phnum)
            )
            if dynamic:
                fail("v3 boot-image.elf has PT_DYNAMIC")
            else:
                ok("v3 candidate boot-image.elf has no PT_DYNAMIC segment")

    # Handoff, W^X spec, self-run own-check labels, and static-review-only correction record.
    v3_handoff = ROOT / "boot" / "V3-INTEGRATION-HANDOFF.md"
    v3_summary = ROOT / "boot" / "evidence" / "v3-acceptance" / "SUMMARY.md"
    v3_review = ROOT / "verification" / "boot" / "v3" / "REPORT.md"
    v3_wx_spec = ROOT / "boot" / "hardening-specs" / "01-full-wx-page-permissions.md"
    for path, phrases, label in (
        (
            v3_handoff,
            (
                "Preserved v2 (evaluation paths unchanged)",
                "Integrated v3 candidate paths/pins",
                "Static correction pass after independent v3 review",
                "heavy rerun remains deferred",
                "independent v3 review remains pending",
            ),
            "v3 integration handoff",
        ),
        (
            v3_wx_spec,
            ("Full W^X page permissions", "effective RW", "RW+NX", "IDT page is R+NX", "no-W+X invariant"),
            "v3 W^X hardening spec",
        ),
        (
            v3_summary,
            ("not an independent review", "87 PASS / 0 FAIL", "53 PASS / 0 FAIL", "offline synthetic early-map"),
            "v3 self-run acceptance summary",
        ),
        (
            v3_review,
            (
                "95 PASS / 0 FAIL",
                "no effective W+X anywhere",
                "Gated runtime result (sole heavy slot, isolated copy, warm toolchain)",
                "88 PASS / 0 FAIL",
                "81/81 PASS",
                "no cold provisioning",
                "offline early-map reference model 15/15 pass",
                "offline model only, not a booted early-map guest harness",
                "Remaining actionable correction",
            ),
            "v3 independent static+warm review",
        ),
    ):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
        else:
            text = " ".join(path.read_text(encoding="utf-8").lower().split())
            for phrase in phrases:
                if " ".join(phrase.lower().split()) not in text:
                    fail(f"{label} missing anchor: {phrase}")
    correction_pins = {
        "boot/test.sh": "70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e",
        "boot/tests/hardening/qemu_status.py": "89a082187721598602eebae3b87a85a68716d71d2858078bd364051644bdb5a5",
        "boot/tests/hardening/qemu_status_regression.py": "5cf33f0afaee0534c8a0273ffca4f289a21e201a769ab61419652e202dd0926a",
        "boot/tests/hardening/check_emitted_wx.py": "ce382c6a3ec546bdab01b8bb26444b463779d7b9ab3705ff8ba0586d02438ac0",
        "boot/hardening-specs/01-full-wx-page-permissions.md": "a03d9d2f71f28d862b3b2e99a0a3524ad93ccf8c2d64602591bc575afe7d2eab",
        "boot/evidence/v3-acceptance/SUMMARY.md": "4499245a29347e2ee6169a8b09f446d1fb69ddb9e89ba6b5c932d9a15fff26f2",
    }
    for rel, pin in correction_pins.items():
        p = ROOT / rel
        if not p.is_file() or sha256_file(p) != pin:
            fail(f"v3 static correction pin mismatch/tamper: {rel}")
    v3_evidence = ROOT / "verification" / "boot" / "v3" / "evidence"
    v3_static_log = v3_evidence / "static-checks.log"
    v3_runtime_log = v3_evidence / "gated-runtime.log"
    for path, phrases, label in (
        (
            v3_static_log,
            ("independent_v3_static: 0 failure(s)", "early_map_fixture_tests_ok: 15 cases"),
            "v3 independent static evidence log",
        ),
        (
            v3_runtime_log,
            (
                "boot/test: 88 passed, 0 failed",
                "independent_v3_runtime: 81/81 checks passed; failures=0",
                "early-map offline synthetic reference cases",
            ),
            "v3 independent gated warm runtime evidence log",
        ),
    ):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
        else:
            text = " ".join(path.read_text(encoding="utf-8").lower().split())
            for phrase in phrases:
                if " ".join(phrase.lower().split()) not in text:
                    fail(f"{label} missing anchor: {phrase}")
    ok(
        "v3 independent static/warm report and evidence logs verified; warm toolchain only, "
        "no cold provisioning, offline 15/15 early-map model distinct from booted guest harness"
    )
    boot_test_text = (ROOT / "boot" / "test.sh").read_text(encoding="utf-8") if (ROOT / "boot" / "test.sh").is_file() else ""
    for marker in ('OUT="$ROOT/boot/out/v3"', 'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums.v3"', "v2 artifacts/pins/evidence remain preserved unchanged"):
        if marker not in boot_test_text:
            fail(f"boot/test.sh missing v2/v3 version-separation marker: {marker}")
    if not FAILURES or all("v3" not in f for f in FAILURES):
        ok("v3 handoff, W^X spec, self-run own-check labels, static-review corrections, and v2/v3 separation verified")

    mem_a = ROOT / "components" / "memory" / "memory.blood"
    mem_b = ROOT / "boot" / "kernel" / "memory.blood"
    if not mem_a.is_file() or not mem_b.is_file():
        fail("missing memory source or boot mirror")
    elif sha256_file(mem_a) != sha256_file(mem_b):
        fail("boot/kernel/memory.blood is not byte-identical to components/memory/memory.blood")
    else:
        ok("boot memory mirror is byte-identical to pinned components/memory source")


def check_build_lock_outputs(label: str, dist_dir: Path, outputs: dict, verify_hashes: bool = True) -> None:
    if verify_hashes and LIGHTWEIGHT:
        defer(f"{label} build-lock output hash sweep")
        verify_hashes = False
    bad = []
    for name, entry in outputs.items():
        path = dist_dir / entry["path"]
        if not path.is_file():
            bad.append(f"{name}: missing {path.relative_to(ROOT)}")
            continue
        if verify_hashes:
            if sha256_file(path) != entry.get("sha256"):
                bad.append(f"{name}: sha mismatch")
            if "bytes" in entry and path.stat().st_size != entry["bytes"]:
                bad.append(f"{name}: size mismatch")
    if bad:
        fail(f"{label} build.lock output file/hash issues: {bad[:3]}")
    elif verify_hashes:
        ok(f"{label} build.lock outputs match recorded hashes/sizes ({len(outputs)} outputs)")
    else:
        ok(f"{label} build.lock output files present ({len(outputs)} outputs; hashes deferred in lightweight mode)")


def check_inventory() -> None:
    inv = ROOT / "inventory"
    dist = inv / "dist"
    lock_path = inv / "sources.lock.json"
    summary_path = dist / "summary.json"
    coverage_path = dist / "coverage.json"
    historical_report = ROOT / "verification" / "inventory" / "REPORT.md"
    historical_log = ROOT / "verification" / "inventory" / "test-run.log"
    recheck_path = ROOT / "verification" / "inventory" / "RECHECK.md"
    for path in (lock_path, summary_path, coverage_path, historical_report, historical_log, recheck_path):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
            return
    summary = read_json(summary_path)
    coverage = read_json(coverage_path)
    build_lock = read_json(dist / "build.lock.json")
    actual_lock_hash = sha256_file(lock_path)
    expected = summary.get("input_lock", {}).get("sha256")
    build_lock_input = build_lock.get("input_lock_sha256")
    if actual_lock_hash != expected or actual_lock_hash != build_lock_input:
        fail("inventory sources.lock.json hash mismatch")
    else:
        ok("inventory sources.lock.json hash matches summary.input_lock and build.lock")
    check_build_lock_outputs("inventory", dist, build_lock.get("outputs", {}), verify_hashes=not LIGHTWEIGHT)
    hist_text = historical_report.read_text(encoding="utf-8")
    for phrase in ("Concrete defects", "self-loop", "Snap manifest", "trust anchor"):
        if phrase.lower() not in hist_text.lower():
            fail(f"historical verification/inventory/REPORT.md missing anchor: {phrase}")
    recheck_text = recheck_path.read_text(encoding="utf-8").lower()
    if not all(p in recheck_text for p in ("all seven prior findings", "closed", "trust-anchor caveat")):
        fail("verification/inventory/RECHECK.md missing closure/residual statements")
    else:
        ok("historical inventory REPORT preserved; current RECHECK present")
    for name in ("recheck-fetch.log", "recheck-test-run.log", "recheck-independent.json", "recheck-coordination-validate.log", "recheck-architecture.log", "recheck-compatibility.log"):
        if not (ROOT / "verification" / "inventory" / name).is_file():
            fail(f"missing verification/inventory/{name}")
    ok("inventory recheck evidence artifacts present")

    gaps = coverage.get("gaps", [])
    gap_ids = {g.get("id") for g in gaps}
    required_gap_ids = {"G-LICENSE-01", "G-INTERFACE-01", "G-FUNCTIONALITY-01", "G-TRUST-01", "G-BUILDGRAPH-01", "G-DATA-01"}
    if not gaps or not required_gap_ids.issubset(gap_ids):
        fail(f"inventory coverage.json missing expected gap IDs: {sorted(required_gap_ids - gap_ids)}")
    else:
        ok("inventory coverage gaps present inclusive of required baseline/trust/build/data IDs")
    trust = next((g for g in gaps if g.get("id") == "G-TRUST-01"), {})
    trust_obs = trust.get("observed", {}) if isinstance(trust, dict) else {}
    if trust_obs.get("external_trust_source_verified_in_suite") is not False or trust_obs.get("manifests_individually_signed") is not False:
        fail("G-TRUST-01 residual default-flow trust/manifest flags changed unexpectedly")
    else:
        ok("G-TRUST-01 residual default-flow trust-anchor caveat remains explicit")
    ext_script = inv / "scripts" / "verify_external_trust.py"
    ext_manifest = inv / "trust" / "external-anchor.json"
    if not ext_script.is_file() or not ext_manifest.is_file():
        fail("missing explicit offline trust-anchor verifier/manifest")
    else:
        try:
            manifest = read_json(ext_manifest)
        except json.JSONDecodeError as exc:
            fail(f"invalid external-anchor manifest JSON: {exc}")
            manifest = {}
        if manifest.get("type") != "external_trust_anchor_provenance":
            fail("external-anchor manifest unexpected type")
        elif manifest.get("provisioning", {}).get("package") != "ubuntu-keyring" or not manifest.get("remaining_limits"):
            fail("external-anchor manifest lacks ubuntu-keyring provenance/remaining limits")
        elif "external_trust_anchor_provenance" not in ext_script.read_text(encoding="utf-8"):
            fail("verify_external_trust.py lacks external-anchor provenance schema reference")
        else:
            ok("explicit offline external-anchor verifier/manifest present with host-provenance limits")

    if LIGHTWEIGHT:
        defer("inventory full graph/relation/edition corpus scans")
        return

    counts = summary.get("counts", {})
    dep_count = dep_self = dep_bad_kind = 0
    positive_kinds = {"depends", "pre-depends", "recommends", "suggests", "enhances"}
    positive_groups = {"hard_dependency", "optional_dependency"}
    with gzip.open(dist / "dependency_edges.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            dep_count += 1
            if rec.get("from") == rec.get("to"):
                dep_self += 1
            if rec.get("kind") not in positive_kinds or rec.get("group") not in positive_groups:
                dep_bad_kind += 1
    if dep_self or dep_bad_kind or dep_count != counts.get("dependency_edges_positive"):
        fail("dependency_edges structural invariant mismatch")
    else:
        ok("dependency_edges zero self-loops, positive groups/kinds, count matches summary")
    rel_count = rel_self = rel_conflict = 0
    with gzip.open(dist / "relation_edges.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            rel_count += 1
            if rec.get("from") == rec.get("to"):
                rel_self += 1
            if rec.get("group") == "conflict_or_replacement":
                rel_conflict += 1
    if rel_self or rel_count != counts.get("actionable_relation_edges_total") or rel_conflict != counts.get("conflict_or_replacement_edges"):
        fail("relation_edges structural invariant mismatch")
    else:
        ok("relation_edges zero self-loops, conflict/replacement separated, count matches summary")
    with gzip.open(dist / "relation_matches.jsonl.gz", "rt", encoding="utf-8") as f:
        matches_count = sum(1 for _ in f)
    if matches_count != counts.get("relation_clauses"):
        fail("relation_matches count mismatch")
    else:
        ok("relation_matches preserves declared relation clauses")
    for fn, expected_key, predicate in (
        ("unresolved_relations.jsonl.gz", "active_unmatched_positive_relation_clauses",
         lambda r: (r.get("active_alternatives") or 0) > 0 and r.get("group") in positive_groups),
        ("inactive_relations.jsonl.gz", "inactive_out_of_scope_relation_clauses",
         lambda r: r.get("active_alternatives") == 0),
    ):
        n = bad = 0
        with gzip.open(dist / fn, "rt", encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line)
                n += 1
                if not predicate(rec):
                    bad += 1
        if bad or n != counts.get(expected_key):
            fail(f"{fn} structural count/classification mismatch")
        else:
            ok(f"{fn} active/inactive classification and summary count verified")
    snap_n = deb_n = bad_edition = 0
    with gzip.open(dist / "edition_manifests.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            is_snap = rec.get("entry_type") == "snap" or rec.get("snap_name") is not None
            if is_snap:
                snap_n += 1
                if not (rec.get("channel") is not None and rec.get("revision") is not None and rec.get("version") is None):
                    bad_edition += 1
            else:
                deb_n += 1
                if not (rec.get("version") is not None and rec.get("channel") is None and rec.get("revision") is None):
                    bad_edition += 1
    if bad_edition or snap_n == 0 or deb_n == 0:
        fail("edition_manifests snap/deb field layout mismatch")
    else:
        ok("edition_manifests preserve snap channel/revision and deb version fields")
    if not isinstance(summary.get("field_presence_unique_package_versions"), dict) or "unique" not in str(coverage.get("interfaces", {}).get("field_count_unit", "")).lower():
        fail("summary/coverage unique-field maps/unit mismatch")
    else:
        ok("summary/coverage unique-package field counts/unit present")


def _resolve_input(base: Path, p: str) -> Path:
    cand = base / p
    return cand if cand.exists() else ROOT / p


def _payload_locks():
    out = []
    for label, base in (
        ("compatibility baseline", ROOT / "compatibility"),
        ("compatibility service-providers", ROOT / "compatibility" / "service-providers"),
    ):
        lock = base / "debs.lock.json"
        if not lock.is_file():
            out.append((label, base, None))
        else:
            try:
                out.append((label, base, read_json(lock)))
            except json.JSONDecodeError:
                out.append((label, base, None))
    return out


def payload_availability():
    details = []
    for label, base, lock in _payload_locks():
        if lock is None:
            details.append((label, base, None, [], []))
            continue
        pkgs = lock.get("packages", [])
        missing = []
        for p in pkgs:
            deb = base / p.get("deb_path", "")
            if not deb.is_file():
                missing.append(p.get("inventory_id", p.get("deb_path", "?")))
        details.append((label, base, lock, pkgs, missing))
    return details


def check_compatibility() -> None:
    comp = ROOT / "compatibility"
    base_selection_path = comp / "selection.json"
    base_lock_path = comp / "debs.lock.json"
    base_build_path = comp / "dist" / "build.lock.json"
    base_cov_path = comp / "dist" / "coverage.json"
    prov = comp / "service-providers"
    prov_selection_path = prov / "selection.json"
    prov_lock_path = prov / "debs.lock.json"
    prov_build_path = prov / "dist" / "build.lock.json"
    prov_cov_path = prov / "dist" / "coverage.json"
    inventory_path = ROOT / "inventory" / "dist" / "inventory.jsonl.gz"
    for path in (base_selection_path, base_lock_path, base_build_path, base_cov_path, inventory_path,
                 prov_selection_path, prov_lock_path, prov_build_path, prov_cov_path):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
            return

    # Baseline static slice locks.
    selection = read_json(base_selection_path)
    if selection.get("schema") != 1 or selection.get("type") != "compatibility_selection":
        fail("unexpected baseline compatibility selection schema/type")
        return
    base_ids = set()
    for entry in selection.get("packages", []):
        iid = entry.get("inventory_id")
        if not iid or iid in base_ids or iid.split("|", 1)[0] != entry.get("package"):
            fail(f"invalid/duplicate baseline selection entry: {entry!r}")
            return
        base_ids.add(iid)
    debs_lock = read_json(base_lock_path)
    lock_packages = debs_lock.get("packages", [])
    lock_ids = {p.get("inventory_id") for p in lock_packages}
    if debs_lock.get("package_count") != len(lock_packages) or lock_ids != base_ids:
        fail("baseline compatibility debs.lock package set does not match selection.json")
    else:
        ok(f"baseline compatibility debs.lock package IDs match selection.json ({len(base_ids)} packages)")

    # Provider static slice locks.
    prov_selection = read_json(prov_selection_path)
    prov_ids = {e.get("inventory_id") for e in prov_selection.get("packages", [])}
    prov_lock = read_json(prov_lock_path)
    prov_packages = prov_lock.get("packages", [])
    prov_lock_ids = {p.get("inventory_id") for p in prov_packages}
    if prov_lock.get("package_count") != len(prov_packages) or prov_lock_ids != prov_ids or base_ids & prov_ids:
        fail("service-provider debs.lock package set invalid/disjointness mismatch")
    else:
        ok(f"service-provider debs.lock package IDs match selection.json ({len(prov_ids)} packages, disjoint)")

    # Lock input metadata hashes (skip huge inventory-index hashing in lightweight mode).
    for label, base, lock, inputs in (
        ("baseline", comp, debs_lock, (
            ("inventory_sources_lock", "inventory/sources.lock.json"),
            ("selection", "selection.json"),
            ("inventory_index", "inventory/dist/inventory.jsonl.gz"),
        )),
        ("service-provider", prov, prov_lock, (
            ("inventory_sources_lock", "inventory/sources.lock.json"),
            ("selection", "selection.json"),
            ("inventory_index", "inventory/dist/inventory.jsonl.gz"),
        )),
    ):
        for key, rel in inputs:
            inp = lock.get("inputs", {}).get(key, {})
            path = _resolve_input(base, rel)
            if not path.is_file():
                fail(f"{label} debs.lock input missing: {key}")
                continue
            if LIGHTWEIGHT and path == inventory_path:
                defer(f"{label} debs.lock inventory-index hash check")
                continue
            if sha256_file(path) != inp.get("sha256"):
                fail(f"{label} debs.lock input hash mismatch: {key}")
    ok("compatibility/service-provider lock input metadata hashes verified (lightweight defers inventory-index hash)")

    # Build lock metadata/output structure.
    build_lock = read_json(base_build_path)
    prov_build = read_json(prov_build_path)
    if build_lock.get("package_code_executed") is not False or prov_build.get("package_code_executed") is not False:
        fail("compatibility build.lock package_code_executed is not false")
    base_inputs = (
        ("criteria_sha256", comp / "criteria" / "behavior.json"),
        ("debs_lock_sha256", base_lock_path),
        ("inventory_index_sha256", inventory_path),
        ("inventory_sources_lock_sha256", ROOT / "inventory" / "sources.lock.json"),
        ("selection_sha256", base_selection_path),
    )
    for key, path in base_inputs:
        if not path.is_file():
            fail(f"baseline build.lock input missing: {key}")
        elif LIGHTWEIGHT and path == inventory_path:
            defer("baseline compatibility build.lock inventory-index hash check")
        elif sha256_file(path) != build_lock.get("inputs", {}).get(key):
            fail(f"baseline compatibility build.lock input mismatch: {key}")
    prov_inputs = (
        ("baseline_build_lock_sha256", base_build_path),
        ("baseline_debs_lock_sha256", base_lock_path),
        ("baseline_files_sha256", comp / "dist" / "files.jsonl.gz"),
        ("baseline_inventory_index_sha256", inventory_path),
        ("baseline_inventory_sources_lock_sha256", ROOT / "inventory" / "sources.lock.json"),
        ("baseline_selection_sha256", base_selection_path),
        ("baseline_services_sha256", comp / "dist" / "services.jsonl.gz"),
        ("baseline_summary_sha256", comp / "dist" / "summary.json"),
        ("inventory_index_sha256", inventory_path),
        ("inventory_sources_lock_sha256", ROOT / "inventory" / "sources.lock.json"),
        ("provider_debs_lock_sha256", prov_lock_path),
        ("provider_selection_sha256", prov_selection_path),
        ("provider_targets_sha256", prov / "targets.json"),
    )
    for key, path in prov_inputs:
        if not path.is_file():
            fail(f"service-provider build.lock input missing: {key}")
        elif LIGHTWEIGHT and path == inventory_path:
            defer("service-provider build.lock inventory-index hash check")
        elif sha256_file(path) != prov_build.get("inputs", {}).get(key):
            fail(f"service-provider build.lock input mismatch: {key}")
    check_build_lock_outputs("compatibility baseline", comp / "dist", build_lock.get("outputs", {}))
    check_build_lock_outputs("compatibility service-providers", prov / "dist", prov_build.get("outputs", {}))

    # Coverage invariants.
    coverage = read_json(base_cov_path)
    gap_ids = {g.get("id") for g in coverage.get("gaps", [])}
    required = {"C-GAP-SCOPE-01", "C-GAP-ABI-01", "C-GAP-SERVICES-01", "C-GAP-AUTH-01", "C-GAP-TOOLING-01"}
    metrics = coverage.get("metrics", {})
    if not required.issubset(gap_ids) or coverage.get("package_code_executed") is not False or metrics.get("abi_verdicts_computed") is not False or metrics.get("behavioral_tests_executed") is not False:
        fail("baseline compatibility coverage static-only/no-code-execution/ABI/behavior flags mismatch")
    else:
        ok("baseline compatibility coverage keeps static-only/no-code-execution/no-ABI-verdict/no-behavioral-run limits explicit")
    prov_cov = read_json(prov_cov_path)
    prov_gaps = {g.get("id") for g in prov_cov.get("gaps", [])}
    required_prov = {"E-GAP-CONTENTS-01", "E-GAP-ABSENCE-01", "E-GAP-PROVIDER-CLOSURE-01", "E-GAP-BEHAVIOR-01", "E-GAP-LICENSE-01"}
    if not required_prov.issubset(prov_gaps) or prov_cov.get("package_code_executed") is not False or prov_cov.get("metrics", {}).get("behavioral_tests_executed") is not False:
        fail("service-provider coverage static-only/no-code-execution/no-behavior flags mismatch")
    else:
        ok("service-provider coverage keeps static-only/no-code-execution/no-behavior limits explicit")

    # Status/preservation/evidence reports.
    recheck = ROOT / "verification" / "compatibility" / "RECHECK.md"
    service_report = ROOT / "verification" / "compatibility" / "SERVICE-PROVIDERS.md"
    report = ROOT / "verification" / "compatibility" / "REPORT.md"
    for path in (report, recheck, service_report):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
    if recheck.is_file():
        t = recheck.read_text(encoding="utf-8").lower()
        if "all seven findings" not in t or "static-only" not in t:
            fail("compatibility RECHECK.md missing closure/static-only anchors")
    if service_report.is_file():
        t = service_report.read_text(encoding="utf-8").lower()
        if "service-provider" not in t or "exec" not in t:
            fail("compatibility SERVICE-PROVIDERS.md missing provider evidence anchors")
    verify_hash_manifest(ROOT / "verification" / "compatibility" / "recheck-evidence" / "historical-hashes.sha256", "compatibility historical evidence")
    verify_hash_manifest(ROOT / "verification" / "compatibility" / "service-providers-evidence" / "prior-verification-hashes.sha256", "compatibility service-provider prior evidence")

    # Selection ID resolution requires full inventory index scan (deferred lightweight).
    if LIGHTWEIGHT:
        defer("compatibility/service-provider selection ID resolution against inventory.jsonl.gz")
    else:
        found = set()
        with gzip.open(inventory_path, "rt", encoding="utf-8") as f:
            for line in f:
                if "|" not in line:
                    continue
                rec = json.loads(line)
                if rec.get("id") in base_ids | prov_ids:
                    found.add(rec["id"])
                    if len(found) == len(base_ids | prov_ids):
                        break
        missing = sorted((base_ids | prov_ids) - found)
        if missing:
            fail(f"selection IDs missing from inventory: {missing[:3]}")
        else:
            ok(f"compatibility/service-provider selection IDs resolve in pinned inventory ({len(base_ids | prov_ids)})")

    # Payload checks by mode.
    availability = payload_availability()
    if ACTIVE_MODE == "public-metadata-only":
        for label, base, lock, pkgs, missing in availability:
            if lock is None:
                block(f"{label}: pinned .deb payloads and lock metadata unavailable (lock missing)")
            else:
                block(f"{label}: {len(pkgs)} pinned .deb byte-size/SHA-256 checks skipped in public metadata-only mode ({len(missing)} missing locally)")
        return
    # Hydrated mode: strict payload size/hash validation.
    bad_payloads = []
    total = 0
    for label, base, lock, pkgs, missing in availability:
        if lock is None:
            fail(f"{label} payload lock unavailable in hydrated mode")
            continue
        for p in pkgs:
            total += 1
            deb = base / p.get("deb_path", "")
            if not deb.is_file():
                bad_payloads.append(f"{label}: missing {p.get('deb_path')}")
            elif deb.stat().st_size != p.get("inventory_size_bytes") or sha256_file(deb) != p.get("inventory_sha256"):
                bad_payloads.append(f"{label}: hash/size mismatch {p.get('deb_path')}")
    if bad_payloads:
        fail(f"hydrated payload validation failed ({len(bad_payloads)} issues): {bad_payloads[:3]}")
    else:
        ok(f"hydrated payload validation passed ({total} pinned baseline/provider .deb files verified)")


def check_verification_reports() -> None:
    # Memory: preserve historical REPORT/evidence, verify updated storage/v2 fixtures recheck.
    mem = ROOT / "verification" / "memory"
    mem_report = mem / "REPORT.md"
    if not mem_report.is_file():
        fail("missing verification/memory/REPORT.md")
    else:
        text = mem_report.read_text(encoding="utf-8").lower()
        if "handoff" not in text or "booted-guest" not in text or "not established" not in text:
            fail("historical verification/memory/REPORT.md missing scope anchors")
        for name in ("summary.txt", "handoff-check.log", "stack-probe.log", "oracle-model-check.log", "inputs-unchanged.log"):
            if not (mem / "evidence" / name).is_file():
                fail(f"missing verification/memory/evidence/{name}")
    for name in ("RECHECK.md", "RECHECK-UPDATE.md", "recheck/evidence-v2/summary.txt", "recheck/evidence-v2/fixture-layout-summary.log", "recheck/evidence-v2/original-preserved.log"):
        if not (mem / name).is_file():
            fail(f"missing verification/memory/{name}")
    for path, phrase in ((mem / "RECHECK.md", "storage"), (mem / "RECHECK-UPDATE.md", "corrected StorageOverflow")):
        if path.is_file() and phrase.lower() not in path.read_text(encoding="utf-8").lower():
            fail(f"{path.relative_to(ROOT)} missing expected anchor: {phrase}")
    ok("memory verification REPORT/RECHECK/RECHECK-UPDATE + v2 fixture/storage evidence present")

    # Recovery historical chain. Privacy-redacted public logs are pinned to the
    # manifest's public new_sha256 while their historical old_sha256 claims stay preserved.
    rec = ROOT / "verification" / "recovery"
    historical = {
        rec / "REPORT.md": "6aef439036f695407ab7d769ff2b09c93632a215248b19791cd97f8232b634ba",
        rec / "RECHECK.md": "95c86eb3fad80eb20cf93e17dfbdd6e41293968e30aa5b5132b7049c7d221788",
        rec / "evidence" / "test-run.log": "f14df15f58375aeac4f275cc5ac6b1c2b53e5d810d1606285e3d9d08b9861ca1",
        rec / "evidence" / "recheck-test-run.log": "0a42331616b6e02737605f9fb6aaa5fb3ff6a98ab116de514e3480d3402c0c5e",
        rec / "evidence" / "d2-recheck-test-run.log": "693d1953279b2016fa35086526802e58cb1b395d19f35a22a74f9d0ef5bf79dd",
        rec / "probes" / "check_replay_ambiguous_conformance.blood": "e2653b7ddae5a4249dc9cbfaa623d274cb8a605dfcd3a6e45fd7118d4349d6da",
        rec / "probes" / "explicit_recovery_conformance.blood": "ba8502e4b9e36641f94805be9144e42eba039442e514d6a2af810e509deb37a5",
    }
    for path, historical_expected in historical.items():
        rel = path.relative_to(ROOT).as_posix()
        redaction = REDACTION_BY_PATH.get(rel)
        if redaction is not None:
            if redaction["old_sha256"] != historical_expected:
                fail(f"historical recovery hash claim mismatch with redaction manifest: {rel}")
            expected = redaction["new_sha256"]
        else:
            expected = historical_expected
        if not path.is_file():
            fail(f"missing historical recovery artifact {rel}")
        elif sha256_file(path) != expected:
            fail(f"historical recovery artifact changed/tampered: {rel}")
    d2_recheck = rec / "D2-RECHECK.md"
    if not d2_recheck.is_file():
        fail("missing verification/recovery/D2-RECHECK.md")
    else:
        text = d2_recheck.read_text(encoding="utf-8").lower()
        if "d2 is fixed and closed" not in text or "unchanged" not in text:
            fail("recovery D2-RECHECK missing model-scope/unchanged-probe anchors")
        for name in ("REPORT.md", "RECHECK.md", "D2-RECHECK.md", "evidence/test-run.log", "evidence/recheck-test-run.log", "evidence/d2-recheck-test-run.log", "probes/check_replay_ambiguous_conformance.blood", "probes/explicit_recovery_conformance.blood", "tests/adversarial_tests.blood"):
            if not (rec / name).is_file():
                fail(f"missing verification/recovery/{name}")
        ok("recovery historical artifacts preserved/public-redaction hashes pinned; D2-RECHECK present")

    # Sessions historical chain + current recheck.
    sess = ROOT / "verification" / "sessions"
    sess_report = sess / "REPORT.md"
    if not sess_report.is_file():
        fail("missing verification/sessions/REPORT.md")
    else:
        text = sess_report.read_text(encoding="utf-8")
        lower = text.lower()
        if "defect 1" not in lower or "limit 2" not in lower or "not enforcement" not in lower:
            fail("verification/sessions/REPORT.md missing historical anchors")
        for name in ("summary.txt", "counterexample-test.log", "observation-test.log", "boundary-test.log", "inputs-unchanged.log"):
            if not (sess / "evidence" / name).is_file():
                fail(f"missing verification/sessions/evidence/{name}")
        sess_recheck = sess / "RECHECK.md"
        recheck_ev = sess / "evidence-recheck"
        if not sess_recheck.is_file():
            fail("missing verification/sessions/RECHECK.md")
        else:
            rtext = sess_recheck.read_text(encoding="utf-8").lower()
            if "verified fixed in the model" not in rtext or "original" not in rtext:
                fail("verification/sessions/RECHECK.md missing fixed-model/original-evidence anchors")
            for name in ("summary.txt", "original-evidence-unchanged.log", "historical-counterexample-native.log", "historical-counterexample-vm.log", "adversarial-recheck-native.log", "adversarial-recheck-vm.log", "inputs-unchanged.log"):
                if not (recheck_ev / name).is_file():
                    fail(f"missing verification/sessions/evidence-recheck/{name}")
            if (recheck_ev / "original-evidence-unchanged.log").read_bytes() != b"":
                fail("verification/sessions original-evidence-unchanged.log is not empty")
            ok("sessions historical REPORT/evidence preserved; RECHECK present")

    # Introspection: historical REPORT/RECHECK -> current VERDICT R2.
    intro = ROOT / "verification" / "introspection"
    for name in ("REPORT.md", "RECHECK.md", "VERDICT.md", "evidence-r2/historical-preserved-unchanged.log", "evidence-r2/run-inputs.sha256", "evidence-r2/preflight.txt", "evidence-r2/heavy-run.txt"):
        if not (intro / name).is_file():
            fail(f"missing verification/introspection/{name}")
    verdict = intro / "VERDICT.md"
    if verdict.is_file():
        text = verdict.read_text(encoding="utf-8").lower()
        if "r1, r2, r3, and r4 are fixed" not in text or "f1–f3 regression behavior is preserved" not in text:
            fail("verification/introspection/VERDICT.md missing R1-R4/F1-F3 anchors")
        if "os enforcement" not in text or "real authentication" not in text:
            fail("verification/introspection/VERDICT.md missing non-enforcement/auth scope")
    verify_hash_manifest(intro / "evidence-r2" / "historical-preserved.sha256", "introspection historical evidence")
    verify_hash_manifest(intro / "evidence-r2" / "run-inputs.sha256", "introspection current r2 inputs")
    ok("introspection REPORT/RECHECK/VERDICT chain and preserved/current evidence hashes present")


def check_recent_models() -> None:
    """Verify recently recorded independent host-model component evidence scopes."""
    model_specs = (
        (
            "IPC host-model verification",
            ROOT / "verification" / "ipc" / "README.md",
            ("7/7 vm tests passed", "host-process model evidence only", "not kernel/syscall/wire abi"),
            (ROOT / "verification" / "ipc" / "evidence" / "test-run.log",),
        ),
        (
            "journal host-model verification",
            ROOT / "verification" / "journal" / "README.md",
            ("5/5 vm tests passed", "host byte-model evidence only", "not a block device"),
            (ROOT / "verification" / "journal" / "evidence" / "test-run.log",),
        ),
        (
            "scheduler host-model verification",
            ROOT / "verification" / "scheduler" / "README.md",
            ("5/5", "host blood vm", "logical-clock model", "no kernel/preemption"),
            (ROOT / "verification" / "scheduler" / "evidence" / "test-run.log",),
        ),
        (
            "VFS host-model verification",
            ROOT / "verification" / "vfs" / "README.md",
            ("8/8", "host-process model tests only", "not kernel/vfs conformance"),
            (ROOT / "verification" / "vfs" / "evidence" / "test-run.log",),
        ),
        (
            "VM mapping-plan host-model verification",
            ROOT / "verification" / "vm" / "REPORT.md",
            ("46/46 tests", "host-process mapping-plan model evidence only", "not mapping/page-table"),
            (
                ROOT / "verification" / "vm" / "evidence" / "summary.txt",
                ROOT / "verification" / "vm" / "evidence" / "independent-vm.log",
                ROOT / "verification" / "vm" / "evidence" / "inputs-unchanged.log",
            ),
        ),
    )
    bad = []
    for label, report, phrases, evidence in model_specs:
        if not report.is_file():
            bad.append(f"missing {report.relative_to(ROOT)}")
            continue
        text = " ".join(report.read_text(encoding="utf-8").lower().split())
        for phrase in phrases:
            if " ".join(phrase.lower().split()) not in text:
                bad.append(f"{label} missing anchor: {phrase}")
        for p in evidence:
            if not p.is_file():
                bad.append(f"{label} missing evidence {p.relative_to(ROOT)}")
    if bad:
        fail(f"recent host-model evidence checks failed: {bad[:4]}")
    else:
        ok("recent IPC/journal/scheduler/VFS/VM independent host-model reports, scope limits, and evidence verified")


def check_status_links_and_wording() -> None:
    status = ROOT / "coordination" / "status.json"
    roots = ROOT / "coordination" / "root-causes.json"
    for path in (status, roots):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
        else:
            try:
                json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                fail(f"invalid JSON in {path.relative_to(ROOT)}: {exc}")
    if status.is_file() and roots.is_file():
        ok("coordination status/root-cause registers exist and parse")

    for doc in ("README.md", "REFERENCES.md", "GATES.md", "PROPOSAL.md"):
        text = (ARCH / doc).read_text(encoding="utf-8")
        if "coordination/status.json" not in text or "coordination/root-causes.json" not in text:
            fail(f"{doc} lacks stable coordination status/root-cause links")
    ok("architecture docs link stable coordination status/root-cause registers")

    for doc in ("README.md", "REFERENCES.md", "GATES.md"):
        text = (ARCH / doc).read_text(encoding="utf-8")
        if "verify_external_trust.py" not in text or "external-anchor.json" not in text:
            fail(f"{doc} lacks explicit offline trust-anchor verifier/manifest reference")
    ok("architecture docs retain explicit offline trust verifier + host-provenance limits")

    for doc in ("README.md", "REFERENCES.md"):
        text = (ARCH / doc).read_text(encoding="utf-8")
        for token in (
            "V2-STATIC-REVIEW.md",
            "V2-HEAVY-RERUN.md",
            "V3-INTEGRATION-HANDOFF.md",
            "v3-acceptance/SUMMARY.md",
            "verification/boot/v3/REPORT.md",
            "88 PASS",
            "81/81",
            "offline early-map",
            "boot/evidence/v2-source/SHA256SUMS",
            "expected-sha256sums.v3",
            "verification/ipc/README.md",
            "verification/journal/README.md",
            "verification/scheduler/README.md",
            "verification/vfs/README.md",
            "verification/vm/REPORT.md",
            "VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json",
            "privacy-redaction-transitions.json",
            "components/introspection/README.md",
            "RECHECK-UPDATE.md",
            "VERDICT.md",
            "public-metadata-only",
            "RETRIEVAL.md",
        ):
            if token not in text:
                fail(f"{doc} missing current evidence/checker token: {token}")
    for doc in ("README.md", "REFERENCES.md", "GATES.md", "PROPOSAL.md"):
        text = (ARCH / doc).read_text(encoding="utf-8")
        if "V3-INTEGRATION-HANDOFF.md" not in text or "expected-sha256sums.v3" not in text or "v3-acceptance/SUMMARY.md" not in text:
            fail(f"{doc} missing preserved-v2 archive vs current-v3 candidate separation tokens")
    ok("architecture docs reference v2 archive/warm-rerun vs v3 candidate/self-run labels, privacy redaction manifest, recent host-model evidence, memory/introspection evidence, and public/hydrated checker modes")

    forbidden = (
        "unreachable linux",
        "d2 remains open",
        "d2 is open",
        "d2 confirmed open",
        "d2 open",
        "defect 1 open",
        "defect 1 remains open",
        "independent runtime/heavy recheck is deferred",
        "independent runtime/heavy recheck deferred",
        "independent runtime recheck deferred",
        "deferred independent runtime",
        "v2 runtime deferred",
        "v2 runtime recheck deferred",
        "runtime recheck is deferred",
        "independent booted-guest memory runtime is deferred",
        "independent v2 runtime verification is deferred",
        "no independent booted-guest memory run in published head",
        "preserved byte-for-byte",
        "byte-for-byte unchanged",
        "d54bcf1361d2c23d",
        "9014af678ac21416",
        "e81d92681efa5a77",
        "46562edcacaeec72",
        "current v2 artifacts",
        "current boot artifacts are a blood-emitted v2",
        "independently verified v3 runtime",
        "independent v3 runtime verification passed",
        "independent v3 runtime rerun passed",
        "v3 runtime independently verified",
        "no independent v3 runtime",
        "independent v3 runtime success/rerun",
        "independent v3 runtime rerun are pending",
        "post-correction review pending",
        "post-correction review also pending",
        "heavy rerun after corrections",
        "offline early-map fixtures booted",
    )
    docs = sorted((ARCH / "adr").glob("*.md")) + sorted(ARCH.glob("*.md"))
    hits = []
    for doc in docs:
        text = doc.read_text(encoding="utf-8").lower()
        for phrase in forbidden:
            if phrase in text:
                hits.append(f"{doc.relative_to(ROOT)}: {phrase}")
    if hits:
        fail(f"stale/incorrect verdict or boot wording in architecture docs: {hits[:5]}")
    else:
        ok("architecture docs avoid legacy wording, stale v2-as-current/deferred-runtime claims, unsupported v3 runtime claims, and superseded open-defect verdicts")


def check_evaluation() -> None:
    report = ROOT / "evaluation" / "results" / "initial-host-baseline" / "report.md"
    comparison = ROOT / "evaluation" / "results" / "compare-smoke" / "comparison.md"
    adapters = ROOT / "evaluation" / "ADAPTERS.md"
    for path in (report, comparison, adapters):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
            return
    text = report.read_text(encoding="utf-8")
    required = [
        "Evidence scope: **host-process-baseline**",
        "Host-baseline-only: **True**",
        "OS boot measured: **False**",
        "Comparative OS claim allowed: **False**",
    ]
    missing = [m for m in required if m not in text]
    if missing:
        fail(f"evaluation baseline report missing labels: {missing}")
    else:
        ok("evaluation baseline report carries host-baseline-only labels")
    ctext = comparison.read_text(encoding="utf-8")
    if "DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM" not in ctext:
        fail("comparison smoke report missing non-OS-claim verdict")
    else:
        ok("comparison smoke report carries non-OS-claim verdict")
    atext = adapters.read_text(encoding="utf-8")
    if "deferred" not in atext or "boot_measurement" not in atext:
        fail("evaluation ADAPTERS.md missing deferred/boot_measurement contract")
    else:
        ok("evaluation adapter contract documents deferred targets and boot measurement")


def main(argv=None) -> int:
    global LIGHTWEIGHT, ACTIVE_MODE
    parser = argparse.ArgumentParser(description="Read-only architecture reference/evidence checker")
    parser.add_argument("--mode", choices=("auto", "public-metadata-only", "hydrated"), default="auto")
    parser.add_argument("--lightweight", action="store_true", help="skip full inventory graph/output scans and corpus selection resolution")
    args = parser.parse_args(argv)
    LIGHTWEIGHT = args.lightweight
    availability = payload_availability()
    locks_ok = all(lock is not None for _, _, lock, _, _ in availability)
    any_missing = any(bool(missing) for _, _, _, _, missing in availability)
    if args.mode == "auto":
        ACTIVE_MODE = "hydrated" if (locks_ok and not any_missing) else "public-metadata-only"
    else:
        ACTIVE_MODE = args.mode
    print(f"Architecture reference check (read-only) root={ROOT}")
    print(f"MODE payload_mode={ACTIVE_MODE} requested={args.mode} lightweight={args.lightweight}")
    for label, base, lock, pkgs, missing in availability:
        print(f"PAYLOAD_STATE {label}: pinned={len(pkgs) if lock else 'unknown'} present={len(pkgs)-len(missing) if lock else 'unknown'} missing={len(missing) if lock else 'unknown'}")
    if ACTIVE_MODE == "public-metadata-only":
        print(f"PUBLIC_METADATA_ONLY ignored payload bytes are not required; blocked checks are reported at the end")
    check_redaction_manifest()
    check_redaction_transitions()
    check_markdown_links()
    check_boot()
    check_inventory()
    check_compatibility()
    check_verification_reports()
    check_recent_models()
    check_status_links_and_wording()
    check_evaluation()
    if ACTIVE_MODE == "public-metadata-only":
        print("\nBLOCKED CHECKS (public metadata-only mode; not counted as failures):")
        for item in BLOCKED:
            print(f"- {item}")
        print("RETRIEVAL instructions (see RETRIEVAL.md; network required, pinned hashes verified):")
        print("  python3 -B compatibility/scripts/fetch_debs.py --download")
        print("  python3 -B compatibility/service-providers/scripts/fetch_providers.py --download")
        print("  python3 -B architecture/check_references.py --mode hydrated")
    if DEFERRED:
        print("\nDEFERRED lightweight checks:")
        for item in DEFERRED:
            print(f"- {item}")
    print(f"\n{CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        print("FAILURES:")
        for item in FAILURES:
            print(f"- {item}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
