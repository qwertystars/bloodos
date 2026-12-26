#!/usr/bin/env python3
"""Read-only reference/evidence checks for the architecture/ lane.

Checks:
  * relative Markdown links in architecture/**/*.md resolve to existing files/dirs;
  * boot artifact hashes/ELF structure and the independent boot verification report/evidence;
  * inventory lock/output hashes, current RECHECK conclusions vs preserved historical REPORT,
    current structural invariants (no self-loop edges, positive-only dependency_edges,
    active/inactive relation separation, snap channel/revision preservation, unique field maps,
    residual G-TRUST-01 caveat), and coverage gap presence;
  * compatibility selection resolution, pinned debs lock, static interface extraction outputs,
    independent verification report/evidence and declared limits (no code execution/ABI verdict/
    behavioral execution);
  * memory, recovery (historical REPORT/RECHECK preserved; latest D2-RECHECK model-scope
    verification), sessions (historical REPORT/evidence preserved; current RECHECK model-scope
    fixes) verification reports/evidence;
  * architecture docs keep stable coordination status/root-cause links, avoid legacy boot wording
    (trap-helper Linux syscalls reachable on overflow paths but unexecuted on successful trace),
    and do not cite superseded findings as current open defects;
  * evaluation baseline host-only labels and deferred target contract.

It does not modify files, install anything, use the network, or assert live counts in prose.
Run with `python3 -B architecture/check_references.py`.
"""

from __future__ import annotations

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
CHECKS = 0


def ok(msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"PASS {msg}")


def fail(msg: str) -> None:
    global CHECKS
    CHECKS += 1
    FAILURES.append(msg)
    print(f"FAIL {msg}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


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
    sums = boot_out / "SHA256SUMS"
    if not sums.is_file():
        fail("missing boot/out/SHA256SUMS")
        return
    entries = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2:
            entries[parts[1]] = parts[0]
    for name in ("boot-image.elf", "kernel-payload.elf"):
        path = boot_out / name
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
            continue
        digest = sha256_file(path)
        if entries.get(name) != digest:
            fail(f"boot hash mismatch for {name}: {digest} != {entries.get(name)}")
        else:
            ok(f"boot hash matches SHA256SUMS: {name}")

    image = boot_out / "boot-image.elf"
    payload = boot_out / "kernel-payload.elf"
    if not image.is_file() or not payload.is_file():
        return
    data = image.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        fail("boot-image.elf is not ELF")
        return
    ei_class, ei_data = data[4], data[5]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if (ei_class, ei_data, e_type, e_machine) != (1, 1, 2, 3):
        fail(f"boot-image.elf unexpected ELF header: class={ei_class} data={ei_data} type={e_type} machine={e_machine}")
    else:
        ok("boot-image.elf is ELF32 little-endian ET_EXEC i386")
    lowered = data.lower()
    forbidden = [b"libc.so", b"ld-linux", b"glibc"]
    if any(token in lowered for token in forbidden):
        fail("boot-image.elf contains forbidden libc/dynamic-loader strings")
    else:
        ok("boot-image.elf contains no libc/ld-linux/glibc strings")

    pdata = payload.read_bytes()
    if len(pdata) < 64 or pdata[:4] != b"\x7fELF":
        fail("kernel-payload.elf is not ELF")
        return
    if (pdata[4], pdata[5]) != (2, 1):
        fail("kernel-payload.elf is not ELF64 little-endian")
    else:
        ptype, pmachine = struct.unpack_from("<HH", pdata, 16)
        if (ptype, pmachine) != (2, 62):
            fail(f"kernel-payload.elf unexpected header type={ptype} machine={pmachine}")
        else:
            ok("kernel-payload.elf is ELF64 little-endian ET_EXEC x86-64")

    phoff = struct.unpack_from("<I", data, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 42)
    dynamic = False
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + 4 <= len(data):
            p_type = struct.unpack_from("<I", data, off)[0]
            if p_type == 2:  # PT_DYNAMIC
                dynamic = True
    if dynamic:
        fail("boot-image.elf has a PT_DYNAMIC segment")
    else:
        ok("boot-image.elf has no PT_DYNAMIC segment")

    report = ROOT / "verification" / "boot" / "REPORT.md"
    evidence = ROOT / "verification" / "boot" / "evidence"
    if not report.is_file():
        fail("missing verification/boot/REPORT.md")
        return
    text = report.read_text(encoding="utf-8")
    for phrase in ("What this milestone proves", "Does not prove", "overflow"):
        if phrase.lower() not in text.lower():
            fail(f"verification/boot/REPORT.md missing scope phrase: {phrase}")
    for name in (
        "rebuild-test.log",
        "rebuild-test-2.log",
        "artifact-hashes.log",
        "image-readelf.log",
        "gdb-state.log",
        "qemu-inasm.log",
        "emitter-negatives.log",
        "generate-trace.log",
        "strace-payload.log",
        "strace-boot-emit-build.log",
    ):
        if not (evidence / name).is_file():
            fail(f"missing verification/boot/evidence/{name}")
    ok("boot verification report/evidence present with proved/not-proved scope and independent rebuild traces")


def check_build_lock_outputs(label: str, dist_dir: Path, outputs: dict) -> None:
    bad = []
    for name, entry in outputs.items():
        path = dist_dir / entry["path"]
        if not path.is_file():
            bad.append(f"{name}: missing {path.relative_to(ROOT)}")
            continue
        sha = sha256_file(path)
        if sha != entry.get("sha256"):
            bad.append(f"{name}: sha mismatch")
        if "bytes" in entry and path.stat().st_size != entry["bytes"]:
            bad.append(f"{name}: size mismatch")
    if bad:
        fail(f"{label} build.lock output hash/size mismatches: {bad[:3]}")
    else:
        ok(f"{label} build.lock outputs match recorded hashes/sizes ({len(outputs)} outputs)")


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
        fail(f"inventory sources.lock.json hash mismatch: actual={actual_lock_hash} summary={expected} build_lock={build_lock_input}")
    else:
        ok("inventory sources.lock.json hash matches summary.input_lock and build.lock")

    check_build_lock_outputs("inventory", dist, build_lock.get("outputs", {}))

    # Historical verification report is preserved; the recheck is the current disposition.
    hist_text = historical_report.read_text(encoding="utf-8")
    for phrase in ("Concrete defects", "self-loop", "Snap manifest", "trust anchor"):
        if phrase.lower() not in hist_text.lower():
            fail(f"historical verification/inventory/REPORT.md missing anchor: {phrase}")
    recheck_text = recheck_path.read_text(encoding="utf-8")
    lower_recheck = recheck_text.lower()
    required_recheck = ("all seven prior findings", "closed", "trust-anchor caveat", "documented residual")
    if any(p not in lower_recheck for p in required_recheck):
        fail("verification/inventory/RECHECK.md missing current closure/residual trust-anchor statements")
    else:
        ok("historical inventory REPORT preserved and RECHECK records seven findings closed with residual trust caveat")
    for name in (
        "recheck-fetch.log",
        "recheck-test-run.log",
        "recheck-independent.json",
        "recheck-coordination-validate.log",
        "recheck-architecture.log",
        "recheck-compatibility.log",
    ):
        if not (ROOT / "verification" / "inventory" / name).is_file():
            fail(f"missing verification/inventory/{name}")
    ok("inventory recheck evidence artifacts present")

    gaps = coverage.get("gaps", [])
    gap_ids = {g.get("id") for g in gaps}
    required_gap_ids = {
        "G-LICENSE-01", "G-INTERFACE-01", "G-FUNCTIONALITY-01", "G-TRUST-01",
        "G-BUILDGRAPH-01", "G-DATA-01",
    }
    if not gaps or not required_gap_ids.issubset(gap_ids):
        fail(f"inventory coverage.json missing expected gap IDs: {sorted(required_gap_ids - gap_ids)}")
    else:
        ok(f"inventory coverage gaps present ({len(gap_ids)} gaps incl. baseline/trust/build/data IDs)")

    trust = next((g for g in gaps if g.get("id") == "G-TRUST-01"), {})
    trust_obs = trust.get("observed", {}) if isinstance(trust, dict) else {}
    if trust_obs.get("external_trust_source_verified_in_suite") is not False:
        fail("G-TRUST-01 does not preserve default-flow external trust caveat")
    elif trust_obs.get("manifests_individually_signed") is not False:
        fail("G-TRUST-01 does not preserve manifests_individually_signed=false")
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
            fail("external-anchor manifest has unexpected type")
        elif manifest.get("provisioning", {}).get("package") != "ubuntu-keyring":
            fail("external-anchor manifest does not record ubuntu-keyring package provenance")
        elif not manifest.get("remaining_limits"):
            fail("external-anchor manifest lacks documented remaining limits")
        elif "external_trust_anchor_provenance" not in ext_script.read_text(encoding="utf-8"):
            fail("verify_external_trust.py does not reference external-anchor provenance schema")
        else:
            ok("explicit offline external-anchor verifier/manifest present with host-provenance limits documented")

    # Current structural invariants: verify live data, not duplicated counts.
    counts = summary.get("counts", {})

    dep_count = 0
    dep_self = 0
    dep_bad_kind = 0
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
        fail(f"dependency_edges invalid: count={dep_count} expected={counts.get('dependency_edges_positive')} self={dep_self} bad_kind={dep_bad_kind}")
    else:
        ok("dependency_edges has zero self-loops, positive dependency kinds/groups only, count matches summary")

    rel_count = 0
    rel_self = 0
    rel_conflict = 0
    with gzip.open(dist / "relation_edges.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            rel_count += 1
            if rec.get("from") == rec.get("to"):
                rel_self += 1
            if rec.get("group") == "conflict_or_replacement":
                rel_conflict += 1
    if rel_self or rel_count != counts.get("actionable_relation_edges_total") or rel_conflict != counts.get("conflict_or_replacement_edges"):
        fail(f"relation_edges invalid: count={rel_count} self={rel_self} conflict={rel_conflict} summary={counts.get('actionable_relation_edges_total')}/{counts.get('conflict_or_replacement_edges')}")
    else:
        ok("relation_edges has zero self-loops, includes separate conflict/replacement group, counts match summary")

    # relation_matches payload count.
    matches_path = dist / "relation_matches.jsonl.gz"
    if not matches_path.is_file():
        fail("missing inventory/dist/relation_matches.jsonl.gz")
    else:
        with gzip.open(matches_path, "rt", encoding="utf-8") as f:
            matches_count = sum(1 for _ in f)
        if matches_count != counts.get("relation_clauses"):
            fail(f"relation_matches count {matches_count} != summary relation_clauses {counts.get('relation_clauses')}")
        else:
            ok("relation_matches preserves every declared relation clause (count matches summary)")

    for fn, expected_key, predicate, label in (
        ("unresolved_relations.jsonl.gz", "active_unmatched_positive_relation_clauses",
         lambda r: (r.get("active_alternatives") or 0) > 0 and r.get("group") in positive_groups,
         "active positive unmatched"),
        ("inactive_relations.jsonl.gz", "inactive_out_of_scope_relation_clauses",
         lambda r: r.get("active_alternatives") == 0,
         "inactive out-of-scope"),
    ):
        path = dist / fn
        if not path.is_file():
            fail(f"missing inventory/dist/{fn}")
            continue
        n = 0
        bad = 0
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line)
                n += 1
                if not predicate(rec):
                    bad += 1
        if bad or n != counts.get(expected_key):
            fail(f"{fn} invalid: n={n} expected={counts.get(expected_key)} bad={bad}")
        else:
            ok(f"{fn} separates {label} clauses and matches summary")

    # Edition manifests: preserve snap channel/revision separately from version and deb fields.
    snap_n = 0
    deb_n = 0
    bad_edition = 0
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
        fail(f"edition_manifests invalid snap/deb layout: snaps={snap_n} debs={deb_n} bad={bad_edition}")
    else:
        ok("edition_manifests preserves snap channel/revision separately and deb version fields")

    if not isinstance(summary.get("field_presence_unique_package_versions"), dict) or not summary["field_presence_unique_package_versions"]:
        fail("summary missing unique field presence map")
    elif "unique" not in str(coverage.get("interfaces", {}).get("field_count_unit", "")).lower():
        fail("coverage interfaces.field_count_unit does not declare unique package versions")
    elif not isinstance(coverage.get("interfaces", {}).get("package_metadata_interface_fields_unique_package_versions"), dict):
        fail("coverage missing unique interface field map")
    else:
        ok("summary/coverage expose unique-package field counts and unit")


def _resolve_input(base: Path, p: str) -> Path:
    cand = base / p
    if cand.exists():
        return cand
    return ROOT / p


def check_compatibility() -> None:
    comp = ROOT / "compatibility"
    selection_path = comp / "selection.json"
    debs_lock_path = comp / "debs.lock.json"
    build_lock_path = comp / "dist" / "build.lock.json"
    coverage_path = comp / "dist" / "coverage.json"
    inventory_path = ROOT / "inventory" / "dist" / "inventory.jsonl.gz"
    for path in (selection_path, debs_lock_path, build_lock_path, coverage_path, inventory_path):
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")
            return

    selection = read_json(selection_path)
    if selection.get("schema") != 1 or selection.get("type") != "compatibility_selection":
        fail("unexpected compatibility selection schema/type")
        return
    selection_ids = set()
    for entry in selection.get("packages", []):
        iid = entry.get("inventory_id")
        if not iid or iid in selection_ids or iid.split("|", 1)[0] != entry.get("package"):
            fail(f"invalid/duplicate compatibility selection entry: {entry!r}")
            return
        selection_ids.add(iid)

    found = set()
    with gzip.open(inventory_path, "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            rec = json.loads(line)
            if rec.get("id") in selection_ids:
                found.add(rec["id"])
                if len(found) == len(selection_ids):
                    break
    missing = sorted(selection_ids - found)
    if missing:
        fail(f"compatibility selection IDs missing from inventory: {missing[:3]}...")
    else:
        ok(f"compatibility selection IDs resolve in pinned inventory ({len(selection_ids)} packages)")

    debs_lock = read_json(debs_lock_path)
    lock_packages = debs_lock.get("packages", [])
    lock_ids = {p.get("inventory_id") for p in lock_packages}
    if debs_lock.get("package_count") != len(lock_packages) or lock_ids != selection_ids:
        fail("compatibility debs.lock package set does not match selection.json")
    else:
        ok("compatibility debs.lock package IDs match selection.json")
    for key, rel in (
        ("inventory_sources_lock", "inventory/sources.lock.json"),
        ("inventory_index", "inventory/dist/inventory.jsonl.gz"),
        ("selection", "selection.json"),
    ):
        inp = debs_lock.get("inputs", {}).get(key, {})
        path = _resolve_input(comp, rel)
        if not path.is_file() or sha256_file(path) != inp.get("sha256"):
            fail(f"compatibility debs.lock input mismatch: {key}")
    bad_debs = 0
    for pkg in lock_packages:
        deb = comp / pkg.get("deb_path", "")
        if not deb.is_file() or deb.stat().st_size != pkg.get("inventory_size_bytes") or sha256_file(deb) != pkg.get("inventory_sha256"):
            bad_debs += 1
    if bad_debs:
        fail(f"compatibility pinned deb files missing/hash-mismatched: {bad_debs}")
    else:
        ok(f"compatibility debs.lock inputs and pinned deb hashes match ({len(lock_packages)} debs)")

    build_lock = read_json(build_lock_path)
    if build_lock.get("package_code_executed") is not False:
        fail("compatibility build.lock package_code_executed is not false")
    input_checks = (
        ("criteria_sha256", comp / "criteria" / "behavior.json"),
        ("debs_lock_sha256", debs_lock_path),
        ("inventory_index_sha256", ROOT / "inventory" / "dist" / "inventory.jsonl.gz"),
        ("inventory_sources_lock_sha256", ROOT / "inventory" / "sources.lock.json"),
        ("selection_sha256", selection_path),
    )
    for key, path in input_checks:
        if not path.is_file() or sha256_file(path) != build_lock.get("inputs", {}).get(key):
            fail(f"compatibility build.lock input mismatch: {key}")
    check_build_lock_outputs("compatibility", comp / "dist", build_lock.get("outputs", {}))

    coverage = read_json(coverage_path)
    gap_ids = {g.get("id") for g in coverage.get("gaps", [])}
    required = {"C-GAP-SCOPE-01", "C-GAP-ABI-01", "C-GAP-SERVICES-01", "C-GAP-AUTH-01", "C-GAP-TOOLING-01"}
    metrics = coverage.get("metrics", {})
    if not required.issubset(gap_ids):
        fail(f"compatibility coverage missing expected gaps: {sorted(required - gap_ids)}")
    elif coverage.get("package_code_executed") is not False:
        fail("compatibility coverage package_code_executed is not false")
    elif metrics.get("abi_verdicts_computed") is not False or metrics.get("behavioral_tests_executed") is not False:
        fail("compatibility coverage overstates ABI/behavioral results")
    else:
        ok("compatibility coverage keeps static-only/no-code-execution/no-ABI-verdict/no-behavioral-run limits explicit")

    compat_verify = ROOT / "verification" / "compatibility" / "REPORT.md"
    compat_evidence = ROOT / "verification" / "compatibility" / "evidence"
    if not compat_verify.is_file():
        fail("missing verification/compatibility/REPORT.md")
        return
    vtext = compat_verify.read_text(encoding="utf-8").lower()
    if "static extraction" not in vtext or "concrete defects and counterexamples" not in vtext:
        fail("verification/compatibility/REPORT.md missing static-integrity/defect sections")
    for name in ("compat-tests.log", "compat-fetch.log", "compat-rebuild.log", "inventory-chain.log", "independent-verify.log", "inputs-unchanged.log"):
        if not (compat_evidence / name).is_file():
            fail(f"missing verification/compatibility/evidence/{name}")
    else:
        ok("independent compatibility verification report/evidence present with static integrity + defects")


def check_verification_reports() -> None:
    # Memory allocator/handoff verification.
    mem = ROOT / "verification" / "memory"
    mem_report = mem / "REPORT.md"
    if not mem_report.is_file():
        fail("missing verification/memory/REPORT.md")
    else:
        text = mem_report.read_text(encoding="utf-8").lower()
        if "handoff" not in text or "booted-guest" not in text or "not established" not in text:
            fail("verification/memory/REPORT.md lacks handoff/booted-guest/not-established scope")
        for name in ("summary.txt", "handoff-check.log", "stack-probe.log", "oracle-model-check.log", "inputs-unchanged.log"):
            if not (mem / "evidence" / name).is_file():
                fail(f"missing verification/memory/evidence/{name}")
        ok("memory verification report/evidence present with host-only/handoff limits")

    # Recovery: preserve the historical report/intermediate recheck/latest D2-RECHECK chain and
    # historical hashes; latest D2-RECHECK is the current model-scope verification.
    rec = ROOT / "verification" / "recovery"
    historical = {
        rec / "REPORT.md": "6aef439036f695407ab7d769ff2b09c93632a215248b19791cd97f8232b634ba",
        rec / "RECHECK.md": "95c86eb3fad80eb20cf93e17dfbdd6e41293968e30aa5b5132b7049c7d221788",
        rec / "evidence" / "test-run.log": "f14df15f58375aeac4f275cc5ac6b1c2b53e5d810d1606285e3d9d08b9861ca1",
        rec / "evidence" / "recheck-test-run.log": "0a42331616b6e02737605f9fb6aaa5fb3ff6a98ab116de514e3480d3402c0c5e",
        rec / "probes" / "check_replay_ambiguous_conformance.blood": "e2653b7ddae5a4249dc9cbfaa623d274cb8a605dfcd3a6e45fd7118d4349d6da",
        rec / "probes" / "explicit_recovery_conformance.blood": "ba8502e4b9e36641f94805be9144e42eba039442e514d6a2af810e509deb37a5",
    }
    for path, expected in historical.items():
        if not path.is_file():
            fail(f"missing historical recovery artifact {path.relative_to(ROOT)}")
        elif sha256_file(path) != expected:
            fail(f"historical recovery artifact changed: {path.relative_to(ROOT)}")
    d2_recheck = rec / "D2-RECHECK.md"
    if not d2_recheck.is_file():
        fail("missing verification/recovery/D2-RECHECK.md")
    else:
        text = d2_recheck.read_text(encoding="utf-8").lower()
        if "d2 is fixed and closed" not in text or "unchanged" not in text:
            fail("recovery D2-RECHECK does not record model-scope verdict with preserved probes")
        for name in ("REPORT.md", "RECHECK.md", "D2-RECHECK.md", "evidence/test-run.log", "evidence/recheck-test-run.log", "evidence/d2-recheck-test-run.log", "probes/check_replay_ambiguous_conformance.blood", "probes/explicit_recovery_conformance.blood", "tests/adversarial_tests.blood"):
            if not (rec / name).is_file():
                fail(f"missing verification/recovery/{name}")
        ok("recovery historical artifacts preserved by hash; latest D2-RECHECK present with model-scope verification")

    # Sessions: preserve historical REPORT/evidence and check latest model-scope RECHECK.
    sess = ROOT / "verification" / "sessions"
    sess_report = sess / "REPORT.md"
    if not sess_report.is_file():
        fail("missing verification/sessions/REPORT.md")
    else:
        text = sess_report.read_text(encoding="utf-8")
        lower = text.lower()
        if "defect 1" not in lower or "limit 2" not in lower or "not enforcement" not in lower:
            fail("verification/sessions/REPORT.md missing historical defect/model-scope anchors")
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
                fail("verification/sessions/RECHECK.md missing fixed-in-model/original-evidence statements")
            for name in (
                "summary.txt", "original-evidence-unchanged.log", "historical-counterexample-native.log",
                "historical-counterexample-vm.log", "adversarial-recheck-native.log", "adversarial-recheck-vm.log",
                "inputs-unchanged.log",
            ):
                if not (recheck_ev / name).is_file():
                    fail(f"missing verification/sessions/evidence-recheck/{name}")
            if not (recheck_ev / "original-evidence-unchanged.log").read_bytes() == b"":
                fail("verification/sessions evidence-recheck original-evidence-unchanged.log is not empty diff")
            ok("sessions historical REPORT/evidence preserved; current RECHECK verifies model-scope fixes and non-enforcement limits")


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

    forbidden = (
        "unreachable linux",
        "d2 remains open",
        "d2 is open",
        "d2 confirmed open",
        "d2 open",
        "defect 1 open",
        "defect 1 remains open",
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
        ok("architecture docs avoid legacy boot wording and superseded open-defect verdicts")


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


def main() -> int:
    print(f"Architecture reference check (read-only) root={ROOT}")
    check_markdown_links()
    check_boot()
    check_inventory()
    check_compatibility()
    check_verification_reports()
    check_status_links_and_wording()
    check_evaluation()
    print(f"\n{CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        print("FAILURES:")
        for item in FAILURES:
            print(f"- {item}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
