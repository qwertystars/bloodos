#!/usr/bin/env python3
"""Portable strict verifier for sanitized attempt-4 guest evidence (no binaries).

The public evidence bundle carries JSON/log text and a sanitized ELF32 geometry
attestation instead of binary artifacts. Immutable hash anchors are embedded in
this verifier for the publication anchor manifest, key evidence documents and
overlay publication manifests; every public evidence file is pinned by the
anchored manifest. The stored observation keeps its original QEMU invocation
filename length (reported separately); relocated-path geometry is recomputed
from that observed length and from the relocated path length independently.
Live overlay checkers are not modified or loosened.

A self-contained verifier can be rewritten together with the bundle it checks;
external/publication verification must independently hash the publication
anchors and candidate file manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parents[1]
sys.path.insert(0, str(CANDIDATE / "scripts"))
import geometry  # noqa: E402
import overlay_common as C  # noqa: E402
import check_evidence as ce  # noqa: E402

EXPECTED_PUBLICATION_ANCHORS_SHA256 = "9f51a8559ec94455a082d35bcf2e04e12bc603b02df71ada0418a2398271221e"
EXPECTED_ATTESTATION_SHA256 = "109fd1206cb99e84ef4925a732d12cca80871d9416b8672e2d6f7e3386201bc1"
EXPECTED_OVERLAY_MANIFEST_SHA256 = "735175f5cbb6eaa53b441310e8b3bbfc5a7648bed43f7468e7a9826a5852ad32"
EXPECTED_OVERLAY_PROVENANCE_SHA256 = "e42c46a2d7c3478bf4ed4994f6b1222d4dedb6022aadc02047ca37573f1fea3b"
EXPECTED_EVIDENCE_PROVENANCE_SHA256 = "8e9c80c12e90b6acaf0bb47b648aeb03bd892107123cdadd1c00e7fb2c54abe7"
EXPECTED_RERUN_MANIFEST_SHA256 = "da3466236ef37d70287a20f8d900cf88251056439dbed12d77e4cdded7906168"

EXPECTED_OBSERVED_FILENAME_LEN = 93
EXPECTED_IMAGE_SHA256 = "fb653ed2ada3128aba3cadfb08a1842384981414c527948041102be75330b87f"
EXPECTED_PAYLOAD_SHA256 = "36392e7a57a9b8c2a8bceb7a06438f86507af0e3d2f65e4bb26f0c848eaa5f93"
EXPECTED_BOOT_EMIT_SHA256 = "503373601295115ca827572e5a42004d98fc4e563bbcfc5e6bcd78d3b302f892"
EXPECTED_RESULTS_SHA256 = "f171ae25df13b2355f0baadbf1665afd5b8a87135f22f74d5064c2968089a4a3"
EXPECTED_DISASSEMBLY_SHA256 = "8b878a8e60466f47ff1b79a39dcd3c18c41e17408e0b5ae3ec153e5b317a30fd"
EXPECTED_INSPECTION_SHA256 = "f8663e147dbe8bddfbe359319162615a8ac28fa1a292b582a04addc576926972"
EXPECTED_PRIOR_MANIFEST_SHA256 = "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f"
EXPECTED_PRIOR_MANIFEST_FILE_SHA256 = "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f"
SINGLE_PAGE_FILENAME_MAX = 4089

EXPECTED_ELF32_HEADER = {
    "sha256": EXPECTED_IMAGE_SHA256,
    "bytes": 415625,
    "e_type": 2,
    "e_machine": 3,
    "e_entry": 0x100010,
    "phoff": 52,
    "phentsize": 32,
    "phnum": 6,
}
EXPECTED_HANDOFF_RANGES = [
    [0x100000, 0x103000],
    [0x1000000, 0x1007000],
    [0x2000000, 0x2005000],
    [0x2005000, 0x2006000],
    [0x2006000, 0x2008000],
    [0x200f000, 0x2014000],
    [0x400000, 0x402ee0],
    [0x403000, 0x44f789],
]
EXPECTED_SLICE_HEADER = [0x2006000, 1024]
EXPECTED_RELOCATION_VALIDATION = {
    "observed_filename_len": 93,
    "single_page_filename_len_max": 4089,
    "layout_valid_at_observed_len": True,
    "layout_valid_at_4089": True,
    "tail_at_4089": [0x2014000, 0x2015000],
    "tail_at_4090_spills_two_pages": True,
    "tail_at_4090": [0x2014000, 0x2016000],
    "all_checked_layouts_ok": True,
    "same_metadata_tail_under_checked_relocations": True,
    "note": ("Observed evidence keeps qemu_kernel_filename_len=93. Relocated-path "
             "geometry is validated separately at the current relocated path length; "
             "normal paths <=4089 values retain the one-page metadata tail."),
}
FORBIDDEN_PUBLIC = (
    "/" + "home/",
    "sri" + "jan",
    ".bloodos/" + "private",
    "team-vfs" + "-runtime",
    "team-vfs" + "-storage",
    "team-vfs" + "-fix",
)
PRIVATE_PATTERNS = (
    ("uuid", re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")),
    ("uid_scope", re.compile(r"user-\d+\.slice")),
    ("heavy_scope", re.compile(r"bloodos-heavy-\d+\.scope")),
    ("sibling_lane", re.compile(r"\.bloodos/work/(?!vfs-guest-v1/)[A-Za-z0-9_.-]+/")),
)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def parse_sha_lines(text: str) -> dict[str, str]:
    out = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        assert len(parts) == 2, f"malformed hash line {line!r}"
        digest, rel = parts
        assert re.fullmatch(r"[0-9a-f]{64}", digest), f"malformed digest {digest!r}"
        rel = rel.strip()
        while rel.startswith("./"):
            rel = rel[2:]
        assert rel not in out, f"duplicate manifest entry {rel}"
        out[rel] = digest
    return out


def validate_manifest_and_anchors():
    anchors_path = HERE / "PUBLICATION-ANCHORS.json"
    assert sha(anchors_path) == EXPECTED_PUBLICATION_ANCHORS_SHA256, \
        "publication anchors digest drift"
    anchors = load_json(anchors_path)
    assert anchors.get("schema") == 1, "publication anchors schema drift"
    manifest = parse_sha_lines((HERE / "MANIFEST.sha256").read_text(encoding="utf-8"))
    actual = {}
    for p in sorted(HERE.rglob("*")):
        rel = p.relative_to(HERE).as_posix()
        assert not p.is_symlink(), f"symlink in public evidence: {rel}"
        if not p.is_file():
            continue
        data = p.read_bytes()
        assert data[:4] != b"\x7fELF", f"binary ELF present in public evidence: {rel}"
        assert b"\x00" not in data, f"binary/NUL content in public evidence: {rel}"
        text = data.decode("utf-8")
        for bad in FORBIDDEN_PUBLIC:
            assert bad not in text, f"forbidden token {bad!r} in {rel}"
        for label, pat in PRIVATE_PATTERNS:
            assert not pat.search(text), f"private metadata {label} in {rel}"
        if rel != "MANIFEST.sha256":
            actual[rel] = hashlib.sha256(data).hexdigest()
    assert set(manifest) == set(actual), \
        f"evidence manifest drift: extra={sorted(set(actual)-set(manifest))} " \
        f"missing={sorted(set(manifest)-set(actual))}"
    for rel, digest in manifest.items():
        assert actual[rel] == digest, f"evidence manifest hash drift: {rel}"
    assert "MANIFEST.sha256" not in manifest
    pinned = anchors.get("files")
    assert isinstance(pinned, dict), "publication anchors files missing"
    expected_pinned = set(actual) - {"PUBLICATION-ANCHORS.json", "verify_public_evidence.py"}
    assert set(pinned) == expected_pinned, \
        f"publication anchors file set drift: {sorted(set(pinned) ^ expected_pinned)}"
    for rel, digest in pinned.items():
        assert actual[rel] == digest, f"publication anchor file hash drift: {rel}"
        assert manifest[rel] == digest, f"manifest differs from publication anchor: {rel}"
    assert manifest["verify_public_evidence.py"] == actual["verify_public_evidence.py"]
    assert anchors["overlay_manifest_sha256"] == EXPECTED_OVERLAY_MANIFEST_SHA256
    assert anchors["overlay_provenance_json_sha256"] == EXPECTED_OVERLAY_PROVENANCE_SHA256
    assert anchors["evidence_provenance_sha256"] == EXPECTED_EVIDENCE_PROVENANCE_SHA256
    assert anchors["evidence_attestation_sha256"] == EXPECTED_ATTESTATION_SHA256
    assert anchors["independent_rerun_original_manifest_sha256"] == EXPECTED_RERUN_MANIFEST_SHA256
    return anchors, manifest


def validate_attested_layout(consts: dict, geom: dict, handoff: dict,
                             pt_stack: dict, payload_ranges: list,
                             label: str) -> None:
    tail = tuple(geom["metadata_tail"])
    assert geom["metadata_tail_page"] == list(tail), \
        f"{label}: metadata tail spans more than one observed page"
    assert consts["METADATA_WINDOW_START"] == geom["metadata_start"], \
        f"{label}: source metadata start drift"
    assert consts["METADATA_WINDOW_END"] == tail[1], \
        f"{label}: source metadata end drift"
    ws = (consts["WORKSPACE_BASE"], consts["WORKSPACE_END"])
    hdr = (consts["WORKSPACE_HEADER"], consts["WORKSPACE_HEADER"] + 16)
    cell = (consts["CELL_BASE"], consts["CELL_BASE"] + 0x6F00)
    assert not geometry.overlaps(ws, tail), f"{label}: workspace aliases metadata tail"
    assert not geometry.overlaps(hdr, tail), f"{label}: header aliases metadata tail"
    assert not geometry.overlaps(cell, tail), f"{label}: cell aliases metadata tail"
    ranges = [tuple(r) for r in handoff["ranges"]]
    payloads = [tuple(r) for r in payload_ranges]
    assert ranges[6:] == payloads and len(ranges) == 6 + len(payloads), \
        f"{label}: handoff payload ranges differ from attested payload PT_LOADs"
    for a, b in payloads:
        assert 0x00400000 <= a < b <= 0x00600000, f"{label}: payload range window drift"
    for r in ranges:
        assert not geometry.overlaps(ws, r), f"{label}: workspace aliases handoff range {r}"
        assert not geometry.overlaps(tail, r), f"{label}: metadata aliases handoff range {r}"
    guards = [tuple(g) for g in pt_stack["guards"]]
    for g in guards:
        assert not geometry.overlaps(ws, g), f"{label}: workspace aliases guard {g}"
        assert not geometry.overlaps(tail, g), f"{label}: metadata aliases guard {g}"
    present = [tuple(p) for p in pt_stack["present_ranges"]]
    assert any(geometry.contains(p, ws) for p in present), \
        f"{label}: workspace not present in PT_STACK"
    assert any(geometry.contains(p, tail) for p in present), \
        f"{label}: metadata tail not present in PT_STACK"
    assert consts["HEADER_BOOTSTRAP"] == 0x02005098, f"{label}: bootstrap address drift"
    assert handoff["qwords_at_0x2005098"][0] == consts["HEADER_SLICE_BASE"], \
        f"{label}: bootstrap slice base drift"
    delta = consts["WORKSPACE_HEADER"] - consts["HEADER_SLICE_BASE"]
    assert delta >= 0 and delta % 8 == 0 and \
        delta // 8 + 2 <= handoff["qwords_at_0x2005098"][1], \
        f"{label}: bootstrap offset out of range"
    assert consts["STACK_LOW"] == 0x2001000 and consts["STACK_TOP"] == 0x2004FF0, \
        f"{label}: canary stack bounds drift"
    assert consts["STACK_LOW"] < consts["CANARY_END"] <= consts["STACK_TOP"], \
        f"{label}: canary bounds invalid"
    min_used = consts["STACK_TOP"] - (consts["CANARY_END"] - 1)
    assert 64 + (min_used + 511) // 512 == 68, f"{label}: canary minimum status drift"


def validate_attestation(attest: dict, results: dict, inspection: dict,
                         consts: dict) -> dict:
    parsed = attest["elf32"]
    assert attest["schema"] == 1
    assert attest["kind"] == "sanitized-elf32-geometry-attestation-without-binary"
    assert attest["source_image_sha256"] == EXPECTED_IMAGE_SHA256 == parsed["sha256"]
    assert attest["source_image_bytes"] == parsed["bytes"] == 415625
    for key, want in EXPECTED_ELF32_HEADER.items():
        assert parsed[key] == want, f"attestation ELF32 {key} drift"
    loads = parsed["loads"]
    assert isinstance(loads, list) and len(loads) == 6
    for idx, load in enumerate(loads):
        assert load["index"] == idx
        assert all(type(load[k]) is int for k in
                   ("offset", "vaddr", "paddr", "filesz", "memsz", "flags", "align"))
        assert load["paddr"] == load["vaddr"], "attestation load paddr/vaddr identity drift"
        assert load["filesz"] == load["memsz"], "attestation load filesz/memsz drift"
        assert load["filesz"] > 0 and load["offset"] % load["align"] == 0
        assert load["offset"] + load["filesz"] <= parsed["bytes"]
    derived_payloads = [[s["vaddr"], s["vaddr"] + s["filesz"]] for s in loads
                        if 0x400000 <= s["vaddr"] < 0x600000]
    assert derived_payloads == [[0x400000, 0x402ee0], [0x403000, 0x44f789]]
    assert attest["payload_ranges"] == derived_payloads
    handoff = attest["handoff"]
    expected_handoff = {
        "version": 2,
        "magic": 1146047554,
        "count": 8,
        "ranges": EXPECTED_HANDOFF_RANGES,
        "range5": EXPECTED_HANDOFF_RANGES[5],
        "range6": EXPECTED_HANDOFF_RANGES[6],
        "qwords_at_0x2005098": [EXPECTED_HANDOFF_RANGES[5][1], EXPECTED_HANDOFF_RANGES[6][0]],
        "slice_header": EXPECTED_SLICE_HEADER,
    }
    assert handoff == expected_handoff, "attestation handoff metadata drift"
    pt = attest["pt_stack"]
    assert pt == {
        "base": 0x2000000,
        "absent_indices": [0, 15],
        "guards": [[0x2000000, 0x2001000], [0x200f000, 0x2010000]],
        "present_ranges": [[0x2001000, 0x200f000], [0x2010000, 0x2200000]],
    }, "attestation PT_STACK metadata drift"
    obs_len = attest["observed_qemu_kernel_filename_len"]
    assert type(obs_len) is int and obs_len == EXPECTED_OBSERVED_FILENAME_LEN
    obs_geom = geometry.derive_qemu(parsed, kernel_filename_len=obs_len)
    expected_obs_geometry = {
        "image_sha256": EXPECTED_IMAGE_SHA256,
        "image_bytes": 415625,
        "elf_low": 0x100000,
        "elf_high": 0x2014000,
        "metadata_start": 0x2014000,
        "metadata_tail": [0x2014000, 0x2015000],
        "metadata_tail_page": [0x2014000, 0x2015000],
        "content_end": 0x2014064,
        "cmdline_len": 95,
        "write_footprint": [0x100000, 0x2015000],
    }
    assert attest["observed_geometry"] == expected_obs_geometry
    for key, value in expected_obs_geometry.items():
        assert obs_geom[key] == value, f"derived observed geometry {key} drift"
    assert attest["relocation_validation"] == EXPECTED_RELOCATION_VALIDATION, \
        "attestation relocation validation metadata drift"
    g4089 = geometry.derive_qemu(parsed, kernel_filename_len=4089)
    g4090 = geometry.derive_qemu(parsed, kernel_filename_len=4090)
    assert g4089["metadata_tail"] == [0x2014000, 0x2015000]
    assert g4090["metadata_tail"] == [0x2014000, 0x2016000]
    ag = results["actual_guest"]
    mg = inspection["workspace_reservations"]["metadata_geometry"]
    assert type(ag["qemu_kernel_filename_len"]) is int and \
        ag["qemu_kernel_filename_len"] == obs_len
    assert mg.get("qemu_kernel_filename_len") == obs_len, \
        "observed inspection qemu_kernel_filename_len differs from stored results"
    assert ag["elf_low"] == obs_geom["elf_low"] == int(mg["guest_elf_low"], 16)
    assert ag["elf_high"] == obs_geom["elf_high"] == int(mg["guest_elf_high"], 16)
    assert mg["v3_elf_low"] == hex(obs_geom["elf_low"])
    assert mg["v3_elf_high"] == hex(obs_geom["elf_high"])
    assert mg["v3_metadata_tail_page"] == [hex(x) for x in obs_geom["metadata_tail_page"]]
    assert ag["qemu_multiboot_metadata_start"] == obs_geom["metadata_start"]
    assert ag["metadata_tail"] == obs_geom["metadata_tail"] == \
        [int(x, 16) for x in mg["guest_metadata_tail"]]
    assert ag["metadata_tail_page"] == obs_geom["metadata_tail_page"] == \
        [int(x, 16) for x in inspection["workspace_reservations"]["metadata_tail_page"]]
    assert ag["workspace"] == [consts["WORKSPACE_BASE"], consts["WORKSPACE_END"]]
    assert ag["header"] == [consts["WORKSPACE_HEADER"], consts["WORKSPACE_HEADER"] + 16]
    assert ag["handoff_bootstrap_pair"] == handoff["qwords_at_0x2005098"]
    validate_attested_layout(consts, obs_geom, handoff, pt,
                             attest["payload_ranges"], "observed")
    return obs_geom


def validate_rerun(anchors: dict) -> None:
    rerdir = HERE / "independent-rerun"
    prov_path = rerdir / "PROVENANCE.json"
    assert sha(prov_path) == anchors["files"]["independent-rerun/PROVENANCE.json"]
    rp = load_json(prov_path)
    assert rp.get("schema") == 1
    assert rp["original_rerun_manifest_sha256"] == EXPECTED_RERUN_MANIFEST_SHA256
    run_hashes = parse_sha_lines(
        (rerdir / "run-hashes.sha256").read_text(encoding="utf-8"))
    assert len(run_hashes) == 32
    assert rp["run_file_hashes"] == run_hashes
    expected_binaries = {
        "artifacts/boot-emit": EXPECTED_BOOT_EMIT_SHA256,
        "artifacts/guest-vfs-image.elf": EXPECTED_IMAGE_SHA256,
        "artifacts/guest-vfs-payload.elf": EXPECTED_PAYLOAD_SHA256,
    }
    run_dir = HERE / "run"
    public_run = {}
    for rel, digest in run_hashes.items():
        if rel in expected_binaries:
            assert digest == expected_binaries[rel]
            assert not (run_dir / rel).exists()
        else:
            p = run_dir / rel
            assert p.is_file() and sha(p) == digest, f"rerun/public run identity drift: {rel}"
            public_run[rel] = digest
    assert len(public_run) == 29
    assert rp["run_files_byte_identical_preserved_attempt4"] is True
    assert rp["run_file_count"] == 32
    assert rp["public_rerun_files"]
    for rel, item in rp["public_rerun_files"].items():
        p = rerdir / rel
        assert p.is_file(), f"missing public rerun file: {rel}"
        assert sha(p) == item["public_sha256"]
        assert item["original_sha256"] == \
            rp["original_rerun_file_hashes"][item["original_name"]]
    assert sha(rerdir / "run-hashes.sha256") == anchors["files"]["independent-rerun/run-hashes.sha256"]
    # Sanitized public rerun logs must not carry host/private metadata.
    for p in sorted(rerdir.rglob("*")):
        if p.is_file():
            t = p.read_text(encoding="utf-8")
            for bad in FORBIDDEN_PUBLIC:
                assert bad not in t, f"forbidden token {bad!r} in rerun file {p.name}"
            for label, pat in PRIVATE_PATTERNS:
                assert not pat.search(t), f"private metadata {label} in rerun file {p.name}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--relocated-kernel-path",
        default=None,
        help="hypothetical relocated guest-vfs-image.elf path for separate path-length geometry verification")
    args = parser.parse_args(argv)

    anchors, manifest = validate_manifest_and_anchors()
    results_path = HERE / "run/evidence/results.json"
    dis_path = HERE / "run/artifacts/disassembly.json"
    ins_path = HERE / "run/artifacts/inspection-before-qemu.json"
    attest_path = HERE / "guest-image-geometry.json"
    evidence_prov_path = HERE / "PROVENANCE.json"
    overlay_manifest_path = CANDIDATE / "provenance/overlay-files.sha256"
    overlay_prov_path = CANDIDATE / "PROVENANCE.json"
    layout = load_json(CANDIDATE / "fixtures/layout.json")
    results = load_json(results_path)
    dis = load_json(dis_path)
    inspection = load_json(ins_path)
    attest = load_json(attest_path)
    guest_src = (CANDIDATE / "source/guest/main.blood").read_text(encoding="utf-8")
    consts = geometry.parse_guest_source_constants(guest_src)

    # Immutable publication/hash bindings.
    assert sha(attest_path) == EXPECTED_ATTESTATION_SHA256
    assert sha(evidence_prov_path) == EXPECTED_EVIDENCE_PROVENANCE_SHA256
    assert sha(overlay_manifest_path) == EXPECTED_OVERLAY_MANIFEST_SHA256
    assert sha(overlay_prov_path) == EXPECTED_OVERLAY_PROVENANCE_SHA256
    assert sha(results_path) == EXPECTED_RESULTS_SHA256
    assert sha(dis_path) == EXPECTED_DISASSEMBLY_SHA256
    assert sha(ins_path) == EXPECTED_INSPECTION_SHA256
    art_hashes = results["artifact_hashes"]
    assert art_hashes == {
        "boot-emit": EXPECTED_BOOT_EMIT_SHA256,
        "disassembly.json": EXPECTED_DISASSEMBLY_SHA256,
        "guest-vfs-image.elf": EXPECTED_IMAGE_SHA256,
        "guest-vfs-payload.elf": EXPECTED_PAYLOAD_SHA256,
    }, "stored artifact identity set drift"

    # Stage/log checks reuse unchanged live overlay checkers.
    logdir = HERE / "run/evidence/logs"
    ce.validate_stage_markers((logdir / "stage-status.log").read_text(encoding="utf-8"))
    ce.validate_wx_log((logdir / "wx-check.log").read_text(encoding="utf-8"))
    ce.validate_host_test_log((logdir / "host-test-vm.log").read_text(encoding="utf-8"))
    assert (logdir / "host-check.log").read_text(encoding="utf-8").strip() == "ok: check"
    assert (logdir / "host-lint.log").read_text(encoding="utf-8").strip() == "ok: 0 lint findings"
    assert (logdir / "guest-check.log").read_text(encoding="utf-8").strip() == "ok: check"
    assert (logdir / "check-emit.log").read_text(encoding="utf-8").strip() == "ok: check"
    assert re.fullmatch(
        r"ok: built guest\.vfs\.main -> .*/artifacts/guest-vfs-payload\.elf",
        (logdir / "build-guest.log").read_text(encoding="utf-8").strip())
    assert re.fullmatch(
        r"ok: built boot\.emit\.main -> .*/artifacts/boot-emit",
        (logdir / "build-emit.log").read_text(encoding="utf-8").strip())
    assert (logdir / "emit-image.log").read_text(encoding="utf-8") == ""
    assert parse_sha_lines((logdir / "artifact-sha256.txt").read_text(encoding="utf-8")) == art_hashes
    expected_emitter = (
        "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf  main.blood\n"
        "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1  package.blood\n")
    assert (logdir / "emitter-source-sha256.txt").read_text(encoding="utf-8") == expected_emitter

    qver, qstatus, status = ce.parse_qemu_status(
        (logdir / "qemu-status.txt").read_text(encoding="utf-8"))
    assert status == 80 and results.get("check_evidence") == "PASS"
    assert results.get("guest_status") == 80
    assert results.get("qemu_status") == {"qemu_version": qver, **qstatus}
    for name in ("qemu-guest64a.err", "qemu-guest64b.err", "qemu-guest96.err",
                 "qemu-guest128.err"):
        assert (logdir / name).read_bytes() == b"", f"nonempty QEMU stderr {name}"

    obs_geom = validate_attestation(attest, results, inspection, consts)

    # Cross-image static facts remain bound to stored actual-v3 evidence.
    v3 = results["actual_v3"]
    v3_res = [tuple(r) for r in v3["reserved_ranges"]]
    guest_res = [tuple(r) for r in attest["handoff"]["ranges"]]
    assert guest_res[:6] == v3_res[:6], "guest fixed handoff ranges differ from v3"
    assert [tuple(g) for g in attest["pt_stack"]["guards"]] == \
        [tuple(g) for g in v3["guard_pages"]], "guest guards differ from v3"
    wr = inspection["workspace_reservations"]
    assert wr["guest_reserved_ranges"] == [[hex(a), hex(b)] for a, b in guest_res]
    assert wr["v3_reserved_ranges"] == [[hex(a), hex(b)] for a, b in v3_res]
    assert wr["v3_absent_ground_guards"] == [[hex(a), hex(b)] for a, b in v3["guard_pages"]]
    assert wr["guest_absent_ground_guards"] == \
        [[hex(a), hex(b)] for a, b in attest["pt_stack"]["guards"]]
    assert wr["metadata_window"] == [hex(x) for x in obs_geom["metadata_tail"]]
    assert v3["metadata_window"] == obs_geom["metadata_tail_page"]
    assert wr["workspace_overlaps_reserved"] is False
    assert wr["workspace_overlaps_guards"] is False
    assert wr["workspace_overlaps_metadata_window"] is False
    assert wr["metadata_window_statically_reserved"] is False
    assert wr["guest_controls_equal_actual"] is True
    controls = ce.parse_guest_controls(guest_src)
    assert len(controls) == 8 and list(controls[:6]) == list(v3_res[:6])
    assert geometry.payload_window_controls_valid(list(controls[6:]))

    # Reused live checkers for disassembly, full inspection and runtime stack.
    validate_dis = ce.validate_disassembly(dis, layout, EXPECTED_PAYLOAD_SHA256)
    assert results.get("disassembly") == validate_dis, "stored disassembly summary drift"
    guest_actual = {
        "image_sha256": obs_geom["image_sha256"],
        "image_bytes": obs_geom["image_bytes"],
        "elf_low": obs_geom["elf_low"],
        "elf_high": obs_geom["elf_high"],
        "qemu_kernel_filename_len": EXPECTED_OBSERVED_FILENAME_LEN,
        "qemu_multiboot_metadata_start": obs_geom["metadata_start"],
        "metadata_tail": obs_geom["metadata_tail"],
        "metadata_tail_page": obs_geom["metadata_tail_page"],
        "content_end": obs_geom["content_end"],
        "workspace": [consts["WORKSPACE_BASE"], consts["WORKSPACE_END"]],
        "header": [consts["WORKSPACE_HEADER"], consts["WORKSPACE_HEADER"] + 16],
        "cell_base": consts["CELL_BASE"],
        "header_slice_base": consts["HEADER_SLICE_BASE"],
        "handoff_bootstrap_pair": attest["handoff"]["qwords_at_0x2005098"],
        "handoff_ranges": attest["handoff"]["ranges"],
        "payload_ranges": attest["payload_ranges"],
        "guard_pages": attest["pt_stack"]["guards"],
        "workspace_mapped_present": [
            r for r in attest["pt_stack"]["present_ranges"]
            if r[0] <= consts["WORKSPACE_BASE"] and consts["WORKSPACE_END"] <= r[1]],
        "geometry_ok": True,
    }
    validate_ins_out = ce.validate_inspection_output(
        inspection, EXPECTED_IMAGE_SHA256, EXPECTED_PAYLOAD_SHA256,
        EXPECTED_DISASSEMBLY_SHA256, guest_actual)
    assert results.get("inspection_before_qemu") == validate_ins_out, \
        "stored inspection summary drift"
    actual_v3_for_inspection = {
        "metadata_window": v3["metadata_window"],
        "reserved_ranges": v3["reserved_ranges"],
        "guard_pages": v3["guard_pages"],
        "stack": {"usable_entry_bytes": 16360, "rsp0_span_bytes": 16368},
    }
    validate_ins_full = ce.validate_inspection(
        inspection, layout, actual_v3_for_inspection,
        EXPECTED_PAYLOAD_SHA256, EXPECTED_IMAGE_SHA256,
        EXPECTED_DISASSEMBLY_SHA256, expected=None, guest_actual=guest_actual)
    assert validate_ins_full["workspace_overlaps_reserved"] is False
    qacct = ce.validate_qemu_stack(status, layout, {}, dis)
    assert results.get("stack_headroom_upper_bound_bytes") == qacct["runtime_headroom_bytes"]
    assert results.get("stack_bucket_bytes") == qacct["measured_hi"] == 8192
    assert results.get("conservative_headroom_bytes") == qacct["conservative_headroom_bytes"] == 8176
    assert results.get("static_headroom_bytes") == 8608

    # Candidate overlay/source/provenance parity (portable, read-only).
    prov = load_json(overlay_prov_path)
    prov_manifest = parse_sha_lines(overlay_manifest_path.read_text(encoding="utf-8"))
    assert prov["overlay_files"] == prov_manifest
    assert set(prov_manifest) == set(C.overlay_source_files(CANDIDATE))
    for rel, digest in prov_manifest.items():
        assert sha(CANDIDATE / rel) == digest, f"candidate overlay provenance drift: {rel}"
    for rel, want in C.FROZEN_SOURCE_ANCHORS.items():
        assert sha(CANDIDATE / rel) == want, f"candidate source anchor drift: {rel}"
    pins = parse_sha_lines(
        (CANDIDATE / "provenance/inputs.sha256").read_text(encoding="utf-8"))
    for key, digest in results["input_hashes"].items():
        if key.startswith("boot/vfs-guest-v1/"):
            rel = key[len("boot/vfs-guest-v1/"):]
            assert sha(CANDIDATE / rel) == digest, f"input hash drift: {key}"
        else:
            assert pins.get(key) == digest, f"external input pin drift: {key}"
    prior_manifest = CANDIDATE / "evidence/prior-attempt-20/MANIFEST.json"
    assert sha(prior_manifest) == EXPECTED_PRIOR_MANIFEST_FILE_SHA256
    prior = load_json(prior_manifest)
    for rel, digest in prior["files"].items():
        assert sha(CANDIDATE / "evidence/prior-attempt-20" / rel) == digest, \
            f"frozen prior evidence drift: {rel}"
    # Snapshot PROVENANCE status fields are historical pre-attempt-4 text because
    # runtime-tested scripts/tests stay byte-identical; publication docs carry the
    # explicit superseding publication-profile note, and evidence/attempt4 binds
    # the actual attempt-4 PASS + rerun.
    assert prov["runtime"]["fresh_gated_reproduction"] == "pending"
    assert prov["runtime"]["independent_review"] == "pending"
    assert prov["runtime"]["publication"] == "pending"
    for doc_rel in ("README.md", "STATUS.md", "HANDOFF.md"):
        doc_text = (CANDIDATE / doc_rel).read_text(encoding="utf-8")
        assert "Publication profile note (2026-12-27)" in doc_text, \
            f"publication-profile supersession note missing in {doc_rel}"
    tested = load_json(HERE / "TESTED-SNAPSHOT.json")
    assert tested["snapshot_aggregate_sha256"] == \
        "90de2ea4b9e7ccac11c4835b20cc96ee2af76b603539a61492b4e714d2ceee50"
    assert tested["runtime_tested_input_files_unchanged"] is True
    assert len(prov["overlay_files"]) == 75

    # Evidence PROVENANCE semantic/public hash binding.
    eprov = load_json(evidence_prov_path)
    assert eprov["observed_attempt4"]["results_sha256"] == EXPECTED_RESULTS_SHA256
    assert eprov["observed_attempt4"]["image_sha256"] == EXPECTED_IMAGE_SHA256
    assert eprov["observed_attempt4"]["payload_sha256"] == EXPECTED_PAYLOAD_SHA256
    assert eprov["observed_attempt4"]["disassembly_file_sha256"] == EXPECTED_DISASSEMBLY_SHA256
    assert eprov["observed_attempt4"]["inspection_file_sha256"] == EXPECTED_INSPECTION_SHA256
    assert eprov["observed_attempt4"]["observed_qemu_kernel_filename_len"] == 93
    assert eprov["publication_boundaries"]["binaries_included"] is False
    assert eprov["publication_boundaries"]["private_pre_run_metadata_included"] is False
    assert eprov["publication_boundaries"]["live_overlay_checkers_modified_or_loosened"] is False
    assert eprov["historical_attempt3_preservation"]["preserved_copy_exists"] is True
    assert eprov["historical_attempt3_preservation"]["entry_count"] == 30
    assert eprov["historical_attempt3_preservation"]["manifest_sha256"] == \
        "4a0d4390162ad1db10fb23714725aa5c137e8bf3fa15105e89ecdd19dffc68c1"
    for rel, item in eprov["public_files"].items():
        p = HERE / rel
        assert p.is_file(), f"provenance public file missing: {rel}"
        assert sha(p) == item["public_sha256"], f"provenance public hash drift: {rel}"
    assert eprov["tested_snapshot"]["snapshot_aggregate_sha256"] == \
        "90de2ea4b9e7ccac11c4835b20cc96ee2af76b603539a61492b4e714d2ceee50"
    assert eprov["tested_snapshot"]["snapshot_file"] == "TESTED-OVERLAY-SNAPSHOT.sha256"
    validate_rerun(anchors)

    # Relocated path verification: separate from the stored observed length.
    if args.relocated_kernel_path is not None:
        reloc_path = Path(args.relocated_kernel_path)
    else:
        reloc_path = HERE / "run/artifacts/guest-vfs-image.elf"
    assert not reloc_path.exists() or args.relocated_kernel_path is not None
    reloc_len = len(str(reloc_path.resolve()))
    if reloc_len > SINGLE_PAGE_FILENAME_MAX:
        raise AssertionError(
            f"relocated path length {reloc_len} exceeds single-page filename limit "
            f"{SINGLE_PAGE_FILENAME_MAX}; metadata tail would drift from observed evidence")
    reloc_geom = geometry.derive_qemu(attest["elf32"], kernel_filename_len=reloc_len)
    assert reloc_geom["elf_low"] == obs_geom["elf_low"]
    assert reloc_geom["elf_high"] == obs_geom["elf_high"]
    assert reloc_geom["metadata_start"] == obs_geom["metadata_start"]
    assert reloc_geom["metadata_tail"] == obs_geom["metadata_tail"]
    assert reloc_geom["metadata_tail_page"] == obs_geom["metadata_tail_page"]
    validate_attested_layout(consts, reloc_geom, attest["handoff"], attest["pt_stack"],
                             attest["payload_ranges"], "relocated")
    assert inspection["workspace_reservations"]["metadata_geometry"][
        "qemu_kernel_filename_len"] == EXPECTED_OBSERVED_FILENAME_LEN
    assert results["actual_guest"]["qemu_kernel_filename_len"] == EXPECTED_OBSERVED_FILENAME_LEN

    print(f"verify_public_evidence: PASS files={len(manifest)} "
          f"observed_filename_len={EXPECTED_OBSERVED_FILENAME_LEN} "
          f"relocated_filename_len={reloc_len} "
          f"tail={hex(obs_geom['metadata_start'])}..{hex(obs_geom['metadata_tail'][1])} "
          f"guest_status={status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
