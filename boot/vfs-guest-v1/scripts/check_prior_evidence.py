#!/usr/bin/env python3
"""Validate the frozen sanitized prior attempt-20 evidence in this overlay.

Read-only, host-side, no build/QEMU/Git/network/external scratch. Verifies the
sanitized `evidence/prior-attempt-20/` files against MANIFEST.json and fixed
anchors, confirms no private/scratch path tokens leaked, confirms source parity
anchors match the current overlay sources, and enforces prior-run/non-claim labels.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent.parent
ROOT = BASE
while ROOT != Path("/") and not (ROOT / "components" / "vfs" / "vfs.blood").is_file():
    ROOT = ROOT.parent
EVID = BASE / "evidence" / "prior-attempt-20"

FORBIDDEN = (
    "/" + "home/",
    "sri" + "jan",
    ".bloodos/" + "private",
    ".bloodos/" + "work/",
    "team-vfs" + "-runtime",
)

EXPECTED_FILES = {
    "results.json",
    "disassembly.json",
    "inspection-before-qemu.json",
    "v3-emitter-local-relaxation.patch",
    "logs/artifact-sha256.txt",
    "logs/build-emit.log",
    "logs/build-guest.log",
    "logs/check-emit.log",
    "logs/check-evidence.log",
    "logs/disassembly-check.log",
    "logs/emit-image.log",
    "logs/guest-check.log",
    "logs/host-check.log",
    "logs/host-lint.log",
    "logs/host-test-vm.log",
    "logs/input-sha256.txt",
    "logs/inspect-before-qemu.log",
    "logs/pin-check.log",
    "logs/qemu-guest128.err",
    "logs/qemu-guest64a.err",
    "logs/qemu-guest64b.err",
    "logs/qemu-status.txt",
    "logs/stage-status.log",
    "logs/wx-check.log",
}

PUBLIC_VFS_SHA = "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184"
EXPECTED_PRIOR_MANIFEST_SHA = "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f"

# Historical frozen attempt-20 source anchors (identical to prior logs/results).
HISTORICAL_SOURCE_ANCHORS = {
    "source/vfs.blood":
        "41232917001b65da7b9b5b2f11c17f3e7c2f215ba5a1e93ce96bc89486c8e377",
    "source/guest/vfs.blood":
        "173dc90d91665565d2e20f60b0b31da33936a42c806fcdf2bbedd512783c4d3d",
    "source/guest/main.blood":
        "2717b5bdeeff95231737aed94d58b0aeb7a11fcd6c371c7df8a5fbcb36b22906",
    "source/guest/package.blood":
        "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}
# Reviewed integrated candidate anchors (reservation ledger + per-image geometry).
CANDIDATE_SOURCE_ANCHORS = {
    "source/vfs.blood":
        "f53ba1ccc932741399f02bbd08af71d04a9c78a3d83809eb4ec7d42ddd655ed3",
    "source/guest/vfs.blood":
        "ca2fa5267104ba3085e4039340097a3e881dab4ed5e1e6023b1183d74665684c",
    "source/guest/main.blood":
        "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192",
    "source/guest/package.blood":
        "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    failures: list[str] = []

    def req(ok: bool, msg: str) -> None:
        if not ok:
            failures.append(msg)

    req(not (BASE / "evidence").is_symlink() and (BASE / "evidence").is_dir(),
        "missing/symlink overlay evidence directory")
    req(not EVID.is_symlink() and EVID.is_dir(),
        "missing/symlink evidence/prior-attempt-20")
    if failures:
        print(f"check_prior_evidence: FAIL: {failures[0]}", file=sys.stderr)
        return 1
    manifest_path = EVID / "MANIFEST.json"
    req(manifest_path.is_file(), "missing prior evidence MANIFEST.json")
    if failures:
        print(f"check_prior_evidence: FAIL: {failures[0]}", file=sys.stderr)
        return 1
    req(not manifest_path.is_symlink() and sha(manifest_path) == EXPECTED_PRIOR_MANIFEST_SHA,
        "prior evidence MANIFEST.json hash drift (not the frozen attempt-20 manifest)")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    req(manifest.get("schema") == 1, "manifest schema drift")
    req(manifest.get("overlay") == "boot/vfs-guest-v1", "manifest overlay drift")
    req(manifest.get("status") == "prior-implementation-run-not-independent-reproduction",
        "manifest status must distinguish prior run from independent reproduction")
    labels = manifest.get("labels", {})
    req(labels.get("independent_reproduction") == "pending",
        "independent reproduction label must be pending")
    req(labels.get("publication") == "pending", "publication label must be pending")
    for key in ("booted_os", "kernel_vfs_enforcement", "persistence",
                "security_proof", "hardware"):
        req(labels.get(key) is False, f"label {key} must be false")
    req("prior" in labels.get("run_scope", "") and "self-run" in labels.get("run_scope", ""),
        "run scope must label prior self-run evidence")

    files = manifest.get("files", {})
    req(set(files) == EXPECTED_FILES,
        f"prior evidence file set drift: {sorted(set(files) ^ EXPECTED_FILES)}")
    for rel, want in files.items():
        p = EVID / rel
        req(p.is_file() and not p.is_symlink() and sha(p) == want,
            f"prior evidence hash/file drift: {rel}")

    # Actual files on disk must be exactly manifest files + MANIFEST.json, no symlinks
    # and no non-regular entries (FIFO/socket/device).
    actual = set()
    for p in sorted(EVID.rglob("*")):
        rel = p.relative_to(EVID).as_posix()
        if p.is_symlink():
            failures.append(f"symlink in prior evidence: {rel}")
            continue
        if p.is_file():
            if rel != "MANIFEST.json":
                actual.add(rel)
        elif not p.is_dir():
            failures.append(f"non-regular entry in prior evidence: {rel}")
        if p.name == "__pycache__" or p.suffix == ".pyc":
            failures.append(f"python artifact in prior evidence: {rel}")
    req(actual == set(files), f"extra/missing files in prior evidence: {sorted(actual ^ set(files))}")

    for rel in ("results.json", "disassembly.json",
                "inspection-before-qemu.json", "MANIFEST.json"):
        p = EVID / rel
        if not p.is_file() or p.is_symlink():
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        req(isinstance(data, dict), f"invalid JSON object {rel}")
    for p in sorted(EVID.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for bad in FORBIDDEN:
            req(bad not in text, f"forbidden token {bad!r} leaked in prior evidence {p.name}")

    results = json.loads((EVID / "results.json").read_text(encoding="utf-8"))
    inspection = json.loads((EVID / "inspection-before-qemu.json").read_text(encoding="utf-8"))
    dis = json.loads((EVID / "disassembly.json").read_text(encoding="utf-8"))

    req(results.get("check_evidence") == "PASS", "prior check_evidence status drift")
    req(results.get("guest_status") == 80, "prior guest status drift (expected 80)")
    qs = results.get("qemu_status", {})
    req(qs.get("guest64a") == "exit:161" and qs.get("guest64b") == "exit:161"
        and qs.get("guest128") == "exit:161",
        "prior QEMU repeated exit:161 status drift")
    req(str(qs.get("qemu_version", "")).startswith("QEMU emulator version 10.2.1"),
        "prior QEMU version pin drift")
    req(results.get("stack_bucket_bytes") == 8192, "prior stack bucket drift")
    req(results.get("stack_headroom_upper_bound_bytes") == 8176, "prior headroom drift")
    req(results.get("stack_available_bytes") == 16368, "prior stack available drift")
    req(results.get("v3_emitted_wx_static_check") is True, "prior W^X check drift")
    req(results.get("published_vfs_pin") == PUBLIC_VFS_SHA,
        "prior published VFS pin drift")
    input_hashes = results.get("input_hashes", {})
    req(isinstance(input_hashes, dict) and
        input_hashes.get("components/vfs/vfs.blood") == PUBLIC_VFS_SHA,
        "prior published owner input hash drift")
    req(input_hashes.get("<frozen-lane-stage>/source/vfs.blood") ==
        HISTORICAL_SOURCE_ANCHORS["source/vfs.blood"],
        "prior adapted VFS input hash drift")
    dasm = results.get("disassembly", {})
    req(dasm.get("decoded_syscall_instructions") == 0, "prior decoded syscall count drift")
    req(dasm.get("function_count") == 95 and dasm.get("reachable_function_count") == 81,
        "prior function count drift")
    req(dasm.get("max_frame_bytes") == 2256 and dasm.get("max_reachable_frame_bytes") == 2256,
        "prior max frame drift")
    req(dasm.get("reachable_stack_sum_upper_bound_bytes") == 7744,
        "prior stack upper bound drift")
    req(dasm.get("max_reachable_copy_loop_bytes") == 1024, "prior copy loop drift")
    req(dasm.get("raw_0f05_noninstruction_offsets") == [], "prior raw 0f05 list drift")
    req(dasm.get("cyclic_call_edges_skipped") is False, "prior cyclic edge label drift")
    art = results.get("artifact_hashes", {})
    req(art.get("boot-emit") ==
        "b8b3663bb99ffbd8c192651412bf95216a9374c3b244623a248572bbb2f079cb",
        "prior relaxed boot-emit hash drift")
    req(art.get("guest-vfs-image.elf") ==
        "72d0b67d76ef227db7cfb5ad15627a7df89fa68050fa9cb114be18be9ef800dc",
        "prior image hash drift")
    req(art.get("guest-vfs-payload.elf") ==
        "1792f28899d9790079abc9daefa0f2185b876ae089610d55e7f5a370a072c002",
        "prior payload hash drift")
    req(art.get("disassembly.json") ==
        "575298a903f2cdbf1da4ea4ec6e4671f14e06c39003e48315b809cf35d20c2ac",
        "prior disassembly.json hash drift")
    ws = results.get("workspace", {})
    req(ws.get("base") == "0x2008000" and ws.get("end") == "0x200f000"
        and ws.get("bytes") == 28672 and ws.get("cell_base") == "0x02008100"
        and ws.get("slice_header") == "0x2008000" and ws.get("bounds_checked") is True,
        "prior workspace anchors drift")

    req(inspection.get("pass") is True, "prior inspection must pass")
    req(inspection.get("decoded_syscall_instructions") == 0, "prior inspection syscall drift")
    wr = inspection.get("workspace_reservations", {})
    req(wr.get("workspace_overlaps_reserved") is False
        and wr.get("workspace_overlaps_guards") is False
        and wr.get("guest_controls_equal_actual") is True,
        "prior inspection workspace/guard exclusion anchors drift")
    sh = inspection.get("slice_and_header", {})
    req(sh.get("direct_bitmap_writes") == 0, "prior direct bitmap writes drift")
    req(inspection.get("stack", {}).get("reachable_stack_sum_upper_bound_bytes") == 7744,
        "prior inspection stack upper bound drift")
    gen = inspection.get("generated_copies", {})
    req(gen.get("max_reachable_copy_loop_bytes") == 1024
        and gen.get("whole_vfs_scale_reachable") == [],
        "prior inspection copy-loop anchors drift")
    req(dis.get("pass") is True and dis.get("decoded_syscall_instructions") == 0,
        "prior disassembly report pass/syscall drift")
    req(dis.get("max_reachable_frame_bytes") == 2256
        and dis.get("reachable_stack_sum_upper_bound_bytes") == 7744
        and dis.get("max_reachable_copy_loop_bytes") == 1024
        and dis.get("schema") == 2,
        "prior disassembly report anchors drift")
    req(dis.get("payload_sha256") == art.get("guest-vfs-payload.elf"),
        "prior disassembly payload hash mismatch")
    req(dis.get("limits") == json.loads(
        (BASE / "fixtures" / "layout.json").read_text(encoding="utf-8"))["disassembly_limits"],
        "prior disassembly limits differ from current pinned layout limits")

    # Historical log anchors stay bound to attempt-20 bytes; current candidate
    # anchors are checked separately and never inherit those historical results.
    log_inputs = {}
    for line in (EVID / "logs" / "input-sha256.txt").read_text(encoding="utf-8").splitlines():
        if line.strip():
            d, k = line.split(None, 1)
            log_inputs[k.strip()] = d
    for rel, want in HISTORICAL_SOURCE_ANCHORS.items():
        key = f"<frozen-lane-stage>/{rel}"
        req(log_inputs.get(key) == want, f"prior input log source anchor drift: {rel}")
    for rel, want in CANDIDATE_SOURCE_ANCHORS.items():
        req(sha(BASE / rel) == want,
            f"candidate source anchor drift vs reviewed integration: {rel}")
    for rel in ("source/vfs.blood", "source/guest/vfs.blood", "source/guest/main.blood"):
        req(CANDIDATE_SOURCE_ANCHORS[rel] != HISTORICAL_SOURCE_ANCHORS[rel],
            f"candidate source unexpectedly identical to historical anchor: {rel}")
    current_workspace = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
    req("WORKSPACE_BASE: u64 = 0x02020000u64" in current_workspace
        and "METADATA_WINDOW_START: u64 = 0x02014000u64" in current_workspace,
        "candidate source lacks integrated reservation/geometry constants")
    req(results.get("workspace", {}).get("base") == "0x2008000"
        and results.get("workspace", {}).get("end") == "0x200f000",
        "frozen prior workspace drift (historical values only)")

    patch = (EVID / "v3-emitter-local-relaxation.patch").read_text(encoding="utf-8")
    req("Local experiment: raw 0f05 byte scan disabled" in patch
        and "-    // Freestanding guest invariant: no Linux syscall opcode" in patch,
        "prior frozen emitter local relaxation patch drift")
    req(sha(ROOT / "toolchain" / "boot_emit" / "main.blood") ==
        "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
        "tracked v3 emitter pin unchanged requirement failed")
    req(not (ROOT / "boot" / "out" / "vfs-guest-v1").exists()
        and not (ROOT / "boot" / "expected-sha256sums.vfs-guest-v1").exists(),
        "overlay must not publish an artifact namespace/pin namespace")

    if failures:
        for f in failures[:20]:
            print(f"check_prior_evidence: FAIL: {f}", file=sys.stderr)
        return 1
    print("check_prior_evidence: PASS prior-run=recorded candidate-source=integrated "
          "historical-results-transferred=false independent-reproduction=pending "
          "publication=pending")
    return 0


if __name__ == "__main__":
    sys.exit(main())
