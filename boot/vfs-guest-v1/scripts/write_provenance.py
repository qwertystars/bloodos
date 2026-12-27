#!/usr/bin/env python3
"""Owning generator/checker for boot/vfs-guest-v1 public provenance metadata.

Writes `pins.json`, `PROVENANCE.json`, `provenance/inputs.sha256`, and
`provenance/overlay-files.sha256`; `--check` verifies current pins, preserved
v3/v2 files, host-mirror parity, overlay file hashes, and labels with no writes
(to the tracked overlay). No compiler, QEMU, Git, or external scratch is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

BASE = SCRIPT.parent
ROOT = C.find_checkout_root(BASE)
EVID = BASE / "evidence" / "prior-attempt-20"
EXPECTED_PRIOR_MANIFEST_SHA = (
    "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f")

SOURCE_ANCHORS = {
    "source/vfs.blood":
        "f53ba1ccc932741399f02bbd08af71d04a9c78a3d83809eb4ec7d42ddd655ed3",
    "source/guest/vfs.blood":
        "ca2fa5267104ba3085e4039340097a3e881dab4ed5e1e6023b1183d74665684c",
    "source/guest/main.blood":
        "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192",
    "source/guest/package.blood":
        "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}
HISTORICAL_ATTEMPT20_ANCHORS = {
    "source/vfs.blood":
        "41232917001b65da7b9b5b2f11c17f3e7c2f215ba5a1e93ce96bc89486c8e377",
    "source/guest/vfs.blood":
        "173dc90d91665565d2e20f60b0b31da33936a42c806fcdf2bbedd512783c4d3d",
    "source/guest/main.blood":
        "2717b5bdeeff95231737aed94d58b0aeb7a11fcd6c371c7df8a5fbcb36b22906",
    "source/guest/package.blood":
        "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}

ROLES = {
    "boot/expected-sha256sums.v3": "preserved v3 artifact pin manifest",
    "boot/out/v3/SHA256SUMS": "preserved v3 artifact manifest",
    "boot/out/v3/boot-image.elf": "preserved v3 boot image",
    "boot/out/v3/kernel-payload.elf": "preserved v3 kernel payload",
    "boot/test.sh": "preserved v3 self-gated acceptance script",
    "boot/kernel/main.blood": "preserved v3 guest main source",
    "boot/kernel/memory.blood": "preserved v3 memory mirror",
    "boot/kernel/package.blood": "preserved v3 guest package",
    "boot/hardening-fixtures/early_map_cases.json": "preserved v3 early-map JSON contract",
    "toolchain/boot_emit/main.blood": "preserved v3 boot emitter source",
    "toolchain/boot_emit/package.blood": "preserved v3 boot emitter package",
    "boot/expected-sha256sums": "preserved v2 artifact pin manifest",
    "boot/out/SHA256SUMS": "preserved v2 artifact manifest",
    "boot/out/boot-image.elf": "preserved v2 boot image",
    "boot/out/kernel-payload.elf": "preserved v2 kernel payload",
    "components/vfs/vfs.blood": "published bounded VFS component source",
    "components/vfs/vfs_tests.blood": "published host VFS test suite",
    "components/vfs/demo.blood": "published VFS host demo",
    "components/vfs/package.blood": "published VFS host package",
    "components/vfs/blood-lint.json": "published VFS lint policy",
    "components/memory/memory.blood": "published memory component source",
    "toolchain/patches/blood-freestanding.patch": "pinned freestanding compiler/std patch",
    "toolchain/scripts/provision_patched_toolchain.sh": "pinned warm toolchain provisioning script",
    "boot/tests/hardening/qemu_status.py": "published signal-safe QEMU status wrapper",
    "boot/tests/hardening/qemu_status_regression.py": "published QEMU status regression",
    "boot/tests/hardening/check_emitted_wx.py": "published emitted W^X checker",
    "coordination/scripts/heavy_job.py": "mandatory heavy-job gate",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pins_doc() -> dict:
    return {
        "schema": 1,
        "overlay": C.OVERLAY_REL,
        "description": "Published preserved v3/v2 and owner/toolchain pins; plus prior-run evidence scope.",
        "files": {
            rel: {"role": ROLES.get(rel, "pinned tracked input"), "sha256": digest}
            for rel, digest in sorted(C.INPUT_PINS.items())
        },
        "v3_pins": dict(sorted(C.PRESERVED_V3.items())),
        "v2_pins": dict(sorted(C.PRESERVED_V2.items())),
        "owner_pins": dict(sorted(C.SUPPORT_PINS.items())),
    }


def verify_frozen_prior_evidence() -> None:
    for d in (BASE / "evidence", EVID):
        if d.is_symlink() or not d.is_dir():
            raise C.OverlayError("frozen prior evidence directory missing/symlink")
    manifest_path = EVID / "MANIFEST.json"
    if manifest_path.is_symlink() or not manifest_path.is_file() or \
            sha(manifest_path) != EXPECTED_PRIOR_MANIFEST_SHA:
        raise C.OverlayError("frozen prior evidence manifest drift")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise C.OverlayError("frozen prior evidence manifest malformed")
    for rel, want in files.items():
        p = EVID / rel
        if p.is_symlink() or not p.is_file() or sha(p) != want:
            raise C.OverlayError(f"frozen prior evidence drift: {rel}")
    actual = set()
    for p in EVID.rglob("*"):
        rel = p.relative_to(EVID).as_posix()
        if p.is_symlink():
            raise C.OverlayError(f"frozen prior evidence symlink: {rel}")
        if p.is_file():
            if rel != "MANIFEST.json":
                actual.add(rel)
        elif not p.is_dir():
            raise C.OverlayError(f"frozen prior evidence non-regular entry: {rel}")
    if actual != set(files):
        raise C.OverlayError("frozen prior evidence file set drift")


def provenance_doc(overlay_hashes: dict[str, str], inputs_text: str) -> dict:
    ev_manifest = json.loads((EVID / "MANIFEST.json").read_text(encoding="utf-8")) if \
        (EVID / "MANIFEST.json").is_file() else {}
    return {
        "schema": 1,
        "namespace": "vfs-guest-v1",
        "overlay_root": C.OVERLAY_REL,
        "status": "prior-run-recorded-static-integration-verified-geometry-reservation-integrated-runtime-reproduction-pending",
        "runtime": {
            "prior_implementation_run": "recorded-sanitized (frozen gated attempt 20, own self-run)",
            "fresh_gated_reproduction": "pending",
            "independent_review": "pending",
            "publication": "pending",
            "artifacts_published": False,
            "artifact_namespace": None,
            "booted_os_claim": False,
            "kernel_vfs_enforcement_claim": False,
            "persistence_claim": False,
            "hardware_claim": False,
        },
        "evidence": {
            "prior_attempt_dir": "evidence/prior-attempt-20",
            "prior_attempt_manifest_sha256": sha(EVID / "MANIFEST.json") if
            (EVID / "MANIFEST.json").is_file() else None,
            "prior_attempt_status": ev_manifest.get("status"),
            "sanitized_prior_logs_count": sum(1 for _ in (EVID / "logs").glob("*")) if
            (EVID / "logs").is_dir() else 0,
            "lightweight_static_checks": "evidence/static-checks.txt",
            "labels": "prior-run recorded; fresh gated reproduction and independent review pending",
        },
        "source_parity": {
            "candidate_source_anchors": SOURCE_ANCHORS,
            "historical_attempt20_source_anchors": HISTORICAL_ATTEMPT20_ANCHORS,
            "historical_results_transferred_to_candidate": False,
            "reservation_ledger_integrated": True,
            "loader_geometry_integrated": True,
            "host_owner_mirrors": C.HOST_OWNER_PARITY,
            "staged_staging_dir": "staging/",
            "staging_manifest_sha256": sha(BASE / "staging" / "MANIFEST.sha256")
            if (BASE / "staging" / "MANIFEST.sha256").is_file() else None,
        },
        "preserved_v3": C.PRESERVED_V3,
        "preserved_v2": C.PRESERVED_V2,
        "upstream_owner_pins": C.SUPPORT_PINS,
        "overlay_files": overlay_hashes,
        "inputs_sha256_text": inputs_text,
        "non_claims": [
            "prior isolated guest-model gated run recorded as sanitized evidence; not an independent reproduction or review",
            "no booted OS, Linux VFS/syscall ABI, kernel enforcement, persistence, DAC/security proof, performance, or hardware claim",
            "workspace is outside v3 handoff reserved ranges; kernel/allocator integration requires owner reservation before sharing",
            "guest reserved_controls covers the full payload window statically while per-image handoff payload tails are validated against each guest ELF; candidate source anchor differs from frozen attempt-20",
            "strict pinned tracked emitter raw-0f05 scan is enforced with no local relaxation; decoded-instruction disassembly and raw-offset inspection independently verify the payload; frozen prior attempt-20 relaxation remains historical only",
            "alias-free status band 74..80 binds guest failure codes and pinned emitter safe-fault handler statuses plus canary minimum 68; #UD trap-stub immediates and compiler TRAPS table are not dynamically parsed, so future compiler/payload changes require trap-code alias validation or recorded pinned trap set",
            "reservation ledger and per-image loader geometry integrated statically; candidate ELF geometry/runtime remains unbuilt/unknown until a fresh gated run; historical attempt-20 geometry/runtime is not transferred",
            "v3/v2/legacy artifacts, pins, and boot/test.sh are preserved unchanged; no vfs-guest-v1 artifact namespace/pin is published",
        ],
    }


def render(overlay_text: str, json_data: dict) -> str:
    return json.dumps(json_data, indent=2, sort_keys=True) + "\n"


def main(argv) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv[1:])
    if args.check == args.write:
        print("usage: write_provenance.py (--write | --check)", file=sys.stderr)
        return 2
    try:
        C.verify_preserved_pins(ROOT)
        C.verify_host_parity(ROOT, BASE)
        verify_frozen_prior_evidence()
        for rel, want in SOURCE_ANCHORS.items():
            if sha(BASE / rel) != want:
                raise C.OverlayError(f"frozen source anchor drift: {rel}")
        overlay_files = {}
        for rel in C.overlay_source_files(BASE):
            overlay_files[rel] = sha(BASE / rel)
        inputs_text = "".join(f"{d}  {r}\n" for r, d in sorted(C.INPUT_PINS.items()))
        overlay_text = "".join(f"{d}  {r}\n" for r, d in sorted(overlay_files.items()))
        pins_text = render("", pins_doc())
        prov_text = render("", provenance_doc(overlay_files, inputs_text))
        if args.write:
            (BASE / "pins.json").write_text(pins_text, encoding="utf-8")
            (BASE / "PROVENANCE.json").write_text(prov_text, encoding="utf-8")
            (BASE / "provenance").mkdir(exist_ok=True)
            (BASE / "provenance" / "inputs.sha256").write_text(inputs_text, encoding="utf-8")
            (BASE / "provenance" / "overlay-files.sha256").write_text(
                overlay_text, encoding="utf-8")
            print(f"write_provenance: wrote pins/PROVENANCE ({len(overlay_files)} overlay files)")
            return 0
        for rel, text in (("pins.json", pins_text), ("PROVENANCE.json", prov_text),
                          ("provenance/inputs.sha256", inputs_text),
                          ("provenance/overlay-files.sha256", overlay_text)):
            p = BASE / rel
            if not p.is_file() or p.is_symlink() or p.read_text(encoding="utf-8") != text:
                raise C.OverlayError(f"provenance drift: {rel}")
        print(f"write_provenance: CHECK PASS ({len(overlay_files)} overlay files)")
        return 0
    except C.OverlayError as exc:
        print(f"write_provenance: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
