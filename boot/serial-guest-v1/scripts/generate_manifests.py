#!/usr/bin/env python3
"""Generate the tracked serial-guest-v1 overlay manifests and public provenance record.

Owns only generated files under boot/serial-guest-v1/{provenance,PROVENANCE.json}; never
modifies artifacts, pins, staged source or the rest of the checkout.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_common import (  # noqa: E402
    DRIVER_SHA,
    LEGACY_FILES,
    LEGACY_PIN_SHA,
    SERIAL_V1_FILES,
    SERIAL_V1_PIN_SHA,
    V2_FILES,
    V2_PIN_SHA,
    V3_FILES,
    V3_PIN_SHA,
    expected_input_relpaths,
    sha_file,
    sha_bytes,
)


def main() -> int:
    here = Path(__file__).resolve().parent
    base = here.parent
    root = here.parents[2]
    if base != root / "boot/serial-guest-v1":
        raise SystemExit("unexpected overlay location")
    if not (base / "README.md").is_file():
        raise SystemExit("README.md is required before generating manifests")

    overlay_files: list[tuple[str, str]] = []
    for p in sorted((base / "overlay").rglob("*")):
        if p.is_symlink():
            raise SystemExit(f"symlink rejected in overlay: {p}")
        if p.is_file():
            overlay_files.append((sha_file(p), p.relative_to(base).as_posix()))
    overlay_manifest = base / "provenance/overlay-files.sha256"
    overlay_manifest.write_text(
        "".join(f"{digest}  {rel}\n" for digest, rel in sorted(overlay_files, key=lambda x: x[1])),
        encoding="utf-8",
    )

    input_paths = sorted(expected_input_relpaths(root, base))
    input_rows: list[tuple[str, str]] = []
    for rel in input_paths:
        p = root / rel
        if p.is_symlink() or not p.is_file() or ".bloodos" in Path(rel).parts:
            raise SystemExit(f"unsafe or missing input: {rel}")
        input_rows.append((sha_file(p), rel))
    inputs_manifest = base / "provenance/inputs.sha256"
    inputs_manifest.write_text(
        "".join(f"{digest}  {rel}\n" for digest, rel in sorted(input_rows, key=lambda x: x[1])),
        encoding="utf-8",
    )

    art = base / "artifacts"
    pin = base / "expected-sha256sums.serial-guest-v1"
    prov = {
        "schema": 1,
        "type": "serial_guest_v1_overlay_provenance",
        "artifact_namespace": "serial-guest-v1",
        "date": "2026-12-27",
        "tracked_overlay_path": "boot/serial-guest-v1",
        "artifact_hashes": {
            name: sha_file(art / name) for name in ("boot-image.elf", "kernel-payload.elf")
        },
        "manifest_sha256": sha_file(art / "SHA256SUMS"),
        "pin_file_sha256": sha_file(pin),
        "overlay_manifest_sha256": sha_file(overlay_manifest),
        "inputs_manifest_sha256": sha_file(inputs_manifest),
        "published_driver": {
            "path": "components/serial/serial.blood",
            "sha256": DRIVER_SHA,
            "component_model_published_commit": "cec1ce7",
            "independent_model_verification_commit": "8ab3163",
            "role": "unchanged published driver logic mirrored byte-for-byte; warm-toolchain compiled Blood guest drives it through a bounded COM1-only RPC mailbox",
        },
        "preserved_versions": {
            "v3": {
                "pin_sha256": V3_PIN_SHA,
                "manifest_sha256": V3_PIN_SHA,
                "artifacts": V3_FILES,
            },
            "v2": {
                "pin_sha256": V2_PIN_SHA,
                "manifest_sha256": V2_PIN_SHA,
                "artifacts": V2_FILES,
            },
            "legacy_v1": {
                "manifest_sha256": LEGACY_PIN_SHA,
                "artifacts": LEGACY_FILES,
            },
        },
        "intended_isolated_layout": {
            "artifact_out_dir": "boot/out/serial-guest-v1",
            "pin_file": "boot/expected-sha256sums.serial-guest-v1",
            "manifest": "boot/out/serial-guest-v1/SHA256SUMS",
            "namespace_checker": "boot/tests/hardening/check_serial_v1_artifact.py",
            "versioned_boot_script": "boot/test.sh with BLOODOS_BOOT_ARTIFACT_VERSION=serial-guest-v1",
        },
        "warm_toolchain_pins_from_frozen_publication": {
            "cold_build": False,
            "blood_sha256": "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749",
            "std_store_sysroot_sha256": "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc",
            "patch_sha256": "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0",
            "source_tarball_sha256": "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178",
        },
        "frozen_publication_evidence": {
            "date": "2026-12-27",
            "kind": "self-run warm-toolchain gated isolated QEMU/emulator acceptance (not independent review)",
            "artifact_reproducibility": "fresh isolated A/B builds matched byte-for-byte and equal these published artifacts",
            "strict_acceptance": "91 passed / 0 failed for serial-guest-v1 with namespace/pin separation and preserved v3 pins untouched",
            "controls": "21/21 serial/QEMU boundary, exhaustion, ack and fatal controls; exact 146-byte CRLF COM1 capture; full 261-byte RPC loop and Read/Write mailbox arm checks",
            "public_evidence_paths": [
                "evidence/SUMMARY.md",
                "evidence/com1-capture.log",
                "evidence/mailbox-read-arm-disasm.txt",
                "evidence/mailbox-write-arm-disasm.txt",
            ],
        },
        "commands": {
            "lightweight_staging": "python3 -B boot/serial-guest-v1/scripts/stage_isolated.py --stage-dir .bloodos/tmp/serial-guest-v1-stage",
            "lightweight_verification": "python3 -B boot/serial-guest-v1/scripts/verify_overlay.py",
            "gated_full_reproduction": "boot/serial-guest-v1/scripts/reproduce.sh .bloodos/tmp/serial-guest-v1-repro",
        },
        "non_claims": [
            "QEMU emulator and warm pinned toolchain evidence only; no physical hardware, UART/baud/timing, IRQ/FIFO/DMA, booted OS, concurrency/preemption, or cold toolchain rebuild claim",
            "Frozen acceptance was self-run, not independent review",
            "Standalone overlay is not auto-applied to tracked boot v3/v2 files, profiles or historical evidence",
        ],
        "remaining_limits": [
            "No cold provisioning/build from tarball+patch in this publication",
            "Guest-side COM1 invalid-port fatal is statically checked and unreachable through fixed Config.com1()/validated driver offsets; no dynamic guest-side invalid-port injection",
            "100000-poll slow/stuck UART timeout is source/static bounded; exhaustion controls cover guest and emitter caps, but no live slow-UART timeout run exists",
            "Staged verification/boot/v3/verify_static.py retains boot/out/v3 default paths/pin; authoritative full-loop static check is scripts/verify_serial_v1_evidence.py",
            "mailbox_abi.json status retains source-draft wording while artifacts are warm-toolchain QEMU verified",
            "scripts/reproduce.sh full gated reproduction was not executed by the authoring task (syntax/static staging only); frozen publication evidence documents the analogous gated run",
        ],
    }
    prov_path = base / "PROVENANCE.json"
    prov_path.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if sha_file(pin) != SERIAL_V1_PIN_SHA or sha_bytes((art / "SHA256SUMS").read_bytes()) != SERIAL_V1_PIN_SHA:
        raise SystemExit("artifact manifest/pin hash drift while generating provenance")
    print(f"wrote {len(overlay_files)} overlay entries, {len(input_rows)} input entries, PROVENANCE.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
