#!/usr/bin/env python3
"""Owning generator for map-guest-v1 version-separated manifests and provenance.

Owns only generated public metadata under boot/map-guest-v1/:
  pins.json, STAGE_MANIFEST.json, PROVENANCE.json,
  provenance/overlay-files.sha256, provenance/inputs.sha256.
Never writes preserved v3/v2 paths or any other checkout file.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

BASE = SCRIPT.parent
ROOT = C.find_checkout_root(BASE)

FIXTURE_CONTRACT = {
    "cases": 21,
    "qemu_fixtures": 20,
    "offline_only": ["info_above_window_but_mapped"],
    "rejection_classes": 15,
    "unreachable_advertised_class": "EARLY_INFO_INVALID",
    "accept_exit": 97,
    "rejection_exits": [
        161, 163, 165, 167, 169, 171, 173, 175, 177,
        179, 183, 185, 187, 189, 191,
    ],
    "live_multiboot_control_exit": 85,
    "live_multiboot_control_ram": ["64M", "96M", "128M"],
    "qemu_fixture_ram": ["64M", "96M"],
}

RUNTIME_EVIDENCE_DIR = BASE / "evidence" / "runtime"
RUNTIME_EVIDENCE_REL = "evidence/runtime"

NON_CLAIMS = [
    "lightweight static/host-side checks plus archived own-check gated warm QEMU/emulator evidence and independent static/runtime artifact review; the publication pass did not rerun builds or QEMU",
    "runtime evidence is QEMU 10.2.1/SeaBIOS/isa-debug-exit emulator evidence with fixed synthetic maps and warm pinned toolchain only; one case is offline-only",
    "no booted-OS, physical hardware, loader-enforcement, Ubuntu compatibility, security, performance, or release claim",
    "no map-guest-v1 artifact namespace or pin file is published by this overlay",
    "offline-only info_above_window_but_mapped case is excluded from the 20-row QEMU fixture manifest and QEMU statuses",
    "preserved v3/v2 sources, artifacts, and pins are unchanged and read-only inputs",
]


def pins_doc() -> dict:
    return {
        "schema": 1,
        "namespace": "map-guest-v1",
        "description": "Published v3/v2 presets and owner/toolchain pins for the standalone early-map guest overlay; all inputs are public tracked files.",
        "preserved_versions": {
            "v3": {
                "pin_manifest": "boot/expected-sha256sums.v3",
                "artifact_manifest": "boot/out/v3/SHA256SUMS",
                "artifacts": {
                    "boot-image.elf": C.PRESERVED_V3["boot/out/v3/boot-image.elf"],
                    "kernel-payload.elf": C.PRESERVED_V3["boot/out/v3/kernel-payload.elf"],
                },
                "pin_sha256": C.PRESERVED_V3["boot/expected-sha256sums.v3"],
            },
            "v2": {
                "pin_manifest": "boot/expected-sha256sums",
                "artifact_manifest": "boot/out/SHA256SUMS",
                "artifacts": {
                    "boot-image.elf": C.PRESERVED_V2["boot/out/boot-image.elf"],
                    "kernel-payload.elf": C.PRESERVED_V2["boot/out/kernel-payload.elf"],
                },
                "pin_sha256": C.PRESERVED_V2["boot/expected-sha256sums"],
            },
        },
        "intended_overlay_namespace": {
            "overlay_root": C.OVERLAY_REL,
            "candidate_artifact_namespace_unpublished": "boot/out/map-guest-v1",
            "candidate_pin_file_unpublished": "boot/expected-sha256sums.map-guest-v1",
        },
        "files": {
            rel: {"sha256": digest, "role": C.PIN_ROLES[rel]}
            for rel, digest in sorted(C.INPUT_PINS.items())
        },
        "gate_pin_separation": C.gate_pin_separation(),
    }


def runtime_evidence() -> dict:
    if RUNTIME_EVIDENCE_DIR.is_symlink() or not RUNTIME_EVIDENCE_DIR.is_dir():
        raise C.OverlayError("missing archived runtime evidence directory")
    files: dict[str, dict] = {}
    for p in sorted(RUNTIME_EVIDENCE_DIR.rglob("*")):
        if p.is_dir() and not p.is_symlink():
            continue
        rel = p.relative_to(BASE).as_posix()
        if p.is_symlink() or not p.is_file():
            raise C.OverlayError(f"runtime evidence missing/symlink: {rel}")
        data = p.read_bytes()
        files[rel] = {"sha256": C.sha_bytes(data), "bytes": len(data)}
    if not files:
        raise C.OverlayError("archived runtime evidence directory is empty")
    return {
        "directory": RUNTIME_EVIDENCE_REL,
        "binding": "SHA-256 and byte size of archived sanitized evidence computed by the owning generator; exact tested runtime input hashes are recorded in evidence/runtime/input-sha256.txt",
        "files": files,
    }


def stage_manifest(entries: list[dict]) -> dict:
    return {
        "schema": 1,
        "namespace": "map-guest-v1",
        "overlay_root": C.OVERLAY_REL,
        "preserved_v3": C.PRESERVED_V3,
        "preserved_v2": C.PRESERVED_V2,
        "version_separation": {
            "artifacts_published": False,
            "runtime_state": "gated-own-check-evidence-recorded",
        },
        "fixture_contract": FIXTURE_CONTRACT,
        "entries": entries,
        "entry_count": len(entries),
        "commands": {
            "lightweight_verification": "python3 -B boot/map-guest-v1/scripts/verify_overlay.py",
            "clean_staging": "python3 -B boot/map-guest-v1/scripts/stage.py --stage-dir .bloodos/work/team-map-final/stage",
            "gated_acceptance": "python3 -B coordination/scripts/heavy_job.py run -- ./boot/map-guest-v1/scripts/gated_acceptance.sh",
        },
        "non_claims": NON_CLAIMS,
    }


def provenance_doc(overlay_manifest_sha: str, inputs_manifest_sha: str,
                   stage_manifest_sha: str, pins_sha: str,
                   overlay_hashes: dict[str, str], entries: list[dict]) -> dict:
    return {
        "schema": 1,
        "namespace": "map-guest-v1",
        "overlay_root": C.OVERLAY_REL,
        "status": "lightweight-static-plus-gated-own-check-runtime-evidence",
        "runtime": {
            "state": "gated-own-check-evidence-recorded",
            "artifacts_published": False,
            "artifact_namespace": None,
            "intended_artifact_namespace": "boot/out/map-guest-v1",
            "intended_pin_file": "boot/expected-sha256sums.map-guest-v1",
            "independent_review": "archived-independent-static-runtime-artifact-review-pass",
            "evidence_mode": "archived sanitized own-check gated warm QEMU 10.2.1/SeaBIOS/isa-debug-exit emulator run; publication pass did not rerun builds or QEMU",
            "exact_tested_inputs": "evidence/runtime/input-sha256.txt records exact gated-run input hashes; archived runtime source/helper inputs other than the separately pinned historical gate/tooling input match the published tree byte-for-byte, while generated PROVENANCE.json/STAGE_MANIFEST.json/STAGE_SHA256SUMS were regenerated after the run to record this evidence; the archived coordination/scripts/heavy_job.py tested hash remains historical evidence and the current gate/tooling pin is recorded separately",
        },
        "gate_pin_separation": C.gate_pin_separation(),
        "source_origin": {
            "description": "self-contained public-safe opt-in overlay integrating the independently reviewed additive v4 early-map candidate; no private sibling tree is read at runtime",
            "preserved_versions_untouched": ["v3", "v2"],
        },
        "preserved_v3": C.PRESERVED_V3,
        "preserved_v2": C.PRESERVED_V2,
        "fixture_contract": FIXTURE_CONTRACT,
        "generated_manifests": {
            "pins.json": pins_sha,
            "STAGE_MANIFEST.json": stage_manifest_sha,
            "provenance/overlay-files.sha256": overlay_manifest_sha,
            "provenance/inputs.sha256": inputs_manifest_sha,
        },
        "overlay_files": overlay_hashes,
        "runtime_evidence": runtime_evidence(),
        "overlay_entry_count": len(entries),
        "commands": {
            "lightweight_verification": "python3 -B boot/map-guest-v1/scripts/verify_overlay.py",
            "clean_staging": "python3 -B boot/map-guest-v1/scripts/stage.py --stage-dir .bloodos/work/team-map-final/stage",
            "gated_acceptance": "python3 -B coordination/scripts/heavy_job.py run -- ./boot/map-guest-v1/scripts/gated_acceptance.sh",
        },
        "non_claims": NON_CLAIMS,
    }


def expected_docs(root: Path = ROOT, base: Path = BASE) -> dict[str, str]:
    C.verify_preserved_pins(root)
    files = C.overlay_source_files(base)
    if "pins.json" not in files:
        files = sorted(files + ["pins.json"])
    for rel in files:
        p = base / rel
        if rel == "pins.json" and not p.exists() and not p.is_symlink():
            continue
        if p.is_symlink() or not p.is_file():
            raise C.OverlayError(f"overlay file missing/symlink: {rel}")
    # pins.json is emitted before computing entries so it is itself pinned.
    pins_text = json.dumps(pins_doc(), indent=2, sort_keys=True) + "\n"
    pins_sha = C.sha_bytes(pins_text.encode("utf-8"))
    entries = []
    overlay_hashes: dict[str, str] = {}
    overlay_lines: list[str] = []
    stage_lines: list[str] = []
    for rel in files:
        p = base / rel
        if rel == "pins.json":
            data = pins_text.encode("utf-8")
            digest = pins_sha
        else:
            data = p.read_bytes()
            digest = C.sha_bytes(data)
        raw_mode = p.stat().st_mode if p.exists() else 0o644
        mode = 0o755 if (raw_mode & 0o111) else 0o644
        entries.append({
            "path": rel,
            "action": "add",
            "sha256": digest,
            "bytes": len(data),
            "mode": mode,
        })
        overlay_hashes[rel] = digest
        overlay_lines.append(f"{digest}  {rel}\n")
        stage_lines.append(f"{digest}  {C.OVERLAY_REL}/{rel}\n")
    stage = stage_manifest(entries)
    stage_text = json.dumps(stage, indent=2, sort_keys=True) + "\n"
    stage_sha = C.sha_bytes(stage_text.encode("utf-8"))
    inputs_text = "".join(
        f"{digest}  {rel}\n" for rel, digest in sorted(C.INPUT_PINS.items())
    )
    inputs_sha = C.sha_bytes(inputs_text.encode("utf-8"))
    overlay_manifest_text = "".join(overlay_lines)
    overlay_manifest_sha = C.sha_bytes(overlay_manifest_text.encode("utf-8"))
    prov_text = json.dumps(
        provenance_doc(overlay_manifest_sha, inputs_sha, stage_sha, pins_sha,
                       overlay_hashes, entries),
        indent=2,
        sort_keys=True,
    ) + "\n"
    return {
        "pins.json": pins_text,
        "STAGE_MANIFEST.json": stage_text,
        "PROVENANCE.json": prov_text,
        "provenance/overlay-files.sha256": overlay_manifest_text,
        "provenance/inputs.sha256": inputs_text,
        "STAGE_SHA256SUMS": "".join(stage_lines),
    }


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("--check", "--write"):
        print("usage: generate_manifests.py [--check|--write]", file=sys.stderr)
        return 2
    check = sys.argv[1] == "--check"
    try:
        docs = expected_docs()
    except (C.OverlayError, KeyError, OSError) as exc:
        print(f"generate_manifests_FAIL: {exc}", file=sys.stderr)
        return 1
    if check:
        for rel, text in docs.items():
            p = BASE / rel
            if p.is_symlink() or not p.is_file():
                print(f"generate_manifests_FAIL: missing {rel}", file=sys.stderr)
                return 1
            if p.read_text(encoding="utf-8") != text:
                print(f"generate_manifests_FAIL: stale manifest {rel}", file=sys.stderr)
                return 1
        stage = json.loads(docs["STAGE_MANIFEST.json"])
        print(f"generate_manifests_ok: {stage['entry_count']} entries, "
              f"21 cases/20 QEMU fixtures, preserved v3={len(C.PRESERVED_V3)} v2={len(C.PRESERVED_V2)}")
        return 0
    for rel, text in docs.items():
        p = BASE / rel
        if p.exists() and p.is_symlink():
            print(f"generate_manifests_FAIL: refusing symlink {rel}", file=sys.stderr)
            return 1
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    print(f"wrote_manifests: {len(docs)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
