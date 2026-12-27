#!/usr/bin/env python3
"""Import and sanitize the frozen prior attempt-20 evidence into this overlay.

This command is intentionally explicit: it reads a preserved frozen lane evidence
directory (passed by --source) and writes only sanitized, public-safe copies under
this overlay's `evidence/prior-attempt-20/`. It does not build, compile, run QEMU,
touch Git, or depend on a sibling lane at runtime. The sanitized copies are labelled
prior implementation-run evidence; they are not independent reproduction.

Usage (from checkout root):
  python3 -B boot/vfs-guest-v1/scripts/import_prior_evidence.py \
      --source <preserved-attempt-20-lane-dir> \
      --out boot/vfs-guest-v1/evidence/prior-attempt-20
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

OVERLAY_REL = "boot/vfs-guest-v1"
DEFAULT_OUT_REL = f"{OVERLAY_REL}/evidence/prior-attempt-20"

FORBIDDEN = (
    "/" + "home/",
    "sri" + "jan",
    ".bloodos/" + "work/",
    "team-vfs" + "-runtime",
    ".bloodos/" + "private",
)

# Sanitization order matters: handle the <checkout>-prefixed form first.
SANITIZERS = (
    (re.compile(r"<checkout>/\.bloodos/work/[^/\s\"']+/stage/[^/\s\"']+"),
     "<frozen-lane-stage>"),
    (re.compile(r"\.bloodos/work/[^/\s\"']+/stage/[^/\s\"']+"),
     "<frozen-lane-stage>"),
    (re.compile(r"<checkout>/\.bloodos/work/[^/\s\"']+"),
     "<frozen-lane-scratch>"),
    (re.compile(r"\.bloodos/work/[^/\s\"']+"),
     "<frozen-lane-scratch>"),
    (re.compile(re.escape("/" + "home/") + r"[^/\s\"']+"), "<home>"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sanitize(text: str) -> str:
    for rx, repl in SANITIZERS:
        text = rx.sub(repl, text)
    for bad in FORBIDDEN:
        if bad in text:
            raise SystemExit(f"import_prior_evidence: unsanitized forbidden token {bad!r}")
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--out", default=DEFAULT_OUT_REL)
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[3]
    out = Path(args.out)
    if not out.is_absolute():
        out = root / out
    out = out.resolve()
    if not (out == root / OVERLAY_REL / "evidence" / "prior-attempt-20"):
        raise SystemExit("import_prior_evidence: --out must be the overlay prior-attempt-20 evidence dir")
    src = Path(args.source).resolve()
    logs = src / "evidence" / "logs"
    if not logs.is_dir() or not (src / "evidence" / "results.json").is_file():
        raise SystemExit("import_prior_evidence: --source lacks frozen attempt evidence/logs")

    if out.exists():
        shutil.rmtree(out)
    (out / "logs").mkdir(parents=True, exist_ok=True)

    written: dict[str, str] = {}

    def write(rel: str, text: str) -> None:
        data = sanitize(text).encode("utf-8")
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        written[rel] = sha256_bytes(data)

    for p in sorted(logs.iterdir()):
        if p.is_file():
            write(f"logs/{p.name}", p.read_text(encoding="utf-8"))
    write("results.json", (src / "evidence" / "results.json").read_text(encoding="utf-8"))
    for rel in ("disassembly.json", "inspection-before-qemu.json"):
        write(rel, (src / "artifacts" / rel).read_text(encoding="utf-8"))
    patch = src / "evidence" / "v3-emitter-local-relaxation.patch"
    if patch.is_file():
        write("v3-emitter-local-relaxation.patch", patch.read_text(encoding="utf-8"))

    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    inspection = json.loads((out / "inspection-before-qemu.json").read_text(encoding="utf-8"))
    disassembly = json.loads((out / "disassembly.json").read_text(encoding="utf-8"))
    manifest = {
        "schema": 1,
        "overlay": OVERLAY_REL,
        "status": "prior-implementation-run-not-independent-reproduction",
        "source_label": "frozen prior isolated VFS runtime gated attempt 20 (gate-20.log)",
        "sanitization": {
            "frozen_lane_stage_paths": "<frozen-lane-stage>",
            "frozen_lane_scratch_paths": "<frozen-lane-scratch>",
            "host_home_paths": "<home>",
            "note": "Only path strings were replaced; hashes, statuses, and numerical evidence are unchanged.",
        },
        "labels": {
            "run_scope": "prior isolated guest-model build/emit/QEMU 10.2.1 run (own self-run in a frozen heavy slot)",
            "independent_reproduction": "pending",
            "publication": "pending",
            "booted_os": False,
            "kernel_vfs_enforcement": False,
            "persistence": False,
            "security_proof": False,
            "hardware": False,
        },
        "anchors": {
            "check_evidence": results.get("check_evidence"),
            "guest_status": results.get("guest_status"),
            "qemu_status": results.get("qemu_status"),
            "artifact_hashes": results.get("artifact_hashes"),
            "disassembly": results.get("disassembly"),
            "workspace": results.get("workspace"),
            "inspection_pass": inspection.get("pass"),
            "inspection_workspace_reservations": {
                "workspace_overlaps_reserved": inspection.get("workspace_reservations", {}).get("workspace_overlaps_reserved"),
                "workspace_overlaps_guards": inspection.get("workspace_reservations", {}).get("workspace_overlaps_guards"),
                "guest_controls_equal_actual": inspection.get("workspace_reservations", {}).get("guest_controls_equal_actual"),
                "direct_bitmap_writes": inspection.get("slice_and_header", {}).get("direct_bitmap_writes"),
            },
            "disassembly_report_pass": disassembly.get("pass"),
            "disassembly_decoded_syscalls": disassembly.get("decoded_syscall_instructions"),
        },
        "files": dict(sorted(written.items())),
        "non_claims": [
            "prior self-run implementation evidence only; not independent review or reproduction",
            "no booted-OS, Linux VFS/syscall ABI, persistence, DAC/security proof, or performance claim",
            "staged local emitter raw-scan relaxation is recorded; tracked v3 emitter is unchanged",
        ],
    }
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    for bad in FORBIDDEN:
        if bad in text:
            raise SystemExit(f"import_prior_evidence: manifest contains forbidden token {bad!r}")
    (out / "MANIFEST.json").write_text(text, encoding="utf-8")
    print(f"import_prior_evidence: wrote {len(written)} sanitized files + MANIFEST.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
