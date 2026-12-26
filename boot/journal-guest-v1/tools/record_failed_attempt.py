#!/usr/bin/env python3
"""Sanitize preserved runner-authored failed-attempt logs into public-safe evidence.

This tool never invents missing logs or runtime evidence. It copies only files
actually present in a supplied log directory, replaces absolute host/tool
paths with tokens, verifies the canonical input hash log when requested, and
records absent expected step logs explicitly as absent.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402

LOG_ORDER = (
    "stage-check.log",
    "manifest-check.log",
    "record-inputs.log",
    "input-sha256.txt",
    "bounds-check.log",
    "check-guest.log",
    "check-emit.log",
    "build-guest.log",
)
ABSENT_RUNTIME_LOGS = (
    "emit-guest.log",
    "wx-check.log",
    "artifact-sha256.txt",
    "qemu-status.txt",
    "check-evidence.log",
)


def sanitize(text: str, replacements: list[tuple[str, str]]) -> str:
    for old, token in replacements:
        if old:
            text = text.replace(old, token)
    return text


def build_record(logs: Path, base: Path, root: Path, source_note: str) -> str:
    pins = C.load_pins(base)
    pinned = C.verify_pins(root, pins)
    expected_inputs = {}
    for key, path in C.input_specs(root, base).items():
        if path.is_symlink() or not path.is_file():
            raise C.OverlayError(f"missing current input for hash verification: {key}")
        expected_inputs[key] = C.sha256_file(path)
    expected_log = "".join(
        f"{expected_inputs[k]}  {k}\n" for k in sorted(expected_inputs)
    )
    input_log = logs / "input-sha256.txt"
    if not input_log.is_file():
        raise C.OverlayError("missing input-sha256.txt in supplied failed-attempt logs")
    if input_log.read_text() != expected_log:
        raise C.OverlayError(
            "supplied input-sha256.txt does not match current canonical lane inputs"
        )

    replacements = [(str(root), "<checkout>"), (str(base), "<overlay>")]
    build_log = (logs / "build-guest.log").read_text() if (logs / "build-guest.log").is_file() else ""
    blocker_ok = "__blood_blame" in build_log and "rejected emit" in build_log
    if not blocker_ok:
        raise C.OverlayError("supplied build-guest.log does not contain the __blood_blame blocker")

    lines = [
        "# Sanitized failed-attempt record - boot/journal-guest-v1",
        "",
        "## Provenance and honest scope",
        "",
        f"- Source: {source_note}",
        "- Processing: exact copies of the logs actually present, with absolute host/checkout",
        "  paths replaced by tokens; no log line was added or fabricated.",
        "- Gated command documented for the attempt:",
        "  `python3 -B coordination/scripts/heavy_job.py run -- ./boot/journal-guest-v1/staging/run.sh`",
        "- Outcome: failed before emit/W^X/QEMU at guest build. Blocker: pinned standalone",
        "  freestanding x64 toolchain missing provider symbol `__blood_blame` for dev",
        "  Requires/Ensures reached from `components/recovery` `frame_checksum`.",
        "- Checker status: the canonical input hash log below has 21 keys and matches the",
        f"  current lane/published input hashes ({pinned} pinned files verified).",
        "- Runtime status: NOT reached. No compiled payload, emit, W^X, QEMU exit 181, or",
        "  runtime check_evidence artifact exists in this record; absent logs listed below",
        "  are absent evidence, never a pass.",
        "- `guest_runtime_verified=false`; storage remains volatile guest RAM only.",
        "",
        "## Captured logs (sanitized)",
        "",
    ]
    for name in LOG_ORDER:
        path = logs / name
        lines.append(f"### {name}")
        if not path.is_file():
            lines.append("")
            lines.append("ABSENT (not present in supplied failed-attempt logs)")
        else:
            lines.append("")
            content = sanitize(path.read_text(encoding="utf-8"), replacements)
            lines.extend(content.rstrip("\n").splitlines())
        lines.append("")
    lines.append("## Expected later-step logs absent on failure")
    lines.append("")
    for name in ABSENT_RUNTIME_LOGS:
        status = "present" if (logs / name).is_file() else "absent"
        lines.append(f"- {name}: {status}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--source-note",
        default=(
            "runner-authored logs from a failed gated attempt preserved in ignored "
            "checkout scratch (not a tracked tree and not redistributed raw)"
        ),
    )
    args = parser.parse_args(argv)
    try:
        record = build_record(
            Path(args.logs).resolve(),
            Path(args.base).resolve(),
            Path(args.root).resolve(),
            args.source_note,
        )
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(record, encoding="utf-8")
    except (C.OverlayError, OSError) as exc:
        print(f"record_failed_attempt: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"record_failed_attempt: wrote {Path(args.out).name} (sanitized; no missing logs invented)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
