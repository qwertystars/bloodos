#!/usr/bin/env python3
"""Independent comparison of a captured guest trace against the frozen 50-event oracle.

Read-only for source/pinned inputs; only prints or writes explicitly requested output
inside boot/task-trace-v1 or the allowed checkout scratch. Lightweight, stdlib-only:
no build, QEMU, GDB, heavy scope, external scratch, Git write, or delegation.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
sys.path.insert(0, str(HERE))
import preserve  # noqa: E402
import trace_lib  # noqa: E402
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)


def load_pins(path: Path) -> dict:
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise trace_lib.TraceError("oracle", f"pins missing/symlink: {path}")
    data = json.loads(path.read_text())
    if data.get("schema") != 1 or data.get("type") != "task_trace_v1_pins":
        raise trace_lib.TraceError("oracle", "unsupported pins schema/type")
    return data


def verify_pins(root: Path, pins: dict) -> dict:
    root = Path(root).resolve()
    observed = {}
    for rel, want in sorted(pins.get("files", {}).items()):
        parts = Path(rel).parts
        if Path(rel).is_absolute() or ".." in parts or "\\" in rel:
            raise trace_lib.TraceError("oracle", f"unsafe pinned path: {rel!r}")
        cur = root
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                raise trace_lib.TraceError("oracle", f"symlink in pinned path: {rel}")
        if not cur.is_file():
            raise trace_lib.TraceError("oracle", f"missing pinned input: {rel}")
        if not cur.resolve().is_relative_to(root):
            raise trace_lib.TraceError("oracle", f"pinned input escapes root: {rel}")
        got = trace_lib.sha256_bytes(cur.read_bytes())
        if got != want:
            raise trace_lib.TraceError("oracle",
                f"pinned input stale/changed: {rel}: {got} != {want}")
        observed[rel] = got
    if len(observed) != len(pins.get("files", {})):
        raise trace_lib.TraceError("oracle", "pins file count mismatch")
    return observed


def run_comparison(root: Path, pins: dict, blob: bytes, gdb_log: str,
                   raw_exit_token: str | int, *, scope: str,
                   qemu_executed: bool, gdb_executed: bool,
                   instrumentation_built: bool,
                   artifact: dict | None = None,
                   expected_image_sha256: str | None = None) -> dict:
    root = Path(root).resolve()
    verify_pins(root, pins)
    abi = trace_lib.load_abi()
    oracle = trace_lib.load_release_oracle(root, pins)
    capture = trace_lib.compare_capture(blob, gdb_log, raw_exit_token,
                                        oracle["events"], abi=abi)
    preservation = preserve.verify_preserved(root, abi=abi)
    frozen = preserve.FROZEN_IMAGE_SHA256
    image_sha = None
    if artifact is not None:
        if not isinstance(artifact, dict):
            raise trace_lib.TraceError("artifact", "artifact record malformed")
        image_sha = artifact.get("image_sha256")
        if not (isinstance(image_sha, str) and len(image_sha) == 64
                and all(c in "0123456789abcdef" for c in image_sha)):
            raise trace_lib.TraceError("artifact", "artifact image_sha256 malformed")
        if image_sha in frozen:
            raise trace_lib.TraceError(
                "artifact", "artifact substitution refused: frozen published task-guest artifact")
    if expected_image_sha256 is not None:
        if not (isinstance(expected_image_sha256, str) and len(expected_image_sha256) == 64
                and all(c in "0123456789abcdef" for c in expected_image_sha256)):
            raise trace_lib.TraceError("artifact", "expected image sha256 malformed")
        if image_sha is None:
            raise trace_lib.TraceError("artifact", "expected image sha256 without artifact binding")
        if image_sha != expected_image_sha256:
            raise trace_lib.TraceError(
                "artifact", f"artifact substitution refused: bound image {image_sha} != expected "
                f"{expected_image_sha256}")
    capture.update({
        "schema": 1,
        "type": "team_task_trace_comparison",
        "scope": scope,
        "qemu_executed": qemu_executed,
        "gdb_executed": gdb_executed,
        "instrumentation_built": instrumentation_built,
        "pins_verified": True,
        "pins_sha256": trace_lib.sha256_bytes(
            (LANE / "pins.json").read_bytes() if (LANE / "pins.json").is_file()
            else b""),
        "artifact": artifact if artifact is not None else {
            "image_sha256": None,
            "bound": False,
        },
        "artifact_substitution_refused": image_sha not in frozen if image_sha else True,
        "oracle": {
            **capture["oracle"],
            "source": "tools/blood_model.py (vendored portable copy of published model)",
            "oracle_model_sha256": oracle["oracle_model_sha256"],
            "baseline_guest_main_sha256": oracle["baseline_guest_main_sha256"],
            "trace_sha256": oracle["trace_sha256"],
            "events": oracle["events_count"],
            "independent_reference": "vendored blood_model.run_actual_sources on published baseline guest",
        },
        "preservation": preservation,
        "nonclaims": [
            "synthetic fixture or supplied capture files only unless qemu_executed is true",
            "no compiler/emitter build or Blood VM execution in this lane",
            "no booted-OS, kernel enforcement, security, hardware, or release claim",
            "static stack status remains UNKNOWN; runtime trace never resolves it",
        ],
    })
    return capture


def write_inside_lane(path: Path, data: bytes):
    path = Path(path)
    root = trace_paths.find_root(LANE)
    try:
        out = trace_paths.ensure_owned_output(path, root, LANE)
    except ValueError as exc:
        raise trace_lib.TraceError("malformed", str(exc)) from exc
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--pins", default=str(LANE / "pins.json"))
    ap.add_argument("--blob", default=None, help="8192-byte trace region dump")
    ap.add_argument("--gdb-log", default=None, help="GDB capture log text")
    ap.add_argument("--raw-exit", default=None, help="QEMU raw exit token or integer (e.g. exit:179)")
    ap.add_argument("--out", default=None, help="comparison JSON output inside lane")
    ap.add_argument("--scope", default="supplied capture-file comparison")
    ap.add_argument("--qemu-executed", action="store_true")
    ap.add_argument("--gdb-executed", action="store_true")
    ap.add_argument("--instrumentation-built", action="store_true")
    ap.add_argument("--expect-image-sha256", default=None)
    args = ap.parse_args(argv)
    try:
        root = Path(args.root).resolve()
        pins = load_pins(Path(args.pins))
        if args.blob is None:
            verify_pins(root, pins)
            oracle = trace_lib.load_release_oracle(root, pins)
            print(f"compare_oracle: oracle PASS events={oracle['events_count']} "
                  f"trace_sha256={oracle['trace_sha256']}")
            return 0
        if args.gdb_log is None or args.raw_exit is None:
            raise trace_lib.TraceError("malformed", "--blob requires --gdb-log and --raw-exit")
        blob = Path(args.blob).read_bytes()
        gdb_log = Path(args.gdb_log).read_text()
        raw_text = args.raw_exit
        if Path(raw_text).is_file():
            raw_text = Path(raw_text).read_text().strip()
        if raw_text.isdigit():
            raw_exit_token = int(raw_text)
        else:
            raw_exit_token = raw_text
        report = run_comparison(
            root, pins, blob, gdb_log, raw_exit_token,
            scope=args.scope, qemu_executed=args.qemu_executed,
            gdb_executed=args.gdb_executed,
            instrumentation_built=args.instrumentation_built,
            expected_image_sha256=args.expect_image_sha256,
        )
        if args.out:
            out = Path(args.out)
            if not out.is_absolute():
                out = LANE / out
            write_inside_lane(out, (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
        print(f"compare_oracle: PASS events={report['trace']['observed_events']}/"
              f"{report['trace']['expected_events']} raw_qemu_exit={report['raw_qemu_exit']} "
              f"guest_status={report['guest_status']} "
              f"static_stack={report['preservation']['static_stack']['status']} "
              f"wx={report['preservation']['wx_preserved']} "
              f"guards_absent={report['preservation']['guard_pages_preserved_absent']}")
        return 0
    except (trace_lib.TraceError, preserve.CheckError, OSError, ValueError, KeyError) as exc:
        kind = getattr(exc, "kind", "error")
        print(f"compare_oracle: FAIL[{kind}]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
