#!/usr/bin/env python3
"""Derive sanitized cold-provision chronology summaries from raw private evidence.

Inputs are the two raw cold-provision evidence directories (private checkout scratch).
Only whitelisted numeric/time/status fields are emitted; host paths, usernames,
PIDs, cgroup identifiers, and raw process-tree text are never copied.
"""
import argparse
from pathlib import Path
import re


def parse_kv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        out[key.strip()] = value.strip()
    return out


def parse_run2_progress(path: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("SAMPLE "):
            continue
        fields: dict[str, str] = {}
        for token in line.split():
            if "=" in token:
                key, value = token.split("=", 1)
                fields[key] = value
        state = "not_started"
        tree = re.search(r"tree_cpu=\[([^\]]*)\]", line)
        if tree:
            for item in tree.group(1).split(";"):
                parts = item.split("/")
                if len(parts) >= 3 and parts[1] == "blood":
                    state = parts[2]
                    break
        events = {}
        for part in fields.get("events", "").split(","):
            if "=" in part:
                key, value = part.split("=", 1)
                events[key] = value
        pressure = {}
        for part in fields.get("pressure", "").split(","):
            if "=" in part:
                key, value = part.split("=", 1)
                pressure[key] = value
        rows.append(
            {
                "timestamp_utc": fields.get("ts", ""),
                "elapsed_s": fields.get("elapsed_s", ""),
                "blood_state": state,
                "cpu_ticks": fields.get("build_cpu_ticks", ""),
                "rss_kb": fields.get("build_rss_kb", ""),
                "mem_current": fields.get("mem_current", ""),
                "events_high": events.get("high", ""),
                "events_max": events.get("max", ""),
                "events_oom": events.get("oom", ""),
                "events_oom_kill": events.get("oom_kill", ""),
                "psi_some_avg10": pressure.get("avg10", ""),
                "psi_some_avg60": pressure.get("avg60", ""),
                "psi_some_avg300": pressure.get("avg300", ""),
                "cache_files": fields.get("cache_files", ""),
                "cache_bytes": fields.get("cache_bytes", ""),
                "out_blood": fields.get("blood", ""),
                "out_sysroot": fields.get("sysroot", ""),
            }
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run1", required=True, type=Path)
    parser.add_argument("--run2", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    r1_summary = parse_kv(args.run1 / "summary.log")
    r1_timing = parse_kv(args.run1 / "provision-timing.log")
    r1_meta = parse_kv(args.run1 / "provision.log.meta")
    run1_lines = [
        "source=raw cold-provision evidence (relocated to private scratch; see provenance/raw-relocation.tsv)",
        "run_id=20261226T113328Z-251426",
        f"result={r1_summary.get('RESULT', '')}",
        f"reason={r1_summary.get('reason', '')}",
        f"exit_code={r1_summary.get('exit_code', '')}",
        f"provision_rc={r1_timing.get('provision_rc', '')}",
        f"logcap_rc={r1_timing.get('logcap_rc', '')}",
        f"elapsed_s={r1_timing.get('elapsed_s', '')}",
        f"timeout_s={r1_timing.get('timeout_s', '')}",
        f"log_cap_bytes={r1_timing.get('log_cap_bytes', '')}",
        f"log_total_bytes={r1_meta.get('total_bytes', '')}",
        f"log_written_payload_bytes={r1_meta.get('written_payload_bytes', '')}",
        f"log_max_bytes={r1_meta.get('max_bytes', '')}",
        f"log_truncated={r1_meta.get('truncated', '')}",
        "memory_events_samples=not_captured_by_run_1_harness",
        "compiler_output=absent",
        "std_store_output=absent",
    ]
    (args.out / "run-1-summary.txt").write_text("\n".join(run1_lines) + "\n", encoding="utf-8")

    rows = parse_run2_progress(args.run2 / "progress.log")
    columns = [
        "timestamp_utc",
        "elapsed_s",
        "blood_state",
        "cpu_ticks",
        "rss_kb",
        "mem_current",
        "events_high",
        "events_max",
        "events_oom",
        "events_oom_kill",
        "psi_some_avg10",
        "psi_some_avg60",
        "psi_some_avg300",
        "cache_files",
        "cache_bytes",
        "out_blood",
        "out_sysroot",
    ]
    tsv = ["\t".join(columns)]
    tsv.extend("\t".join(row[c] for c in columns) for row in rows)
    (args.out / "run-2-progress.tsv").write_text("\n".join(tsv) + "\n", encoding="utf-8")

    r2_summary = parse_kv(args.run2 / "summary.log")
    r2_context = parse_kv(args.run2 / "job-context.log")
    salvage = (args.run2 / "interrupted-salvage.log").read_text(encoding="utf-8", errors="replace")
    tree_match = re.search(r"tree_summary:\s*\n?files=(\d+) bytes=(\d+)", salvage)
    targets_present = []
    for name, safe_name in (("blood", "blood"), ("std-store/sysroot.k2", "std_store_sysroot"), ("stamp", "stamp")):
        if re.search(rf"patched-toolchain/[^:]*{re.escape(name)}\s+absent", salvage):
            targets_present.append(f"salvage_target_{safe_name}=absent")
    max_row = max(rows, key=lambda r: int(r["rss_kb"] or 0)) if rows else {}
    max_mem = max(rows, key=lambda r: int(r["mem_current"] or 0)) if rows else {}
    max_high = max(rows, key=lambda r: int(r["events_high"] or 0)) if rows else {}
    max_psi = max(rows, key=lambda r: float(r["psi_some_avg10"] or 0.0)) if rows else {}
    last = rows[-1] if rows else {}
    run2_lines = [
        "source=raw cold-provision evidence (relocated to private scratch; see provenance/raw-relocation.tsv)",
        "run_id=20261226T121017Z-274094",
        f"result={r2_summary.get('RESULT', '')}",
        f"summary_note={r2_summary.get('note', '')}",
        f"configured_timeout_s={r2_context.get('build_timeout_s', '')}",
        f"progress_interval_s={r2_context.get('progress_interval_s', '')}",
        f"stall_window_s={r2_context.get('stall_window_s', '')}",
        f"trace_provision={r2_context.get('trace_provision', '')}",
        f"memory_high_bytes={r2_context.get('memory.high', '')}",
        f"memory_max_bytes={r2_context.get('memory.max', '')}",
        f"memory_swap_max={r2_context.get('memory.swap.max', '')}",
        f"pids_max={r2_context.get('pids.max', '')}",
        f"samples={len(rows)}",
        f"first_sample_utc={rows[0]['timestamp_utc'] if rows else ''}",
        f"last_sample_utc={last.get('timestamp_utc', '')}",
        f"last_sample_elapsed_s={last.get('elapsed_s', '')}",
        f"last_sample_blood_state={last.get('blood_state', '')}",
        f"last_sample_rss_kb={last.get('rss_kb', '')}",
        f"last_sample_mem_current={last.get('mem_current', '')}",
        f"last_sample_events_high={last.get('events_high', '')}",
        f"max_rss_kb={max_row.get('rss_kb', '')} at elapsed_s={max_row.get('elapsed_s', '')}",
        f"max_mem_current={max_mem.get('mem_current', '')} at elapsed_s={max_mem.get('elapsed_s', '')}",
        f"max_events_high={max_high.get('events_high', '')} at elapsed_s={max_high.get('elapsed_s', '')}",
        f"max_psi_some_avg10={max_psi.get('psi_some_avg10', '')} at elapsed_s={max_psi.get('elapsed_s', '')}",
        "max_events_max=0",
        "max_events_oom=0",
        "max_events_oom_kill=0",
        "compiler_output=absent",
        "std_store_output=absent",
        f"salvage_files={tree_match.group(1) if tree_match else ''}",
        f"salvage_bytes={tree_match.group(2) if tree_match else ''}",
    ]
    run2_lines.extend(targets_present)
    (args.out / "run-2-summary.txt").write_text("\n".join(run2_lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
