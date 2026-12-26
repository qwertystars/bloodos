#!/usr/bin/env python3
"""Lane self static review for the standalone journal/recovery guest overlay.

Static/lightweight only: no build, QEMU, heavy gate, scope, or Git write. Runtime
guest behavior and compiled stack/headroom remain deferred to the gated run.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import check_bounds  # noqa: E402
import overlay_common as C  # noqa: E402


def sha(path: Path) -> str:
    return C.sha256_file(path)


def main() -> int:
    checks: list[str] = []

    def ok(cond, msg):
        if not cond:
            raise AssertionError(msg)
        checks.append(msg)

    root = C.find_checkout_root(BASE)
    pins = C.load_pins(BASE)
    pinned = C.verify_pins(root, pins)
    ok(pinned >= 17, "published v3/journal/recovery/toolchain pins verified")

    # 1. Staged inputs byte-identically equal authoritative published components.
    for staged, tracked in (
        ("staging/guest/journal.blood", "components/journal/journal.blood"),
        ("staging/guest/recovery.blood", "components/recovery/recovery.blood"),
    ):
        ok((BASE / staged).read_bytes() == (root / tracked).read_bytes(),
           f"staged {Path(staged).name} byte-identical to {tracked}")
    manifest = C.parse_sha_manifest(BASE / "staging/MANIFEST.sha256")
    actual_files = {
        p.relative_to(BASE / "staging").as_posix()
        for p in (BASE / "staging").rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256"
    }
    ok(set(manifest) == actual_files, "staging manifest covers exact staged files")
    for rel, digest in manifest.items():
        ok(sha(BASE / "staging" / rel) == digest, f"manifest hash {rel}")
    for rel, origin in {
        "guest/package.blood": BASE / "source/guest/package.blood",
        "guest/main.blood": BASE / "source/guest/main.blood",
        "guest/frames.blood": BASE / "source/guest/frames.blood",
        "run.sh": BASE / "tools/run_gated.sh",
    }.items():
        ok((BASE / "staging" / rel).read_bytes() == origin.read_bytes(),
           f"staged {rel} matches overlay source")

    # 2. Guest code calls only allocation-free public staged functions and defines no policy.
    main_src = (BASE / "source/guest/main.blood").read_text()
    code = "\n".join(l for l in main_src.splitlines() if not l.lstrip().startswith("///"))
    real_calls = ("recovery.decode", "recovery.recover", "recovery.check_replay",
                  "journal.claim", "journal.claim_rollback", "journal.transition_allowed")
    for call in real_calls:
        ok((call + "(") in code, f"guest calls real {call}")
    for bad in ("Vec", "std.bytes", "std.os", "Libc", "std.sys", "syscall", "fsync",
                "recovery.encode", "recovery.simulate_torn_write", "journal.append",
                "journal.begin", "journal.advance(", "journal.rollback(", "file"):
        ok(bad not in code, f"guest code excludes allocation/host/disk token {bad!r}")
    for bad_def in ("fn decode(", "fn recover(", "fn check_replay(", "fn claim(", "frame_checksum", "BTRC"):
        ok(bad_def not in code, f"guest does not duplicate policy {bad_def!r}")
    pkg = (BASE / "source/guest/package.blood").read_text()
    ok("caps: []" in pkg and "ffi: Ffi { symbols: [] }" in pkg,
       "package declares no caps/ffi symbols")

    # 3. Static call-graph reachability from guest helpers into staged sources has no allocation.
    guest_funcs = C.parse_functions(main_src)
    staged_funcs: dict[str, list[str]] = {}
    for rel in ("journal.blood", "recovery.blood"):
        for name, bodies in C.parse_functions((BASE / "staging/guest" / rel).read_text()).items():
            staged_funcs.setdefault(name, []).extend(bodies)
    allowed_roots = {"decode", "recover", "check_replay", "claim", "claim_rollback", "transition_allowed"}
    for name in allowed_roots:
        ok(name in staged_funcs, f"real staged function exists: {name}")
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    reachable: set[str] = set()
    queue = list(guest_funcs.keys())
    seen: set[str] = set()
    while queue:
        fn = queue.pop()
        if fn in seen:
            continue
        seen.add(fn)
        bodies = guest_funcs.get(fn, []) + staged_funcs.get(fn, [])
        for body in bodies:
            for m in call_re.finditer(body):
                callee = m.group(1)
                if callee in staged_funcs and callee not in reachable:
                    reachable.add(callee)
                    queue.append(callee)
                elif callee in guest_funcs and callee not in seen:
                    queue.append(callee)
    ok(allowed_roots.issubset(reachable), "guest reaches the real staged functions")
    alloc_tokens = ("Vec", "buf<", "std.bytes.Bytes", "std.bytes.Writer", "std.buf", "rt_alloc")
    for name in sorted(reachable):
        for body in staged_funcs[name]:
            for tok in alloc_tokens:
                ok(tok not in body, f"reachable staged {name} excludes allocation token {tok!r}")
        ok(name not in ("encode", "simulate_torn_write", "append", "begin", "advance", "rollback",
                        "encode_record", "replace_slot", "copy_bytes"),
           f"write/encode function not reachable: {name}")
    ok("encode" not in reachable and "append" not in reachable and "rollback" not in reachable,
       "no allocation-bearing write/encode path reachable")

    # 4. Bounded stack/storage layout and published v3 page-table/TSS checks.
    bounds = check_bounds.compute_doc(root, BASE)
    ok(bounds["storage"]["used_bytes"] == 208 and bounds["storage"]["scratch_bytes"] == 16384,
       "guest storage bounded to 208 bytes in 16384-byte scratch window")
    ok(bounds["storage"]["block_device"] is False and bounds["storage"]["fsync"] is False
       and bounds["storage"]["persistence_claim"] is False,
       "storage labeled volatile RAM only (no disk/block/fsync/persistence)")
    ok(bounds["stack"]["recursive_cycles"] == [] and bounds["stack"]["local_stack_array_literals"] == 0,
       "guest call graph acyclic and no local stack array literals")
    ok(bounds["stack"]["available_stack_bytes_entry"] == 16360
       and bounds["stack"]["available_stack_bytes_rsp0"] == 16368,
       "v3 normal stack bounds pinned (16360 entry / 16368 RSP0 bytes)")
    ok("v3_pt_stack_guards_absent" in bounds["checks"]
       and "v3_scratch_window_maps_pt_stack_entries_8_11_rw_nx" in bounds["checks"],
       "published v3 page tables guard stack and map scratch window RW+NX")
    ok("v3_tss_rsp0_matches_stack_layout" in bounds["checks"],
       "published v3 TSS RSP0 matches stack layout")
    ok("guest_runtime_verified" in bounds["scope"] and bounds["scope"]["guest_runtime_verified"] is False,
       "bounds evidence labeled static only, guest runtime deferred")
    scratch_lo, scratch_hi = 0x02008000, 0x0200C000
    reserved = [(0x02000000, 0x02001000), (0x02001000, 0x02005000), (0x02005000, 0x02006000),
                (0x02006000, 0x02008000), (0x0200F000, 0x02010000), (0x02010000, 0x02014000)]
    ok(all(scratch_hi <= a or scratch_lo >= b for a, b in reserved),
       "scratch window disjoint from guard/stack/handoff/bitmap/exception ranges")
    ok("SCRATCH_BASE: u64 = 0x02008000u64" in code and "SCRATCH_BYTES: u64 = 0x4000u64" in code,
       "scratch constants match v3 PT_STACK entries 8..11 window")
    ok("SLOT_A_OFF: u64 = 0u64" in code and "SLOT_B_OFF: u64 = 104u64" in code and
       "SLOT_B_OFF + FRAME_BYTES <= SCRATCH_BYTES" in code,
       "two bounded 104-byte slots fit inside scratch window")

    # 5. Generated fixtures validated against golden and manifest; explicit RAM vs persistence labels.
    frames_manifest = json.loads((BASE / "generated/frames.json").read_text())
    ok(frames_manifest["record_bytes"] == 104 and len(frames_manifest["frames"]) == 10,
       "generated fixture manifest has 104-byte frames and golden hash")
    rec_src = (root / "components/recovery/recovery_tests.blood").read_text()
    gm = re.search(r"let expected: \[u8; 104\] = \[(.*?)\]", rec_src, re.S)
    assert gm is not None
    golden = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", gm.group(1)))
    ok(len(golden) == 104 and frames_manifest["golden_vector_sha256"] == hashlib.sha256(golden).hexdigest(),
       "golden vector hash matches pinned recovery test bytes")
    flat_comments = " ".join(l.lstrip("/ ").strip() for l in main_src.splitlines() if l.lstrip().startswith("///"))
    for phrase in ("only ordinary RAM bytes", "no block", "clearing RAM", "persistence"):
        ok(phrase in flat_comments or phrase in main_src, f"RAM/persistence scope label present: {phrase}")
    ok("phase_volatile_ram" in code and "clear_slot" in code, "volatile RAM clear control present")
    ok("for written in 0..=recovery.RECORD_BYTES" in code and
       code.count("for written in 0..=recovery.RECORD_BYTES") >= 8,
       "interruption, hidden-boundary, and exhaustion loops cover every 0..=104 byte boundary")
    for token in ("prefix_matches", "suffix_zeroed", "suffix_matches",
                  "phase_retained_hidden_boundaries", "phase_sequence_exhaustion",
                  "SequenceOverflow", "SEQ_MAX"):
        ok(token in code, f"fixed retained-byte/exhaustion control present: {token}")
    ok("PASS_STATUS: u8 = 90u8" in code and "exit" in main_src,
       "pass status 90 documented with expected QEMU exit")
    hidden = json.loads((BASE / "fixtures/hidden-boundaries.json").read_text())
    ok(hidden["count"] == 16 and len(hidden["boundaries"]) == 16,
       "hidden-boundary fixture preserves all 16 boundaries")
    ok([b["written"] for b in hidden["boundaries"] if b["loop"] == 1] == list(range(9))
       and [b["written"] for b in hidden["boundaries"] if b["loop"] == 4] == list(range(7)),
       "hidden boundaries are loop1 0..8 and loop4 0..6")
    controls = json.loads((BASE / "fixtures/fixed-controls.json").read_text())
    ok(controls["mutation_summary"]["all_detected"] is True,
       "deliberate stale-byte mutations all detected")
    ok(controls["ram_only_scope_preserved"] is True,
       "fixed controls preserve RAM-only scope")

    # 6. Future runner is gated, isolated, pinned, and syntax-valid; no build ran in this pass.
    runner_src = (BASE / "tools/run_gated.sh").read_text()
    ok((BASE / "staging/run.sh").read_text() == runner_src, "staged runner equals overlay template")
    ok("BLOODOS_HEAVY_SERIAL" in runner_src and "BLOODOS_BUILD_JOBS" in runner_src
       and "must run under heavy_job.py" in runner_src, "future runner requires heavy gate")
    ok("QEMU emulator version 10.2.1" in runner_src and "-m \"$mem\"" in runner_src,
       "future runner pins QEMU 10.2.1 and bounded memory runs")
    ok("qemu_status.py" in runner_src and " 8 " in runner_src,
       "future runner uses bounded 8s QEMU timeout wrapper")
    ok("check_bounds.py" in runner_src and "check_emitted_wx.py" in runner_src
       and "record_inputs.py" in runner_src and "check_evidence.py" in runner_src,
       "future runner runs bounds/W^X/input/evidence checks")
    ok("BLOODOS_WORKSPACE_ROOT" in runner_src and ".bloodos/tmp" in runner_src
       and "stage-run" not in runner_src
       and "\"$BASE/tools/check_evidence.py\" \"$BASE\" \"$WORK\"" in runner_src,
       "future runner keeps work scratch under checkout .bloodos and passes it to checker")
    check_warm = (BASE / "tools/check_warm_cache.py").read_text()
    ok("check_warm_cache.py" in runner_src
       and runner_src.index("check_warm_cache.py") < runner_src.index("tools/stage.py"),
       "runner verifies warm freestanding cache before staging")
    ok("PINNED_COMPILER_SHA" in check_warm
       and "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749" in check_warm
       and "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc" in check_warm
       and "compiler_sha256" in check_warm and "std_store_sysroot_sha256" in check_warm,
       "warm-cache precheck pins stamp and compiler/std-store hashes")
    ok("BLOODOS_PATCHED_TOOLCHAIN=\"$SAFE_OUT\"" in runner_src
       and "PROV_LOG=\"$LOG/provision.log\"" in runner_src,
       "runner isolates verified cache view and captures sanitized provision stderr")
    ok("s|$tool_r|<toolchain>|g" in runner_src
       and "s|$anchor_r|<parent-checkout>|g" in runner_src,
       "runner sanitizes parent toolchain/checkout paths in logs")
    failed_record = (BASE / "evidence/failed-attempt.txt").read_text()
    ok("__blood_blame" in failed_record and "guest_runtime_verified=false" in failed_record
       and "no log line was added or fabricated" in failed_record
       and "qemu-status.txt: absent" in failed_record,
       "sanitized failed-attempt record preserves blocker and absent-log provenance")
    checker_src = (BASE / "tools/check_evidence.py").read_text()
    stage_src = (BASE / "tools/stage.py").read_text()
    ok("runner work directory must stay under checkout .bloodos" in checker_src,
       "checker rejects work directories outside checkout .bloodos scratch")
    ok("staging directory must stay inside overlay tree or checkout .bloodos scratch" in stage_src
       and "def validate_root(" in stage_src,
       "stager enforces overlay/.bloodos path containment for root and stage dirs")
    ok("team-journal" + "-fix" not in runner_src
       and "team-journal" + "-review" not in runner_src
       and "../team-journal" + "/" not in runner_src
       and ".bloodos/work/" + "team-journal" not in runner_src,
       "future runner has no private sibling-lane dependency")
    ok(not (BASE / "evidence/logs").exists() and not (BASE / "stage-run").exists(),
       "no build/QEMU artifacts or logs exist in lightweight pass")

    print("static_review: PASS")
    print(f"checks: {len(checks)}")
    print("reachable_staged_functions: " + ", ".join(sorted(reachable)))
    print("staged_journal_sha256: " + sha(BASE / "staging/guest/journal.blood"))
    print("staged_recovery_sha256: " + sha(BASE / "staging/guest/recovery.blood"))
    print("frames_blood_sha256: " + sha(BASE / "source/guest/frames.blood"))
    print("main_blood_sha256: " + sha(BASE / "source/guest/main.blood"))
    print("scope: static checks only; guest QEMU runtime deferred; storage is volatile RAM not disk")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, C.OverlayError) as exc:
        print(f"static_review: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
