#!/usr/bin/env python3
"""Reconcile the preserved resume-fd-runtime failure and patch against grammar.

Preserves runtime FAIL evidence, verifies the applied correction diff is
byte-identical to the runtime correction patch, confirms the early
failing-call propagation guard rejects exactly the three preserved
pre-propagation sites (and corrected sources pass), and reads the pinned
grammar reference. Host-static only; no compiler/retry.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import compile_conventions as cc  # noqa: E402
import make_reference as mr  # noqa: E402
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
EVIDENCE = LANE / "evidence"
RUNTIME_EXPECTED = {
    "REPORT.md": "cbecd9d2382141df3dc576f853778c0b211f4fd2933670988a421637d1b341ca",
    "correction-source.patch": "e354b2659675a65c505a75c37ce286a6f3e0dc409b098dc37d343f2e12000e22",
    "heavy-run.log": "386e03d54171f809b00b518f8bfcfef1c6b11f4bac7fde3731bdc83421e3829b",
    "isolated-correction/fdtable.blood": "987959db0a58b4b6f5960a3d083766a1cbb1000aaad65fe512af4a2c5485b6f9",
    "isolated-correction/fdtable_tests.blood": "3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada",
}
EXPECTED_LINT_PRESCAN_DIFF = """--- a/fdtable.blood
+++ b/fdtable.blood
@@ -764,7 +764,7 @@
 pub fn FdTable.exec(
     mut t: FdTable,
     mut store: vfs.Vfs,
-) -> ExecReport fails { FdError, vfs.VfsError } {
+) -> ExecReport fails { vfs.VfsError } {
     for i in 0..t.config.max_ofds {
         let rec = t.ofds[i]
         if rec.state is .Live {
--- a/demo.blood
+++ b/demo.blood
@@ -18,7 +18,8 @@
     })?
     let store = created.vfs
     let root = created.root
-    let file_handle = store.create_file(owner, root, b"f")?
+    let demo_name: [u8; 1] = [102u8]
+    let file_handle = store.create_file(owner, root, demo_name)?
     store.close_handle(owner, file_handle)?
 
     let t = fdtable.FdTable.new(owner, fdtable.Config {
@@ -28,7 +29,7 @@
     let fd0 = t.open(
         mut store,
         root,
-        vfs.Path.from_bytes(b"f")?,
+        vfs.Path.from_bytes(demo_name)?,
         vfs.ResolvePolicy.normal(),
         vfs.Rights { read: true },
         true,
@@ -55,12 +56,13 @@
     // table and VFS failure types here and re-raise one typed demo failure so
     // main can use the single-failure `try`/match convention without a silent
     // wildcard catch returning a default.
-    try {
+    let outcome: () = try {
         run()?
         ()
     } catch {
         _ => fail fdtable.FdError.InvalidConfig,
     }
+    outcome
 }
 
 pub fn main() -> u8 {
"""
EXPECTED_PRE_ERRORS = [
    ("fdtable.blood", 587, "replace_target"),
    ("fdtable.blood", 612, "replace_target"),
    ("fdtable_tests.blood", 8, "vfs.Vfs.new"),
]


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _diff(a: Path, b: Path, label: str) -> str:
    res = subprocess.run(
        ["diff", "-u", "--label", f"a/{label}", "--label", f"b/{label}", str(a), str(b)],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode not in (0, 1):
        raise RuntimeError(f"diff failed for {label}: {res.stderr}")
    return res.stdout


def runtime_patch_roundtrip() -> str:
    out = []
    for name in ("fdtable.blood", "fdtable_tests.blood"):
        pre = LANE / "provenance/pre-propagation" / name
        iso = LANE / "provenance/runtime/isolated-correction" / name
        out.append(_diff(pre, iso, name))
    return "".join(out)


def lint_prescan_diff() -> str:
    out = []
    for name in ("fdtable.blood", "fdtable_tests.blood", "demo.blood"):
        iso = LANE / "provenance/runtime/isolated-correction" / name
        if not iso.is_file():
            iso = LANE / "provenance/pre-propagation" / name
        cur = LANE / name
        out.append(_diff(iso, cur, name))
    return "".join(out)


def run() -> tuple[dict, list[str]]:
    errors = []
    runtime_hashes = {}
    for rel, want in RUNTIME_EXPECTED.items():
        path = LANE / "provenance/runtime" / rel
        if not path.is_file() or path.is_symlink():
            errors.append(f"missing preserved runtime artifact: {rel}")
            continue
        got = sha_path(path)
        runtime_hashes[rel] = got
        if got != want:
            errors.append(f"preserved runtime artifact hash mismatch: {rel}")
    runtime_log = (LANE / "provenance/runtime/heavy-run.log").read_text(encoding="utf-8") \
        if (LANE / "provenance/runtime/heavy-run.log").is_file() else ""
    log_markers = {
        "error_3_definitions_refused": "error: 3 definition(s) refused" in runtime_log,
        "dup2_bare_replace_target": "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)" in runtime_log,
        "dup3_bare_replace_target": "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, set_cloexec)" in runtime_log,
        "base_vfs_bare_vfs_new": "vfs.Vfs.new(owner, vfs.VfsConfig" in runtime_log,
        "no_retry_reported": "no retry" in (LANE / "provenance/runtime/REPORT.md").read_text(encoding="utf-8").lower()
        if (LANE / "provenance/runtime/REPORT.md").is_file() else False,
    }
    for key, ok in log_markers.items():
        if not ok:
            errors.append(f"runtime failure evidence missing marker: {key}")

    patch_text = (LANE / "provenance/runtime/correction-source.patch").read_text(encoding="utf-8") \
        if (LANE / "provenance/runtime/correction-source.patch").is_file() else ""
    roundtrip = runtime_patch_roundtrip()
    patch_exact = bool(patch_text) and roundtrip == patch_text
    if not patch_exact:
        errors.append("preserved pre-propagation + runtime patch does not equal preserved isolated-correction exactly")
    applied_hash = hashlib.sha256(roundtrip.encode("utf-8")).hexdigest()
    extra_diff = lint_prescan_diff()
    lint_exact = extra_diff == EXPECTED_LINT_PRESCAN_DIFF
    if not lint_exact:
        errors.append("current vs runtime isolated-correction/pre-propagation differs beyond documented F17 lint pre-scan and F19 fixed-array demo corrections")

    pre_checks, pre_errors, _pre_defs = cc.check_lane(LANE / "provenance/pre-propagation")
    prop_pre_errors = [e for e in pre_errors if "missing failing-call propagation" in e]
    pre_lines = []
    for err in prop_pre_errors:
        # format name:line:...
        try:
            name, rest = err.split(":", 1)
            line = int(rest.split(":", 1)[0])
            callee = err.split("`", 2)[1]
            pre_lines.append((name, line, callee))
        except Exception:  # noqa: BLE001
            pre_lines.append(("?", 0, err))
    pre_exact = pre_lines == EXPECTED_PRE_ERRORS and len(prop_pre_errors) == 3
    if not pre_exact:
        errors.append(f"pre-propagation failing-call guard mismatch: {pre_lines}")

    cur_checks, cur_errors, _cur_defs = cc.check_lane(LANE)
    cur_clean = cur_checks.get("ok") and not cur_errors
    if not cur_clean:
        errors.append(f"corrected lanes fail compile conventions: {cur_errors[:3]}")

    # Verify pinned grammar reference (and live sources when available).
    ref_path = LANE / "references/propagation_grammar.json"
    if not ref_path.is_file():
        errors.append("missing propagation grammar reference")
        ref = {}
        ref_errors = ["missing"]
    else:
        ref = json.loads(ref_path.read_text(encoding="utf-8"))
        ref_errors = mr.validate_reference(ref)
        if ref_errors:
            errors.append(f"grammar reference errors: {ref_errors[:3]}")

    payload = {
        "schema": 1,
        "scope": (
            "runtime failure/patch reconciliation vs pinned Blood grammar and early "
            "static failing-call propagation guard; no compiler/retry evidence"
        ),
        "ok": not errors,
        "errors": errors,
        "preserved_runtime": {
            "hashes": runtime_hashes,
            "expected_hashes": RUNTIME_EXPECTED,
            "log_markers": log_markers,
            "verdict": "FAIL at first heavy compiler check; no retry performed",
            "runtime_patch_roundtrip_exact": patch_exact,
            "runtime_patch_sha256": applied_hash,
            "preserved_patch_sha256": hashlib.sha256(patch_text.encode("utf-8")).hexdigest(),
            "lint_prescan_fixes_exact": lint_exact,
            "lint_prescan_fixes": [
                "fdtable.blood FdTable.exec fails row narrowed to { vfs.VfsError } (unused_fails pre-scan; exec only calls VFS handle_info/close_handle)",
                "demo.blood run_checked binds try result to used outcome: () (silent_try_discard pre-scan)",
                "demo.blood F19 correction replaces direct b\"f\" arguments with fixed `let demo_name: [u8; 1] = [102u8]` passed to create_file and Path.from_bytes",
            ],
            "lint_prescan_diff_sha256": hashlib.sha256(extra_diff.encode("utf-8")).hexdigest(),
        },
        "failing_call_guard": {
            "pre_propagation_exact_three": pre_exact,
            "pre_propagation_errors": prop_pre_errors,
            "pre_propagation_stats": {k: v for k, v in pre_checks.items() if k.startswith("failing_calls") or k == "unresolved_calls"},
            "corrected_clean": bool(cur_clean),
            "corrected_failing_call_sites": cur_checks.get("failing_call_sites"),
            "corrected_propagated": cur_checks.get("failing_calls_propagated"),
            "corrected_direct_try": cur_checks.get("failing_calls_direct_try"),
        },
        "pinned_grammar_reference": {
            "path": "references/propagation_grammar.json",
            "sha256": sha_path(ref_path) if ref_path.is_file() else None,
            "rules": sorted(ref.get("rules", {})),
            "errors": ref_errors,
        },
        "decisions": [
            "pinned Blood requires explicit `?` or an explicit handler on every failing call, including failing tail calls whose enclosing function names the error in `fails`; runtime compiler diagnostics confirm all three bare sites.",
            "apply the runtime correction patch exactly to pre-propagation sources (two replace_target calls in fdtable.blood and base_vfs VFS.new in fdtable_tests.blood); preserved isolated-correction matches the patch byte-for-byte.",
            "pre-retry static lint scan made only two documented non-semantic lint fixes beyond the runtime patch: narrow FdTable.exec fails row to its used VfsError and bind demo run_checked try result to a used outcome.",
            "preserve runtime REPORT/patch/heavy-run log and pre-propagation sources byte-identically; add early failing-call propagation guard + negative controls before any retry.",
            "preserve the F19 failed tested candidate identity under provenance/failed-tested/; correct the demonstrated direct demo UTF-8 literals with a fixed byte array matching known successful VFS patterns; scan the reachable path for other glue needs and add negative controls.",
        ],
    }
    lines = [
        f"{'PASS' if not errors else 'FAIL'} runtime_artifact_hashes ({len(runtime_hashes)}/{len(RUNTIME_EXPECTED)})",
        f"{'PASS' if all(log_markers.values()) else 'FAIL'} runtime_failure_markers {log_markers}",
        f"{'PASS' if patch_exact else 'FAIL'} pre_plus_runtime_patch_equals_isolated_correction sha256={applied_hash}",
        f"{'PASS' if lint_exact else 'FAIL'} lint_prescan_fixes_exact sha256={hashlib.sha256(extra_diff.encode()).hexdigest()}",
        f"{'PASS' if pre_exact else 'FAIL'} pre_propagation_guard_exact_three {prop_pre_errors}",
        f"PASS corrected_failing_call_scan sites={cur_checks.get('failing_call_sites')} "
        f"propagated={cur_checks.get('failing_calls_propagated')} direct_try={cur_checks.get('failing_calls_direct_try')}",
        f"{'PASS' if not ref_errors else 'FAIL'} pinned_grammar_reference rules={sorted(ref.get('rules', {}))}",
    ] + [f"ERROR {e}" for e in errors] + [
        f"runtime-reconciliation: {'PASS' if not errors else 'FAIL'} errors={len(errors)}"
    ]
    return payload, lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--loud", action="store_true")
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    payload, lines = run()
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / "runtime_reconciliation.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (EVIDENCE / "runtime_reconciliation.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
