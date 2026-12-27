#!/usr/bin/env python3
"""Negative controls proving the fdtable propagation guards reject regressions.

Runs copied temporary mutations under validated checkout `.bloodos` scratch and
removes them on exit. Host-static/lightweight only; not compiler/native evidence.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_heavy as ch  # noqa: E402
import compile_conventions as cc  # noqa: E402
import check_paths as cp  # noqa: E402
import demo_contract as dc  # noqa: E402
import evidence_check as ec  # noqa: E402
import privacy_check as prc  # noqa: E402
import repro_check as rcc  # noqa: E402
import heavy_result as hr  # noqa: E402
import make_standalone_reference as msr  # noqa: E402
import native_assertions as na  # noqa: E402
import public_paths as pp  # noqa: E402
import standalone_glue as sg  # noqa: E402
import static_check as sc  # noqa: E402
import unused_bindings_check as ub  # noqa: E402
import verify as vr  # noqa: E402

ROOT = pp.find_checkout_root(HERE)


def clone_lane(dst: Path) -> None:
    shutil.copytree(
        LANE, dst, symlinks=False, copy_function=shutil.copy2,
        ignore=shutil.ignore_patterns("tmp", "__pycache__", "*.pyc"),
    )


def write_mut(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise RuntimeError(f"mutation anchor missing in {path.name}: {old!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def append_mut(path: Path, addition: str) -> None:
    path.write_text(path.read_text(encoding="utf-8") + addition, encoding="utf-8")


def run_controls():
    rows = []

    def record(name: str, ok: bool, detail: str = ""):
        rows.append({"name": name, "ok": bool(ok), "detail": detail})

    with pp.temp_scratch(LANE, ROOT, ".tmp-negative-") as td:
        base = td / "base"
        clone_lane(base)

        # 1. Preserved baseline compile failures are detected.
        _checks, baseline_errors, _defs = cc.check_lane(base / "provenance/reviewed-lane")
        record("baseline_multi_failure_try_detected",
               any("fdtable_tests.blood" in e and "failure types" in e for e in baseline_errors)
               and any("demo.blood" in e and "failure types" in e for e in baseline_errors),
               f"errors={len(baseline_errors)}")

        # 1b. F17 failing-call propagation guard detects preserved runtime failure
        # and a reverted mutation in the corrected candidate.
        _pc, pre_errors, _pd = cc.check_lane(base / "provenance/pre-propagation")
        prop_pre = [e for e in pre_errors if "missing failing-call propagation" in e]
        record("preserved_missing_failing_tail_propagation_detected",
               len(prop_pre) == 3
               and any("fdtable.blood:587" in e and "replace_target" in e for e in prop_pre)
               and any("fdtable.blood:612" in e and "replace_target" in e for e in prop_pre)
               and any("fdtable_tests.blood:8" in e and "vfs.Vfs.new" in e for e in prop_pre),
               f"errors={prop_pre}")
        t = td / "missing_tail_prop"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable.blood",
                  "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)?",
                  "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)")
        _c, errs, _d = cc.check_lane(t)
        record("reverted_tail_propagation_detected",
               any("missing failing-call propagation" in e and "replace_target" in e for e in errs),
               f"errors={len(errs)}")
        t = td / "missing_base_vfs_prop"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable_tests.blood",
                  "    })?\n}\n\npriv fn p(",
                  "    })\n}\n\npriv fn p(")
        _c, errs, _d = cc.check_lane(t)
        record("reverted_base_vfs_propagation_detected",
               any("missing failing-call propagation" in e and "vfs.Vfs.new" in e for e in errs),
               f"errors={len(errs)}")

        # 1c. F19 reachable-path glue scan/demo guard rejects reverted direct literals
        # and owning-buffer types; known VFS fixed-array reference validates.
        t = td / "f19_reverted_demo"
        shutil.copytree(base, t, symlinks=False)
        write_mut(
            t / "demo.blood",
            '    let demo_name: [u8; 1] = [102u8]\n'
            '    let file_handle = store.create_file(owner, root, demo_name)?',
            '    let file_handle = store.create_file(owner, root, b"f")?')
        write_mut(t / "demo.blood",
                  "vfs.Path.from_bytes(demo_name)?,",
                  'vfs.Path.from_bytes(b"f")?,')
        spayload, _slines = sg.check_lane(t)
        _dc, derrs, _dp, _dl = dc.check_lane(t)
        record("f19_reverted_demo_byte_literals_detected",
               not spayload["ok"]
               and any("byte literal" in e for e in spayload["errors"])
               and any("direct byte literal" in e for e in derrs),
               f"errors={spayload['errors'][:2]} demo={derrs[:1]}")
        t = td / "f19_str_type"
        shutil.copytree(base, t, symlinks=False)
        append_mut(t / "demo.blood", "\npriv fn glue_probe(s: str) -> u64 { 1u64 }\n")
        spayload, _slines = sg.check_lane(t)
        record("f19_owning_str_token_detected",
               not spayload["ok"]
               and any("owning str" in e for e in spayload["errors"]),
               f"errors={spayload['errors'][:2]}")
        ref = json.loads((LANE / "references/standalone_glue.json").read_text(encoding="utf-8"))
        record("f19_standalone_reference_valid",
               msr.validate_reference(ref) == []
               and any(v["group"] == "known_successful_pattern"
                       for v in ref["anchors"].values()),
               "vfs fixed-array pattern + pinned compiler anchors")

        # 1d. Exact heavy-output/hash checker rejects identities/summaries/hash tamper.
        expected_ids = ch.expected_identities()
        good_list = "\n".join([ch.LIST_HEADER, *expected_ids, ch.expected_list_summary()]) + "\n"
        record("check_heavy_list_valid_and_identity_tamper_rejected",
               not ch.validate_list(good_list)
               and bool(ch.validate_list(good_list.replace("fdtable.tests.FD_CLOEXEC",
                                                             "fdtable.tests.WRONG")))
               and bool(ch.validate_list(good_list.replace(ch.expected_list_summary(),
                                                             ch.expected_list_summary().replace("listed=16", "listed=15")))))
        record("check_heavy_vm_summary_tamper_rejected",
               not ch.validate_vm(ch.expected_vm_summary() + "\n")
               and bool(ch.validate_vm(ch.expected_vm_summary().replace("passed=16", "passed=15") + "\n"))
               and bool(ch.validate_vm("FAIL test\n" + ch.expected_vm_summary() + "\n")))
        good_demo = "\n".join([*ch.ELF_MARKERS, "a" * 64 + "  fdtable-demo-x64"]) + "\n"
        record("check_heavy_demo_hash_tamper_rejected",
               not ch.validate_demo(good_demo, expected_hash="a" * 64)[0]
               and bool(ch.validate_demo(good_demo, expected_hash="b" * 64)[0])
               and bool(ch.validate_demo(good_demo.replace("a" * 64, "a" * 63))[0])
               and bool(ch.validate_demo(good_demo + "b" * 64 + "  fdtable-demo-x64\n",
                                         expected_hash="a" * 64)[0]))
        healthy_heavy, _healthy_lines = hr.analyze(base)
        record("heavy_result_validator_accepts_recorded_outcome",
               healthy_heavy["ok"], f"errors={healthy_heavy['errors'][:2]}")
        t = td / "heavy_tamper"
        shutil.copytree(base, t, symlinks=False)
        rc_path = t / "evidence/warm-only/heavy_run.rc"
        orig_rc = rc_path.read_text(encoding="utf-8").strip()
        write_mut(rc_path, orig_rc, "1" if orig_rc == "0" else "0")
        tampered_heavy, _tampered_lines = hr.analyze(t)
        record("heavy_failure_evidence_tamper_detected",
               not tampered_heavy["ok"] and tampered_heavy["status"] == "INVALID",
               f"errors={tampered_heavy['errors'][:2]}")

        # 2. Missing / unexpected call-site mut markers.
        t = td / "mut_missing"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable_tests.blood", "t.open(mut store,", "t.open(store,")
        _c, errs, _d = cc.check_lane(t)
        record("missing_call_site_mut_detected",
               any("is `mut` but call passes" in e for e in errs), f"errors={len(errs)}")

        t = td / "mut_extra"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable_tests.blood", "t.dup(store, fd0)", "t.dup(mut store, fd0)")
        _c, errs, _d = cc.check_lane(t)
        record("unexpected_call_site_mut_detected",
               any("read-only but call passes" in e for e in errs), f"errors={len(errs)}")

        # 3. Old let mut, unannotated Option.None, silent catch, unused bindings.
        t = td / "grammar"
        shutil.copytree(base, t, symlinks=False)
        append_mut(t / "fdtable.blood", "\npriv fn probe_old() { let mut x = 1u64 }\n")
        append_mut(t / "fdtable_tests.blood",
                   "\npriv fn probe_unused() -> () { let unused_value = 1u64 () }\n")
        append_mut(t / "fdtable_tests.blood",
                   "\npriv fn probe_option() -> () { let next = match (Option.Some(1u64)) { "
                   ".Some(i) => i, .None => Option.None } }\n")
        _c, errs, _d = cc.check_lane(t)
        record("let_mut_detected", any("old binding syntax" in e for e in errs))
        record("option_none_unannotated_detected",
               any("Option.None" in e for e in errs), f"errors={len(errs)}")
        upayload, _lines = ub.check_lane(t)
        record("unused_local_and_private_detected",
               any(r["binding"] == "unused_value" for r in upayload["unused_locals"])
               and any(fn == "probe_unused" for _f, fn in upayload["unused_private_functions"]),
               f"locals={len(upayload['unused_locals'])} private={len(upayload['unused_private_functions'])}")

        t = td / "silent_catch"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "demo.blood", "_ => fail fdtable.FdError.InvalidConfig,",
                  "_ => 1u8,")
        _c, errs, _d = cc.check_lane(t)
        record("silent_catch_default_detected",
               any("drops failure silently" in e for e in errs), f"errors={len(errs)}")

        # 4. Static private-state backdoor and forbidden core token.
        t = td / "backdoor"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable_tests.blood", "assert t.fd_count() == 0u64",
                  "assert t.fds[0].state is .Free && t.fd_count() == 0u64")
        payload, _lines = sc.check_lane(t)
        record("private_test_backdoor_detected",
               any("private-state/backdoor" in e for e in payload["errors"]),
               f"errors={len(payload['errors'])}")

        t = td / "forbidden"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable.blood", "namespace fdtable;",
                  "namespace fdtable;\nuse std.Vec;")
        payload, _lines = sc.check_lane(t)
        record("core_forbidden_token_detected",
               any("forbidden" in e for e in payload["errors"]),
               f"errors={len(payload['errors'])}")

        # 5. Demo convention regression.
        t = td / "demo_regress"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "demo.blood", "match (try run_checked())", "match (try run())")
        _c, derrs, _p, _l = dc.check_lane(t)
        record("demo_multi_failure_main_detected",
               any("multi-failure" in e for e in derrs), f"errors={len(derrs)}")

        t = td / "demo_swallow"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "demo.blood", "_ => fail fdtable.FdError.InvalidConfig,",
                  "_ => 1u8,")
        _c, derrs, _p, _l = dc.check_lane(t)
        record("demo_swallowed_catch_detected",
               any("re-raise typed failure" in e for e in derrs), f"errors={len(derrs)}")

        # 6. Native assertion trace catches the historical wrong generation expectation.
        t = td / "trace_wrong"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "fdtable_tests.blood",
                  "assert reused.number() == 0u64 && reused.generation() == 3u64",
                  "assert reused.number() == 0u64 && reused.generation() == 2u64")
        tpayload, _lines = na.run_all(t)
        record("native_assertion_wrong_expectation_detected",
               not tpayload["ok"]
               and any("assertion failed" in e and "generation() == 2u64" in e
                       for e in tpayload["errors"]),
               f"errors={tpayload['errors'][:1]}")

        # 7. Legacy model fails the new revoked-target regression fixture.
        res = subprocess.run(
            [sys.executable, "-B", str(LANE / "scripts/run_fixtures.py"),
             "--model", str(LANE / "provenance/reviewed-lane/scripts/fd_model.py"),
             "--fixtures", str(LANE / "fixtures/ownership_regressions.json")],
            cwd=str(LANE), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        record("legacy_model_revoked_shared_target_detected",
               res.returncode == 1
               and "FAIL dup2-revoked-target-shared-refs-fails-closed" in res.stdout,
               f"rc={res.returncode}")

        # 8. Preserved snapshot tamper is rejected by preserve_inputs / make_pins.
        t = td / "snapshot_tamper"
        shutil.copytree(base, t, symlinks=False)
        target = t / "provenance/reviewed-lane/fdtable.blood"
        target.write_text(target.read_text(encoding="utf-8") + "\n// tamper\n", encoding="utf-8")
        res = subprocess.run(
            [sys.executable, "-B", str(t / "scripts/preserve_inputs.py"), "--check"],
            cwd=str(t), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        record("preserved_snapshot_tamper_detected", res.returncode == 1,
               f"rc={res.returncode}")

        t = td / "failed_tested_tamper"
        shutil.copytree(base, t, symlinks=False)
        target = t / "provenance/failed-tested/heavy_run.log"
        target.write_text(target.read_text(encoding="utf-8") + "\n// tamper\n",
                          encoding="utf-8")
        res = subprocess.run(
            [sys.executable, "-B", str(t / "scripts/preserve_inputs.py"), "--check"],
            cwd=str(t), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        record("preserved_failed_tested_tamper_detected", res.returncode == 1,
               f"rc={res.returncode}")
        # 9. Public carried warm/independent evidence tamper controls.
        def copy_base(name: str) -> Path:
            dst = td / name
            shutil.copytree(base, dst, symlinks=False)
            return dst

        t = td / "warm_evidence_tamper_checks"
        shutil.copytree(base, t, symlinks=False)
        write_mut(t / "evidence/warm-only/heavy_run.txt",
                  "1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f",
                  "0" * 64)
        _c, errs = ec.run_checks(t)
        record("warm_log_elf_hash_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("warm_summary_tamper")
        write_mut(t / "evidence/warm-only/heavy_run.txt", "passed=16", "passed=15")
        _c, errs = ec.run_checks(t)
        record("warm_log_summary_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("warm_result_status_tamper")
        write_mut(t / "evidence/warm-only/heavy_result.json",
                  '"status": "PASS"', '"status": "FAIL"')
        _c, errs = ec.run_checks(t)
        record("warm_result_status_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("warm_result_hash_tamper")
        write_mut(t / "evidence/warm-only/heavy_result.json",
                  "6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f",
                  "f" * 64)
        _c, errs = ec.run_checks(t)
        record("warm_result_hash_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("warm_preflight_rc_tamper")
        write_mut(t / "evidence/warm-only/heavy_preflight.rc", "0", "1")
        _c, errs = ec.run_checks(t)
        record("warm_preflight_rc_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_status_tamper")
        write_mut(t / "evidence/independent-repro/repro_result.json",
                  '"heavy_preflight_rc": "0"', '"heavy_preflight_rc": "1"')
        _c, errs = rcc.run_checks(t)
        record("repro_status_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_hash_tamper")
        write_mut(t / "evidence/independent-repro/repro_result.json",
                  "62155a2caa0eb2be70a02f47e84380fcf9271214d65b94ac990691d709bf61df",
                  "e" * 64)
        _c, errs = rcc.run_checks(t)
        record("repro_hash_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_summary_tamper")
        write_mut(t / "evidence/independent-repro/repro_result.json",
                  "passed=16", "passed=15")
        _c, errs = rcc.run_checks(t)
        record("repro_summary_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_log_hash_tamper")
        write_mut(t / "evidence/independent-repro/heavy_run.txt",
                  "1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f",
                  "d" * 64)
        _c, errs = rcc.run_checks(t)
        record("repro_log_hash_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_log_summary_tamper")
        write_mut(t / "evidence/independent-repro/heavy_run.txt", "passed=16", "passed=15")
        _c, errs = rcc.run_checks(t)
        record("repro_log_summary_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_mixed_preflight_tamper")
        shutil.copy2(t / "evidence/warm-only/heavy_preflight.txt",
                     t / "evidence/independent-repro/heavy_preflight.txt")
        _c, errs = rcc.run_checks(t)
        record("repro_mixed_preflight_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_preserved_manifest_tamper")
        append_mut(t / "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256",
                   "0" * 64 + "  extra\n")
        _c, errs = rcc.run_checks(t)
        record("repro_preserved_manifest_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_candidate_manifest_tamper")
        append_mut(t / "evidence/independent-repro/heavy_pre_manifest.sha256",
                   "0" * 64 + "  ./extra\n")
        _c, errs = rcc.run_checks(t)
        record("repro_candidate_manifest_tamper_detected", bool(errs), f"errors={len(errs)}")

        t = copy_base("repro_contradictory_claim")
        append_mut(t / "README.md", "\n" + "no independent " + "reproduction claim\n")
        _c, errs = rcc.run_checks(t)
        record("contradictory_reproduction_claim_detected",
               any("contradictory provenance" in e for e in errs), f"errors={len(errs)}")

        # 10. Public privacy/path controls.
        t = copy_base("privacy_uid_scope")
        append_mut(t / "README.md", "\n" + "bloodos-heavy-" + "1000" + ".scope\n")
        findings, _meta = prc.scan_tree(t, ROOT)
        record("uid_scope_leak_detected",
               any(f.startswith("uid-scope-leak:") for f in findings),
               f"findings={findings[:2]}")

        t = copy_base("privacy_uid_slice")
        append_mut(t / "README.md", "\n" + "user-" + "1000" + ".slice\n")
        findings, _meta = prc.scan_tree(t, ROOT)
        record("uid_slice_leak_detected",
               any(f.startswith("uid-slice-leak:") for f in findings),
               f"findings={findings[:2]}")

        t = copy_base("privacy_lane_pid")
        append_mut(t / "README.md", "\n" + "bloodos-fdtable-lane-" + "12345" + "\n")
        findings, _meta = prc.scan_tree(t, ROOT)
        record("lane_pid_leak_detected",
               any(f.startswith("lane-pid-leak:") for f in findings),
               f"findings={findings[:2]}")

        t = copy_base("privacy_internal_token")
        append_mut(t / "README.md", "\n" + "." + "bloodos/" + "work/" + "lane/x\n")
        findings, _meta = prc.scan_tree(t, ROOT)
        record("internal_scratch_token_detected",
               any(f.startswith("internal-scratch-token:") for f in findings),
               f"findings={findings[:2]}")

        t = copy_base("privacy_host_path")
        append_mut(t / "README.md", "\n" + "/" + "home/example/file\n")
        findings, _meta = prc.scan_tree(t, ROOT)
        record("host_path_leak_detected",
               any(f.startswith("host-path:") for f in findings),
               f"findings={findings[:2]}")

        t = copy_base("script_fixed_depth")
        append_mut(t / "scripts/verify.py", "\n# " + "parents[" + "2]" + "\n")
        _c, perrs = cp.run_checks(t, ROOT)
        record("script_fixed_depth_token_detected",
               any("forbidden fixed/private path token" in e for e in perrs),
               f"errors={len(perrs)}")

        t = copy_base("active_historical_label")
        append_mut(t / "README.md", "\n" + "." + "bloodos/" + "work/" + "resume-fd\n")
        findings, _meta = prc.scan_tree(t, ROOT)
        record("active_historical_scratch_label_detected",
               any(f.startswith("internal-scratch-token:") for f in findings),
               f"findings={findings[:2]}")

        # 11. Audit F1 stale contradiction wording and forced ready-evidence failures.
        t = copy_base("f1_stale_claim")
        append_mut(
            t / "AGENTS.md",
            "\nCarried warm-only evidence under `evidence/warm-only/` must stay intact; no retry\n"
            "or " + "independent-" + "reproduction/rerun claim is made by this public copy.\n")
        _c, f1errs = rcc.run_checks(t)
        record("f1_stale_independent_reproduction_claim_detected",
               any("contradictory provenance" in e for e in f1errs),
               f"errors={f1errs[:2]}")

        t = copy_base("forced_public_check_failure")
        native_summary = json.loads(
            (t / "evidence/native_assertions.json").read_text(encoding="utf-8"))
        forced_checks = [
            "PASS pins_check rc=0",
            "PASS evidence_check rc=0",
            "PASS repro_check rc=0",
            "PASS script_paths rc=0",
            "FAIL privacy_scan rc=1",
        ]
        forced_failures = ["privacy_scan: rc=1"]
        vr.write_evidence(
            native_summary, lane=t, evidence_dir=t / "evidence",
            checks=forced_checks, failures=forced_failures,
            first_failure={"check": "privacy_scan", "detail": "rc=1"})
        ready = json.loads((t / "evidence/ready.json").read_text(encoding="utf-8"))
        record("forced_public_check_failure_cannot_publish_pass",
               ready.get("ok") is False
               and ready.get("public_checks", {}).get("privacy_scan") == "FAIL"
               and any(f.startswith("privacy_scan") for f in ready.get("failures", [])),
               f"ok={ready.get('ok')} public={ready.get('public_checks')}")

        t = copy_base("missing_public_checks")
        native_summary = json.loads(
            (t / "evidence/native_assertions.json").read_text(encoding="utf-8"))
        vr.write_evidence(
            native_summary, lane=t, evidence_dir=t / "evidence",
            checks=["PASS pins_check rc=0"], failures=[],
            first_failure=None)
        ready = json.loads((t / "evidence/ready.json").read_text(encoding="utf-8"))
        record("missing_public_checks_cannot_publish_pass",
               ready.get("ok") is False
               and all(v == "NOT_RUN" for v in ready.get("public_checks", {}).values()),
               f"ok={ready.get('ok')} public={ready.get('public_checks')}")
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    rows = run_controls()
    ok = all(r["ok"] for r in rows)
    lines = [
        f"{'PASS' if r['ok'] else 'FAIL'} {r['name']}" + (f" {r['detail']}" if r["detail"] and not r["ok"] else "")
        for r in rows
    ] + [f"negative-controls: {'PASS' if ok else 'FAIL'} controls={len(rows)}"]
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        ev = LANE / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "negative_controls.json").write_text(
            json.dumps({"schema": 1, "scope": "lightweight negative controls; not compiler/native evidence",
                        "ok": ok, "controls": rows}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        (ev / "negative_controls.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
