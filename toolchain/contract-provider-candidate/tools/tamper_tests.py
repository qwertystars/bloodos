#!/usr/bin/env python3
"""Deterministic tamper, provenance, refusal, clean-staging, and privacy regressions.

Runs entirely in validated checkout scratch on temporary copies. It checks:
- clean source-tree audit acceptance and semantic tamper rejection;
- clean minimal tracked-root staging portability (no sibling scratch dependency);
- scratch path containment refusals (external, private, traversal, symlink);
- package pin/substituted-baseline/unexpected-file/duplicated-source refusals;
- privacy refusal for injected host paths and generalized sibling-lane/work/relative
  path leaks in package copies, while legitimate relative paths remain accepted;
- acceptance gate: blocked default, measured-hash validation, warm-pin reuse,
  gated-validation evidence path/schema/hash refusals, and synthetic positive
  gate mechanics in a disposable copy only (never real validation evidence);
- active compiler/provisioner pins and package manifest remain unchanged.

No compiler, cold provisioning, QEMU, heavy scope, Git write, or external scratch.
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

PKG = Path(__file__).resolve().parents[1]
ROOT = PKG.parents[1]
TARBALL = ROOT / ".bloodos/toolchains/bloodos-toolchain/source/blood-main-full.tar.gz"
TRACKED_PATCH = ROOT / "toolchain/patches/blood-freestanding.patch"
PROVISIONER = ROOT / "toolchain/scripts/provision_patched_toolchain.sh"
RECOVERY = ROOT / "components/recovery/recovery.blood"
RECOVERY_TESTS = ROOT / "components/recovery/recovery_tests.blood"
VERIFIER_PATH = PKG / "tools/verify_candidate.py"
GENERATOR_PATH = PKG / "tools/make_candidate.py"

SYNTH_C = "1" * 64
SYNTH_S = "2" * 64
CASES: list[str] = []


def load_verifier():
    spec = importlib.util.spec_from_file_location("verify_contract_candidate", VERIFIER_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


vc = load_verifier()


def record(label: str) -> None:
    CASES.append(label)


def run_tool(
    script: Path,
    args: list[str],
    cwd: Path,
    scratch: Path,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(scratch),
        "TMP": str(scratch),
        "TEMP": str(scratch),
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
    )


def expect_fail(label: str, proc: subprocess.CompletedProcess, needles: list[str]) -> None:
    text = proc.stdout + proc.stderr
    if proc.returncode == 0 or not any(n.lower() in text.lower() for n in needles):
        raise SystemExit(f"tamper_tests: FAIL: {label} not refused as expected: rc={proc.returncode} out={text.strip()}")
    record(label)
    print(f"tamper {label}: REJECTED ({needles[0]})")


def expect_reject(label: str, tar_text: dict, baseline_text: dict, cand_text: dict, needles: list[str]) -> None:
    try:
        vc.audit_sources(tar_text, baseline_text, cand_text)
    except vc.VerifyFail as exc:
        msg = str(exc)
        if not any(n.lower() in msg.lower() for n in needles):
            raise SystemExit(f"tamper_tests: FAIL: {label} rejected for wrong reason: {msg}")
        record(label)
        print(f"tamper {label}: REJECTED ({msg})")
        return
    raise SystemExit(f"tamper_tests: FAIL: {label} was accepted")


def build_clean_inputs(tmp: Path, scratch: Path, tarball: Path):
    raw_dir = tmp / "clean-raw"
    base_dir = tmp / "clean-base"
    cand_dir = tmp / "clean-cand"
    raw_dir.mkdir()
    vc.extract_raw(tarball, raw_dir, full=False)
    shutil.copytree(raw_dir, base_dir)
    vc.apply_patch(base_dir, TRACKED_PATCH.read_bytes(), "baseline", scratch)
    shutil.copytree(base_dir, cand_dir)
    vc.apply_patch(cand_dir, (PKG / "patches/candidate-delta.patch").read_bytes(), "delta", scratch)
    tar_text = {}
    with tarfile.open(tarball, "r:gz") as tf:
        for rel in vc.TAR_FILES:
            member = tf.getmember("blood-dev/" + rel)
            tar_text[rel] = tf.extractfile(member).read().decode("utf-8")
    baseline_text = {rel: data.decode("utf-8") for rel, data in vc.read_affected(base_dir).items()}
    cand_text = {rel: data.decode("utf-8") for rel, data in vc.read_affected(cand_dir).items()}
    return tar_text, baseline_text, cand_text


def make_root_copy(tmp: Path, name: str) -> Path:
    rc = tmp / name
    pkgcopy = rc / "toolchain/contract-provider-candidate"
    shutil.copytree(PKG, pkgcopy, symlinks=False, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for src, rel in [
        (TRACKED_PATCH, "toolchain/patches/blood-freestanding.patch"),
        (PROVISIONER, "toolchain/scripts/provision_patched_toolchain.sh"),
        (RECOVERY, "components/recovery/recovery.blood"),
        (RECOVERY_TESTS, "components/recovery/recovery_tests.blood"),
    ]:
        dst = rc / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return rc


def copy_package(tmp: Path, name: str) -> Path:
    dst = tmp / name
    shutil.copytree(PKG, dst, symlinks=False, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return dst


def residue(root: Path) -> list[str]:
    bad: list[str] = []
    for p in root.rglob("*"):
        if p.name == "__pycache__" or p.suffix == ".pyc":
            bad.append(str(p.relative_to(root)))
        if p.is_dir() and (p.name.startswith("gen-") or p.name.startswith("verify-") or p.name.startswith("tamper-")):
            bad.append(str(p.relative_to(root)))
    return bad


def host_account_name() -> str:
    getuid = getattr(os, "getuid", None)
    if getuid is not None:
        try:
            import pwd
        except ImportError:
            pwd = None
        else:
            try:
                return pwd.getpwuid(getuid()).pw_name
            except (KeyError, OSError, OverflowError):
                pass
    for key in ("LOGNAME", "USER", "USERNAME"):
        value = os.environ.get(key, "")
        if value:
            return value
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", default="")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--tarball", default="")
    args = ap.parse_args()
    root = Path(args.root).resolve()
    scratch = vc.validate_scratch(root, args.scratch or None)
    scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
    tarball = Path(args.tarball).resolve() if args.tarball else TARBALL
    tmp = Path(tempfile.mkdtemp(prefix="tamper-", dir=scratch))
    try:
        baseline_sha_before = vc.sha_file(TRACKED_PATCH)
        provisioner_sha_before = vc.sha_file(PROVISIONER)
        manifest_before = (PKG / "manifest.json").read_bytes()

        tar_text, baseline_text, cand_text = build_clean_inputs(tmp, scratch, tarball)
        clean = vc.audit_sources(tar_text, baseline_text, cand_text)
        record("clean_semantic_audit")
        print(
            "tamper clean_baseline: ACCEPTED "
            f"trap_codes={clean['trap_codes']} stub={clean['stub_hex'][:4]}"
        )

        delta = (PKG / "patches/candidate-delta.patch").read_bytes()
        vc.check_portable_patch(delta, "delta")
        record("clean_portable_delta")
        try:
            vc.check_portable_patch(b"diff -ruN a/x b/x\n" + delta, "tampered")
        except vc.VerifyFail as exc:
            if "non-portable" not in str(exc):
                raise SystemExit(f"tamper_tests: FAIL: portability tamper wrong reason: {exc}")
            record("patch_non_portable_header")
            print("tamper patch_non_portable_header: REJECTED (candidate delta is portable)")
        else:
            raise SystemExit("tamper_tests: FAIL: non-portable diff header accepted")
        ts = b"--- a/compiler/dev_x64/elf.blood\t2026-01-01 00:00:00 +0000\n"
        old = b"--- a/compiler/dev_x64/elf.blood\n"
        if old not in delta:
            raise SystemExit("tamper_tests: FAIL: delta header needle missing")
        try:
            vc.check_portable_patch(delta.replace(old, ts, 1), "tampered")
        except vc.VerifyFail as exc:
            if "timestamp" not in str(exc):
                raise SystemExit(f"tamper_tests: FAIL: timestamp tamper wrong reason: {exc}")
            record("patch_timestamp_header")
            print("tamper patch_timestamp_header: REJECTED (candidate delta is portable)")
        else:
            raise SystemExit("tamper_tests: FAIL: timestamped patch header accepted")

        # Semantic tamper controls.
        c = copy.deepcopy(cand_text)
        addr = "compiler/dev_x64/elf.blood"
        needle = "push_trap_stub(mut text_buf, layout.trap_msg_vaddrs[t], layout.trap_msgs[t].len.to_u32(), kind, standalone_trap_code(plan.trap_names[t]))"
        if needle not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: trap emission call needle missing")
        c[addr] = c[addr].replace(needle, "// tampered: trap emission call removed", 1)
        expect_reject("missing_trap_call", tar_text, baseline_text, c, ["trap"])

        c = copy.deepcopy(cand_text)
        trap_bytes = "text.push_byte(0xbfu8); text.push_u32_le(trap_code)\n        text.push_bytes([0x0fu8, 0x0bu8, 0xf4u8, 0xebu8, 0xfeu8])"
        if trap_bytes not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: trap stub bytes needle missing")
        c[addr] = c[addr].replace(trap_bytes, "// tampered: freestanding trap bytes removed", 1)
        expect_reject("missing_trap_stub_bytes", tar_text, baseline_text, c, ["trap"])

        t = copy.deepcopy(tar_text)
        old_order = (
            "        .Trap { kind, .. } => {\n"
            "            c.blame(b, kind)?\n"
            "            let target = c.failure(b, .Kind(kind))\n"
            "            c.jump(target)\n"
            "        }"
        )
        new_order = (
            "        .Trap { kind, .. } => {\n"
            "            let target = c.failure(b, .Kind(kind))\n"
            "            c.jump(target)\n"
            "            c.blame(b, kind)?\n"
            "        }"
        )
        if old_order not in t["compiler/asm/native.blood"]:
            raise SystemExit("tamper_tests: FAIL: Trap call-order needle missing")
        t["compiler/asm/native.blood"] = t["compiler/asm/native.blood"].replace(old_order, new_order, 1)
        expect_reject("changed_call_order", t, baseline_text, cand_text, ["call order"])

        c = copy.deepcopy(cand_text)
        if 'if kind is .Freestanding && name == "__blood_blame" {' not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: freestanding blame guard needle missing")
        c[addr] = c[addr].replace('if kind is .Freestanding && name == "__blood_blame" {',
                                  'if name == "__blood_blame" {', 1)
        expect_reject("host_target_leakage_linux_blame", tar_text, baseline_text, c, ["host target leakage"])

        c = copy.deepcopy(cand_text)
        xaddr = "compiler/emit/dev/x64.blood"
        layer1 = "x64_scan_unit_relocs(units, true, l1_idx.exposures, false)"
        if layer1 not in c[xaddr]:
            raise SystemExit("tamper_tests: FAIL: layer-1 scan needle missing")
        c[xaddr] = c[xaddr].replace(layer1, "x64_scan_unit_relocs(units, true, l1_idx.exposures, true)", 1)
        expect_reject("host_target_leakage_layer1_scan", tar_text, baseline_text, c, ["host target leakage"])

        c = copy.deepcopy(cand_text)
        skip = 'if !has_exposures && freestanding_blame && sym == "__blood_blame" { continue }'
        if skip not in c[xaddr]:
            raise SystemExit("tamper_tests: FAIL: freestanding scan skip needle missing")
        c[xaddr] = c[xaddr].replace(skip, 'if !has_exposures && sym == "__blood_blame" { continue }', 1)
        expect_reject("host_target_leakage_scan_skip", tar_text, baseline_text, c, ["host target leakage"])

        c = copy.deepcopy(cand_text)
        trap_seq = "text.push_bytes([0x0fu8, 0x0bu8, 0xf4u8, 0xebu8, 0xfeu8])"
        if c[addr].count(trap_seq) < 2:
            raise SystemExit("tamper_tests: FAIL: freestanding stub sequence needles missing")
        i = c[addr].find(trap_seq)
        j = c[addr].find(trap_seq, i + len(trap_seq))
        c[addr] = c[addr][:j] + trap_seq + "; text.push_byte(0x0fu8); text.push_byte(0x05u8)" + c[addr][j + len(trap_seq):]
        expect_reject("host_target_leakage_freestanding_syscall", tar_text, baseline_text, c, ["host target leakage"])

        t = copy.deepcopy(tar_text)
        comment_order = (
            "        .Trap { kind, .. } => {\n"
            "            // c.blame(b, kind)?\n"
            "            let target = c.failure(b, .Kind(kind))\n"
            "            c.jump(target)\n"
            "        }"
        )
        if old_order not in t["compiler/asm/native.blood"]:
            raise SystemExit("tamper_tests: FAIL: comment call-order needle missing")
        t["compiler/asm/native.blood"] = t["compiler/asm/native.blood"].replace(old_order, comment_order, 1)
        expect_reject("comment_masked_call_order", t, baseline_text, cand_text, ["call order"])

        c = copy.deepcopy(cand_text)
        needle_skip = 'if !has_exposures && freestanding_blame && sym == "__blood_blame" { continue }'
        if needle_skip not in c[xaddr]:
            raise SystemExit("tamper_tests: FAIL: guarded scan skip needle missing")
        c[xaddr] = c[xaddr].replace(needle_skip, 'if sym == "__blood_blame" { continue }\n            ' + needle_skip, 1)
        expect_reject("unexpected_blame_scan_path", tar_text, baseline_text, c, ["unexpected __blood_blame"])

        c = copy.deepcopy(cand_text)
        start_marker = "    if kind is .Freestanding {\n        // ud2; hlt; jmp $; pad to STANDALONE_START_BYTES with int3 (no syscall path)."
        if start_marker not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: startup stub marker needle missing")
        c[addr] = c[addr].replace(start_marker, "    text.push_byte(0x0fu8); text.push_byte(0x05u8)\n" + start_marker, 1)
        expect_reject("prefix_start_syscall", tar_text, baseline_text, c, ["host target leakage"])

        c = copy.deepcopy(cand_text)
        trap_marker = "        for _ in 10u64..STANDALONE_TRAP_BYTES { text.push_byte(0xccu8) }\n        return"
        if trap_marker not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: trap return marker needle missing")
        c[addr] = c[addr].replace(
            trap_marker,
            "        for _ in 10u64..STANDALONE_TRAP_BYTES { text.push_byte(0xccu8) }\n"
            "        text.push_byte(0x0fu8); text.push_byte(5u8)\n        return",
            1,
        )
        expect_reject("decimal_trap_syscall", tar_text, baseline_text, c, ["host target leakage"])

        c = copy.deepcopy(cand_text)
        plan_branch = 'if kind is .Freestanding && name == "__blood_blame" {'
        if plan_branch not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: plan blame branch needle missing")
        c[addr] = c[addr].replace(
            plan_branch, 'if name == "__blood_blame" { blame_needed = true }\n                    ' + plan_branch, 1
        )
        expect_reject("unguarded_blame_plan_branch", tar_text, baseline_text, c, ["unexpected __blood_blame"])

        c = copy.deepcopy(cand_text)
        emit_old = (
            "    for t in 0..plan.trap_names.len() {\n"
            "        pad_bytes(mut text_buf, layout.trap_code_offs[t] - text_buf.len(), 0xccu8)\n"
            "        push_trap_stub(mut text_buf, layout.trap_msg_vaddrs[t], layout.trap_msgs[t].len.to_u32(), kind, standalone_trap_code(plan.trap_names[t]))\n"
            "    }\n"
            "    if plan.blame_needed {\n"
            "        pad_bytes(mut text_buf, layout.blame_vaddr - layout.text_vaddr - text_buf.len(), 0xccu8)\n"
            "        // Diagnostic contract report only; return so the violation trap stub still fails closed.\n"
            "        text_buf.push_byte(0xc3u8)\n"
            "        for _ in 1u64..STANDALONE_BLAME_BYTES { text_buf.push_byte(0xccu8) }\n"
            "    }"
        )
        emit_new = (
            "    if plan.blame_needed {\n"
            "        pad_bytes(mut text_buf, layout.blame_vaddr - layout.text_vaddr - text_buf.len(), 0xccu8)\n"
            "        // Diagnostic contract report only; return so the violation trap stub still fails closed.\n"
            "        text_buf.push_byte(0xc3u8)\n"
            "        for _ in 1u64..STANDALONE_BLAME_BYTES { text_buf.push_byte(0xccu8) }\n"
            "    }\n"
            "    for t in 0..plan.trap_names.len() {\n"
            "        pad_bytes(mut text_buf, layout.trap_code_offs[t] - text_buf.len(), 0xccu8)\n"
            "        push_trap_stub(mut text_buf, layout.trap_msg_vaddrs[t], layout.trap_msgs[t].len.to_u32(), kind, standalone_trap_code(plan.trap_names[t]))\n"
            "    }"
        )
        if emit_old not in c[addr]:
            raise SystemExit("tamper_tests: FAIL: trap/blame emission order needle missing")
        c[addr] = c[addr].replace(emit_old, emit_new, 1)
        expect_reject("trap_blame_emission_reorder", tar_text, baseline_text, c, ["trap stub emission must precede"])

        # Clean minimal tracked-root staging portability.
        rc = make_root_copy(tmp, "rootcopy-clean")
        pkgcopy = rc / "toolchain/contract-provider-candidate"
        other_cwd = tmp / "elsewhere"
        other_cwd.mkdir()
        r = run_tool(pkgcopy / "tools/verify_candidate.py",
                     ["--root", str(rc), "--tarball", str(tarball)], other_cwd, scratch)
        if r.returncode != 0:
            raise SystemExit(f"tamper_tests: FAIL: clean root verify failed: {r.stdout}{r.stderr}")
        for expected in ("verify_candidate: PASS", "uncompiled=true", "privacy: clean",
                         "acceptance: BLOCKED", "baseline_files=8 candidate_files=8 changed=3"):
            if expected not in r.stdout:
                raise SystemExit(f"tamper_tests: FAIL: clean root verify missing {expected!r}: {r.stdout}")
        r = run_tool(pkgcopy / "tools/make_candidate.py",
                     ["--check", "--root", str(rc), "--tarball", str(tarball)], other_cwd, scratch)
        if r.returncode != 0 or "make_candidate: CHECK PASS" not in r.stdout:
            raise SystemExit(f"tamper_tests: FAIL: clean root generator check failed: {r.stdout}{r.stderr}")
        if residue(pkgcopy) or residue(rc / ".bloodos"):
            raise SystemExit(f"tamper_tests: FAIL: clean root left residue: {residue(pkgcopy)} {residue(rc / '.bloodos')}")
        record("clean_staging_root_copy")
        print(
            "tamper clean_staging_root_copy: PASS portable_minimal_root=true "
            "private_sibling_dependency=false residue=none"
        )

        # Scratch containment refusals.
        outside = "/opt/contract-candidate-outside"
        private_arg = ".bloodos/" + "private/x"
        rc_scratch = rc / ".bloodos"
        (rc_scratch / "work").mkdir(parents=True, exist_ok=True)
        (rc_scratch / "tmp").mkdir(parents=True, exist_ok=True)
        link = rc_scratch / "work/link-out"
        if not link.exists() and not link.is_symlink():
            link.symlink_to("../tmp")
        bad_scratch_cases = [
            ("scratch_refusal_external", ["--scratch", outside]),
            ("scratch_refusal_private", ["--scratch", private_arg]),
            ("scratch_refusal_tracked", ["--scratch", "toolchain/patches"]),
            ("scratch_refusal_traversal", ["--scratch", ".bloodos/" + "work/" + ".." + "/private/x"]),
            ("scratch_refusal_symlink", ["--scratch", ".bloodos/" + "work/" + "link-out/x"]),
        ]
        for label, extra in bad_scratch_cases:
            r = run_tool(pkgcopy / "tools/verify_candidate.py",
                         ["--root", str(rc), "--tarball", str(tarball), *extra], other_cwd, scratch)
            expect_fail(label, r, ["scratch"])
        r = run_tool(pkgcopy / "tools/make_candidate.py",
                     ["--check", "--root", str(rc), "--tarball", str(tarball), "--scratch", outside],
                     other_cwd, scratch)
        expect_fail("scratch_refusal_generator_external", r, ["scratch"])

        # Substituted baseline/provisioner and package tamper refusals.
        fake_tar = tmp / "fake.tar.gz"
        fake_tar.write_bytes(b"substituted baseline tarball\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(PKG), "--root", str(root),
                                     "--tarball", str(fake_tar), "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("substituted_baseline_tarball", r, ["source tarball pin mismatch"])

        fake_patch = tmp / "fake-baseline.patch"
        fake_patch.write_bytes(delta)
        r = run_tool(VERIFIER_PATH, ["--package", str(PKG), "--root", str(root),
                                     "--tarball", str(tarball), "--tracked-patch", str(fake_patch),
                                     "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("substituted_baseline_tracked_patch", r, ["baseline patch pin mismatch"])

        fake_prov = tmp / "fake-provisioner.sh"
        fake_prov.write_bytes(PROVISIONER.read_bytes() + b"\n# tampered\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(PKG), "--root", str(root),
                                     "--tarball", str(tarball), "--provisioner", str(fake_prov),
                                     "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("substituted_provisioner", r, ["production provisioner pin mismatch"])

        pkg_delta = copy_package(tmp, "pkg-delta")
        (pkg_delta / "patches/candidate-delta.patch").write_bytes(delta + b"\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(pkg_delta), "--root", str(root),
                                     "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("substituted_package_delta_patch", r, ["package pin mismatch"])

        pkg_manifest = copy_package(tmp, "pkg-manifest")
        mpath = pkg_manifest / "manifest.json"
        m = json.loads(mpath.read_text())
        m["pins"]["candidate_files"]["compiler/dev_x64/elf.blood"] = "0" * 64
        mpath.write_text(json.dumps(m, indent=2) + "\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(pkg_manifest), "--root", str(root),
                                     "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("tampered_manifest_candidate_pin", r, ["manifest pin mismatch: candidate_files"])

        pkg_extra = copy_package(tmp, "pkg-extra")
        (pkg_extra / "patches/extra.patch").write_text("extra\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(pkg_extra), "--root", str(root),
                                     "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("unexpected_package_file", r, ["unexpected package file"])

        pkg_dup = copy_package(tmp, "pkg-dup")
        dup = pkg_dup / "staging/upstream.blood"
        dup.parent.mkdir(parents=True)
        dup.write_text("// duplicated source\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(pkg_dup), "--root", str(root),
                                     "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("duplicated_upstream_source", r, ["duplicated"])

        pkg_privacy = copy_package(tmp, "pkg-privacy")
        forbidden = "/" + "home/example/secret"
        with (pkg_privacy / "README.md").open("a", encoding="utf-8") as fh:
            fh.write(f"\n{forbidden}\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(pkg_privacy), "--root", str(root),
                                     "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
        expect_fail("privacy_host_path_leak", r, ["privacy"])

        # Generalized sibling-lane/path leaks: team-* names (including single-hyphen
        # and multi-hyphen siblings), concrete .bloodos/work lanes (team and
        # non-team), and relative sibling directory paths.
        def expect_privacy_reject(pkg_copy: Path) -> str:
            r = run_tool(VERIFIER_PATH, ["--package", str(pkg_copy), "--root", str(root),
                                         "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
            text = r.stdout + r.stderr
            if r.returncode == 0 or "privacy" not in text.lower():
                raise SystemExit(
                    f"tamper_tests: FAIL: privacy leak not refused as expected: "
                    f"rc={r.returncode} out={text.strip()}"
                )
            return text.strip()

        sibling_variants = [
            "team-" + "contract-public-ready",
            "team-" + "map",
            "TEAM-" + "CONTRACT-PUBLIC-READY",
        ]
        for idx, variant in enumerate(sibling_variants):
            pkg_privacy = copy_package(tmp, f"pkg-privacy-sibling-lane-{idx}")
            with (pkg_privacy / "README.md").open("a", encoding="utf-8") as fh:
                fh.write("\n" + variant + "\n")
            expect_privacy_reject(pkg_privacy)
        record("privacy_sibling_lane_leak")
        print(f"tamper privacy_sibling_lane_leak: REJECTED ({len(sibling_variants)}/{len(sibling_variants)} variants)")

        work_variants = [
            ".bloodos/" + "work/" + "team-" + "other/x.txt",
            ".bloodos/" + "work/" + "guest-tasks/artifact",
            ".bloodos/" + "work/" + "serial-review/evidence.txt",
            "../" + "guest-tasks/source/main.blood",
        ]
        for idx, variant in enumerate(work_variants):
            pkg_privacy = copy_package(tmp, f"pkg-privacy-work-lane-{idx}")
            with (pkg_privacy / "README.md").open("a", encoding="utf-8") as fh:
                fh.write("\n" + variant + "\n")
            expect_privacy_reject(pkg_privacy)
        record("privacy_work_lane_leak")
        print(f"tamper privacy_work_lane_leak: REJECTED ({len(work_variants)}/{len(work_variants)} variants)")

        # Legitimate relative package/sibling-internal and allowed scratch paths must
        # remain accepted by the generalized detector.
        pkg_relative = copy_package(tmp, "pkg-privacy-legitimate-relative")
        with (pkg_relative / "README.md").open("a", encoding="utf-8") as fh:
            fh.write(
                "\n"
                + "toolchain/contract-provider-candidate/patches/candidate-delta.patch\n"
                + "patches/candidate-delta.patch\n"
                + "./evidence/verify-candidate.txt\n"
                + "evidence/verify-candidate.txt\n"
                + ".bloodos/tmp/contract-provider-candidate\n"
            )
        with (pkg_relative / "tools/tamper_tests.py").open("a", encoding="utf-8") as fh:
            fh.write("\n# legitimate package-internal relative path: ../patches/candidate-delta.patch\n")
        r = run_tool(VERIFIER_PATH, ["--package", str(pkg_relative), "--root", str(root),
                                     "--tarball", str(tarball), "--scratch", str(scratch)], other_cwd, scratch)
        if r.returncode != 0 or "privacy: clean" not in r.stdout:
            raise SystemExit(
                f"tamper_tests: FAIL: legitimate relative paths rejected: {r.stdout}{r.stderr}"
            )
        print("tamper privacy_legitimate_relative_paths: ACCEPTED")

        # Isolated/synthetic HOME basenames and symlink aliases are workspace
        # paths, not host identities: clean verification must stay accepted.
        homes_root = tmp / "synthetic-homes"
        homes_root.mkdir()
        synthetic_homes: dict[str, Path] = {}
        for name in ("home", "root", "user", "h", "contract-provider-candidate"):
            home_dir = homes_root / name
            home_dir.mkdir()
            synthetic_homes[name] = home_dir
            r = run_tool(
                VERIFIER_PATH,
                ["--package", str(PKG), "--root", str(root), "--tarball", str(tarball),
                 "--scratch", str(scratch)],
                other_cwd,
                scratch,
                {"HOME": str(home_dir)},
            )
            if r.returncode != 0 or "privacy: clean" not in r.stdout:
                raise SystemExit(
                    f"tamper_tests: FAIL: synthetic HOME {name!r} false positive: "
                    f"{r.stdout}{r.stderr}"
                )
        record("privacy_synthetic_home_isolated")
        print("tamper privacy_synthetic_home_isolated: ACCEPTED (5 basenames)")

        alias_target = homes_root / "synthetic-home-target"
        alias_target.mkdir()
        alias_parent = tmp / "synthetic-home-aliases"
        alias_parent.mkdir()
        synthetic_alias = alias_parent / "contract-provider-candidate"
        synthetic_alias.symlink_to(alias_target, target_is_directory=True)
        r = run_tool(
            VERIFIER_PATH,
            ["--package", str(PKG), "--root", str(root), "--tarball", str(tarball),
             "--scratch", str(scratch)],
            other_cwd,
            scratch,
            {"HOME": str(synthetic_alias)},
        )
        if r.returncode != 0 or "privacy: clean" not in r.stdout:
            raise SystemExit(
                f"tamper_tests: FAIL: symlink HOME alias false positive: {r.stdout}{r.stderr}"
            )
        record("privacy_symlink_home_alias_isolated")
        print("tamper privacy_symlink_home_alias_isolated: ACCEPTED")

        # Real private paths/account names must still be refused under both
        # isolated HOME and symlink-alias HOME.
        account = host_account_name()
        leak_variants: list[tuple[str, str]] = [
            ("private_home_path", "/" + "home/" + (account or "example") + "/private/secret.txt"),
            ("private_users_path", "/" + "Users/" + (account or "example") + "/Library/secret"),
            ("private_root_path", "/" + "root/private/secret"),
            ("absolute_checkout_path", str(root / "toolchain/contract-provider-candidate/README.md")),
        ]
        generic_names = {"root", "home", "user", "users", "admin", "guest", "test",
                         "runner", "ubuntu", "nobody"}
        if account and len(account) >= 4 and account.lower() not in generic_names:
            leak_variants.append(("host_account_name", account))
        leak_checks = 0
        for home_label, home_dir in (
            ("isolated-home", synthetic_homes["home"]),
            ("symlink-alias-home", synthetic_alias),
        ):
            for leak_label, leak_text in leak_variants:
                pkg_leak = copy_package(tmp, f"pkg-privacy-{home_label}-{leak_label}")
                with (pkg_leak / "README.md").open("a", encoding="utf-8") as fh:
                    fh.write("\n" + leak_text + "\n")
                r = run_tool(
                    VERIFIER_PATH,
                    ["--package", str(pkg_leak), "--root", str(root), "--tarball", str(tarball),
                     "--scratch", str(scratch)],
                    other_cwd,
                    scratch,
                    {"HOME": str(home_dir)},
                )
                text = r.stdout + r.stderr
                if r.returncode == 0 or "privacy" not in text.lower():
                    raise SystemExit(
                        f"tamper_tests: FAIL: {leak_label} not refused under {home_label}: "
                        f"rc={r.returncode} out={text.strip()}"
                    )
                leak_checks += 1
        record("privacy_real_leak_isolated_or_alias_home")
        print(f"tamper privacy_real_leak_isolated_or_alias_home: REJECTED ({leak_checks} checks)")

        # Legitimate workspace-relative values stay accepted even when HOME
        # uses a matching basename or symlink alias.
        for home_label, home_dir in (
            ("workspace-basename-home", synthetic_homes["contract-provider-candidate"]),
            ("symlink-alias-home", synthetic_alias),
        ):
            r = run_tool(
                VERIFIER_PATH,
                ["--package", str(pkg_relative), "--root", str(root), "--tarball", str(tarball),
                 "--scratch", str(scratch)],
                other_cwd,
                scratch,
                {"HOME": str(home_dir)},
            )
            if r.returncode != 0 or "privacy: clean" not in r.stdout:
                raise SystemExit(
                    f"tamper_tests: FAIL: legitimate relative values rejected under "
                    f"{home_label}: {r.stdout}{r.stderr}"
                )
        record("privacy_legitimate_relative_isolated_home")
        print("tamper privacy_legitimate_relative_isolated_home: ACCEPTED")

        # Acceptance gate / activation refusals and synthetic positive mechanics.
        rc_acc = make_root_copy(tmp, "rootcopy-accept")
        pkg_acc = rc_acc / "toolchain/contract-provider-candidate"
        (pkg_acc / "evidence").mkdir(exist_ok=True)
        gen = pkg_acc / "tools/make_candidate.py"
        ver = pkg_acc / "tools/verify_candidate.py"
        r = run_tool(ver, ["--root", str(rc_acc), "--tarball", str(tarball), "--require-acceptance"],
                     other_cwd, scratch)
        expect_fail("acceptance_gate_blocked", r, ["newly measured compiler/std hashes and gated validation"])

        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--root", str(rc_acc), "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("acceptance_missing_gated_evidence", r, ["acceptance requires"])

        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", vc.WANT_WARM_COMPILER,
                           "--measured-std", SYNTH_S, "--gated-evidence", "evidence/missing.json",
                           "--root", str(rc_acc), "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("acceptance_rejects_old_warm_pin", r, ["old warm pin"])

        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", "ABC",
                           "--measured-std", SYNTH_S, "--gated-evidence", "evidence/missing.json",
                           "--root", str(rc_acc), "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("acceptance_invalid_measured_hash", r, ["lowercase 64-hex"])

        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "README.md", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("gated_evidence_outside_evidence_dir", r, ["under evidence/"])

        ev_link = pkg_acc / "evidence/link.json"
        ev_link.symlink_to("../README.md")
        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "evidence/link.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("gated_evidence_symlink", r, ["symlink"])
        ev_link.unlink()

        synth_log = pkg_acc / "evidence/synthetic-gated.log"
        synth_log.write_text("synthetic mechanics only; not real validation\n", encoding="utf-8")
        synth_ref = [{"path": "evidence/synthetic-gated.log", "sha256": vc.sha_file(synth_log)}]
        base_ev = {
            "schema": vc.GATED_SCHEMA,
            "status": "passed",
            "heavy_job_gated": True,
            "package_version": "1.0.0",
            "candidate_delta_sha256": vc.WANT_DELTA,
            "source_tarball_sha256": vc.WANT_TARBALL,
            "tracked_baseline_patch_sha256": vc.WANT_BASELINE_PATCH,
            "measured_compiler_sha256": SYNTH_C,
            "measured_std_store_sha256": SYNTH_S,
            "evidence": synth_ref,
        }
        bad_ev = dict(base_ev, status="failed")
        (pkg_acc / "evidence/bad-gated.json").write_text(json.dumps(bad_ev, indent=2) + "\n")
        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "evidence/bad-gated.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("gated_evidence_not_passed", r, ["status=passed"])

        legacy_ev = dict(base_ev, schema="bloodos.contract-provider-candidate.gated-validation.v1")
        (pkg_acc / "evidence/legacy-gated.json").write_text(json.dumps(legacy_ev, indent=2) + "\n")
        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "evidence/legacy-gated.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("gated_evidence_legacy_schema", r, ["schema"])

        missing_ref_ev = dict(base_ev, evidence=[{"path": "evidence/missing.log", "sha256": "b" * 64}])
        (pkg_acc / "evidence/missing-ref.json").write_text(json.dumps(missing_ref_ev, indent=2) + "\n")
        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "evidence/missing-ref.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("gated_evidence_missing_reference", r, ["evidence file missing"])

        stale_bind_ev = dict(base_ev, candidate_delta_sha256="f" * 64)
        (pkg_acc / "evidence/stale-bind.json").write_text(json.dumps(stale_bind_ev, indent=2) + "\n")
        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "evidence/stale-bind.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("gated_evidence_stale_binding", r, ["candidate_delta_sha256 binding"])

        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_C,
                           "--gated-evidence", "evidence/synthetic-gated.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("acceptance_rejects_equal_hashes", r, ["distinct"])

        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", vc.WANT_WARM_COMPILER,
                           "--gated-evidence", "evidence/synthetic-gated.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        expect_fail("acceptance_rejects_cross_warm_std", r, ["old warm pin"])

        good_ev = base_ev
        ev_good = pkg_acc / "evidence/synthetic-gated.json"
        ev_good.write_text(json.dumps(good_ev, indent=2) + "\n")
        r = run_tool(gen, ["--write", "--accept", "--measured-compiler", SYNTH_C, "--measured-std", SYNTH_S,
                           "--gated-evidence", "evidence/synthetic-gated.json", "--root", str(rc_acc),
                           "--tarball", str(tarball)], other_cwd, scratch)
        if r.returncode != 0 or "accepted_with_measured_hashes_and_gated_validation" not in r.stdout:
            raise SystemExit(f"tamper_tests: FAIL: synthetic acceptance mechanics refused: {r.stdout}{r.stderr}")
        r = run_tool(ver, ["--root", str(rc_acc), "--tarball", str(tarball), "--require-acceptance"],
                     other_cwd, scratch)
        if r.returncode != 0 or "acceptance: ACCEPTED" not in r.stdout:
            raise SystemExit(f"tamper_tests: FAIL: synthetic accepted copy failed verify: {r.stdout}{r.stderr}")
        record("synthetic_acceptance_mechanics")
        print("tamper synthetic_acceptance_mechanics: ACCEPTED (scratch copy only; not real validation)")

        ev_good.write_bytes(ev_good.read_bytes() + b"\n")
        r = run_tool(ver, ["--root", str(rc_acc), "--tarball", str(tarball), "--require-acceptance"],
                     other_cwd, scratch)
        expect_fail("accepted_gated_evidence_hash_mismatch", r, ["gated validation evidence hash mismatch"])
        ev_good.write_text(json.dumps(good_ev, indent=2) + "\n")

        synth_log.unlink()
        r = run_tool(ver, ["--root", str(rc_acc), "--tarball", str(tarball), "--require-acceptance"],
                     other_cwd, scratch)
        expect_fail("accepted_referenced_evidence_missing", r, ["gated validation evidence file missing"])
        synth_log.write_text("synthetic mechanics only; not real validation\n", encoding="utf-8")

        mp = pkg_acc / "manifest.json"
        m = json.loads(mp.read_text())
        m["acceptance"]["measured_compiler_sha256"] = vc.WANT_WARM_COMPILER
        mp.write_text(json.dumps(m, indent=2) + "\n")
        r = run_tool(ver, ["--root", str(rc_acc), "--tarball", str(tarball), "--require-acceptance"],
                     other_cwd, scratch)
        expect_fail("accepted_reuses_old_warm_pin", r, ["reuses old warm pin"])

        ev_good.unlink()
        m["acceptance"]["measured_compiler_sha256"] = SYNTH_C
        mp.write_text(json.dumps(m, indent=2) + "\n")
        r = run_tool(ver, ["--root", str(rc_acc), "--tarball", str(tarball), "--require-acceptance"],
                     other_cwd, scratch)
        expect_fail("accepted_missing_gated_evidence_file", r, ["gated validation evidence file missing"])

        if vc.sha_file(TRACKED_PATCH) != baseline_sha_before or vc.sha_file(PROVISIONER) != provisioner_sha_before:
            raise SystemExit("tamper_tests: FAIL: active tracked inputs changed during tests")
        if (PKG / "manifest.json").read_bytes() != manifest_before:
            raise SystemExit("tamper_tests: FAIL: actual package manifest changed during tests")
        if json.loads((PKG / "manifest.json").read_text())["acceptance"]["status"] != "blocked_pending_cold_build_and_gated_validation":
            raise SystemExit("tamper_tests: FAIL: actual package acceptance not blocked")
        record("active_pins_and_manifest_unchanged")
        print("tamper active_pins_and_manifest_unchanged: PASS")

        print(
            f"tamper_tests: PASS cases={len(CASES)} categories=clean_staging,patch_provenance,"
            "scratch_path_refusal,substituted_baseline,privacy,missing_trap,changed_call_order,"
            "host_target_leakage,acceptance_gate,synthetic_gate_mechanics"
        )
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
