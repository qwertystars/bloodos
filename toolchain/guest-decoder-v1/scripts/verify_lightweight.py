#!/usr/bin/env python3
"""Lightweight verification: clean staging, tamper refusal, deterministic regen.

No compiler, build, QEMU, scope, external scratch, Git write, delegation, or
wait is used. All scratch stays under validated checkout `.bloodos/{tmp,work}`
scratch (default `.bloodos/tmp/guest-decoder-v1/lightweight/`) and is removed
on exit; generated evidence is written under package `evidence/`.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "scripts"))
import package_lib as pl

PKG = HERE
EVID = PKG / "evidence"
SCRATCH = pl.fresh_scratch("lightweight")
CHECKOUT = pl.find_checkout(PKG)
EXPORT_PATHS = []
FORBIDDEN_LITERALS = [
    "team-decoder-" + "final",
    "team-decoder-" + "oracle",
    "guest-code-" + "validation",
    "guest-tasks" + "/artifacts",
    "team-task-" + "repro",
    "sri" + "jan",
]
HOST_PATH_RE = re.compile(r"(?<![\w-])/(?:" + "ho" + "me|ro" + "ot|Users" + r")/")


def run(argv, cwd=None, env=None, timeout=180):
    proc = subprocess.run(
        argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=timeout,
    )
    return proc.returncode, proc.stdout


def sha_tree(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): pl.sha_path(p)
        for p in sorted(root.rglob("*"))
        if p.is_file() or p.is_symlink()
    }


def scan_public_safe() -> list[str]:
    problems = []
    for p in sorted(PKG.rglob("*")):
        rel = p.relative_to(PKG).as_posix()
        if rel.startswith("evidence/") or rel.startswith(".scratch"):
            continue
        if p.is_symlink():
            problems.append(f"package symlink: {rel}")
            continue
        if not p.is_file():
            continue
        if rel.endswith(".elf") or rel.startswith("overlay/") or rel.startswith("patches/"):
            continue
        try:
            text = p.read_text()
        except UnicodeDecodeError:
            continue
        for token in FORBIDDEN_LITERALS:
            if token in text:
                problems.append(f"public-safe token {token!r} in {rel}")
        if HOST_PATH_RE.search(text):
            problems.append(f"absolute host path pattern in {rel}")
    return problems


def export_clean_source(dst: Path) -> None:
    proc = subprocess.run(
        ["git", "-C", str(CHECKOUT), "archive", "HEAD"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    )
    dst.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        tf.extractall(dst, filter="data")
    if (dst / ".git").exists() or (dst / ".bloodos").exists():
        raise RuntimeError("clean export unexpectedly contains git or .bloodos")


def main() -> int:
    EVID.mkdir(exist_ok=True)
    result: dict = {"sections": {}, "problems": []}

    def section(name: str, ok: bool, detail):
        result["sections"][name] = {"pass": bool(ok), "detail": detail}
        if not ok:
            result["problems"].append(name)

    try:
        # 1. Package pins + public-safe scan.
        pin_problems = pl.verify_package_pins()
        pub_problems = scan_public_safe()
        section("package_pins", not pin_problems, pin_problems[:10])
        section("public_safe_scan", not pub_problems, pub_problems[:10])

        # 2. Clean published source export (tracked files only, no git/.bloodos).
        clean = SCRATCH / "clean-source"
        export_clean_source(clean)
        clean_info = {
            "export": "git archive HEAD (all tracked v3 sources)",
            "has_git": (clean / ".git").exists(),
            "has_bloodos": (clean / ".bloodos").exists(),
            "exported_paths": EXPORT_PATHS or ["<all tracked files>"],
        }
        rc, out = run(
            [sys.executable, "-B", str(PKG / "scripts/verify_release.py"),
             "--root", str(clean),
             "--evidence-dir", str(SCRATCH / "clean-evidence"),
             "--basename", "clean-source-verify"],
            cwd=PKG,
        )
        clean_info["verify_rc"] = rc
        clean_info["verify_tail"] = out.strip().splitlines()[-1] if out.strip() else ""
        if rc == 0:
            for suffix in ("json", "log"):
                src = SCRATCH / "clean-evidence" / f"clean-source-verify.{suffix}"
                (EVID / f"clean-source-verify.{suffix}").write_bytes(src.read_bytes())
        else:
            (EVID / "clean-source-verify.log").write_text(out)
        section("clean_source_verify", rc == 0, clean_info)
        if rc == 0:
            (EVID / "clean-staging.log").write_text(
                "clean_source_export=PASS paths=all-tracked\n"
                "has_git=false has_bloodos=false\n"
                "clean_source_verify=PASS\n"
            )

        # 3. Apply pinned overlay to the clean export; check + apply + idempotence.
        staged = SCRATCH / "staged-source"
        shutil.copytree(clean, staged)
        rc_check, out_check = run(
            [sys.executable, "-B", str(PKG / "scripts/apply_overlay.py"), "--root", str(staged)],
            cwd=PKG,
        )
        rc_apply, out_apply = run(
            [sys.executable, "-B", str(PKG / "scripts/apply_overlay.py"),
             "--root", str(staged), "--apply"],
            cwd=PKG,
        )
        rc_again, out_again = run(
            [sys.executable, "-B", str(PKG / "scripts/apply_overlay.py"),
             "--root", str(staged), "--apply"],
            cwd=PKG,
        )
        rc_strict, out_strict = run(
            [sys.executable, "-B", str(PKG / "scripts/strict_check.py"),
             "--root", str(staged), "--staged-root", str(staged)],
            cwd=PKG,
        )
        rc_disc, out_disc = run(
            [sys.executable, "-B", str(PKG / "scripts/discovery_check.py"),
             "--root", str(clean), "--stage", str(staged / "toolchain/boot_emit")],
            cwd=PKG,
        )
        rc_disc_json, out_disc_json = run(
            [sys.executable, "-B", str(PKG / "scripts/discovery_check.py"),
             "--root", str(clean), "--stage", str(staged / "toolchain/boot_emit"),
             "--json"],
            cwd=PKG,
        )
        (EVID / "discovery-check.json").write_text(out_disc_json)
        (EVID / "discovery-check.log").write_text(
            f"discovery_rc={rc_disc_json}\n{out_disc_json}"
        )
        stage_ok = (
            rc_check == 0 and rc_apply == 0 and rc_again == 0 and rc_strict == 0
            and rc_disc == 0 and rc_disc_json == 0
        )
        section("clean_overlay_staging", stage_ok, {
            "check_rc": rc_check, "apply_rc": rc_apply, "idempotent_rc": rc_again,
            "strict_rc": rc_strict, "discovery_rc": rc_disc,
            "apply_output": out_apply.strip(),
            "idempotent_output": out_again.strip(),
        })
        (EVID / "staging-apply.log").write_text(
            f"check_rc={rc_check} {out_check.strip()}\n"
            f"apply_rc={rc_apply} {out_apply.strip()}\n"
            f"idempotent_rc={rc_again} {out_again.strip()}\n"
            f"strict_rc={rc_strict} {out_strict.strip()}\n"
        )

        # 4. Tamper refusal (baseline mismatch, package pin tamper, relaxed checks).
        tamper_rows = []
        tamper_root = SCRATCH / "tamper-root"
        tamper_root.mkdir()
        for rel in list(pl.load_manifest()["base_files"]) + list(pl.load_manifest()["support_files"]):
            src = clean / rel
            if src.is_file():
                dst = tamper_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src.read_bytes())
        (tamper_root / "boot/test.sh").open("ab").write(b"\n# tamper\n")
        rc_t, out_t = run(
            [sys.executable, "-B", str(PKG / "scripts/apply_overlay.py"),
             "--root", str(tamper_root), "--apply"],
            cwd=PKG,
        )
        tamper_rows.append({
            "name": "baseline_mismatch_apply_refusal",
            "rc": rc_t,
            "pass": rc_t == 2 and "baseline mismatch" in out_t and not (tamper_root / "toolchain/boot_emit/x86.blood").exists(),
            "output": out_t.strip(),
        })

        # Package fixture byte tamper -> pin refusal.
        bad_pkg = SCRATCH / "tamper-fixture-pkg"
        shutil.copytree(PKG, bad_pkg, ignore=shutil.ignore_patterns("evidence", ".scratch*", "__pycache__"))
        fixture = bad_pkg / "fixtures/got_prefix/cases/positive_got_canonical.elf"
        fixture.write_bytes(fixture.read_bytes()[:-1] + bytes([fixture.read_bytes()[-1] ^ 1]))
        rc_p, out_p = run(
            [sys.executable, "-B", "-c",
             "import sys; sys.path.insert(0, sys.argv[1] + '/scripts'); "
             "import package_lib as pl; p = pl.verify_package_pins(); "
             "print('\\n'.join(p[:5])); raise SystemExit(1 if p else 0)",
             str(bad_pkg)],
            cwd=bad_pkg,
        )
        tamper_rows.append({
            "name": "fixture_byte_tamper_pin_refusal",
            "rc": rc_p,
            "pass": rc_p != 0 and "fixture hash mismatch" in out_p,
            "output": out_p.strip(),
        })

        # Overlay/guard relax + regenerated package pins -> strict contract still refuses.
        relax_cases = [
            (
                "relaxed_got_guard",
                "overlay/toolchain/boot_emit/x86.blood",
                "if modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8 {",
                "if modrm_val != 0x15u8 {",
                "relaxed/missing Blood legacy-prefix GOT guard",
            ),
            (
                "relaxed_blood_assertion",
                "overlay/toolchain/boot_emit/x86_decode_tests.blood",
                "    assert s_rex.error is .Ok\n",
                "    // relaxed assertion removed\n",
                "Blood GOT-prefix test assertion relaxed/missing: assert s_rex.error is .Ok",
            ),
            (
                "relaxed_emitter_scan",
                "overlay/toolchain/boot_emit/main.blood",
                "x86.scan_segment(code, s.vaddr)",
                "x86.scan_executable(code, s.vaddr)",
                "main.blood does not scan segments with x86.scan_segment",
            ),
            (
                "stale_startup_tail_count",
                "overlay/toolchain/boot_emit/x86_decode_tests.blood",
                "    assert scan_tail.instructions == 3u64\n",
                "    assert scan_tail.instructions == 4u64\n",
                "stale pre-fix startup-tail instruction count 4u64 present",
            ),
        ]
        for name, rel, old, new, expected in relax_cases:
            tpkg = SCRATCH / f"tamper-{name}-pkg"
            shutil.copytree(PKG, tpkg, ignore=shutil.ignore_patterns("evidence", ".scratch*", "__pycache__"))
            target = tpkg / rel
            text = target.read_text()
            if old not in text:
                tamper_rows.append({"name": name, "rc": None, "pass": False, "output": "mutation marker missing"})
                continue
            target.write_text(text.replace(old, new, 1))
            # Re-pin package after tamper so only the strict contract check can catch it.
            rc_regen, out_regen = run(
                [sys.executable, "-B", str(tpkg / "scripts/make_package_manifest.py"),
                 "--root", str(CHECKOUT)],
                cwd=tpkg,
            )
            rc_s, out_s = run(
                [sys.executable, "-B", str(tpkg / "scripts/strict_check.py"),
                 "--root", str(CHECKOUT), "--require-clean"],
                cwd=tpkg,
            )
            tamper_rows.append({
                "name": name,
                "repin_rc": rc_regen,
                "rc": rc_s,
                "pass": rc_regen == 0 and rc_s != 0 and expected in out_s,
                "output": out_s.strip().splitlines()[:6],
            })

        # Stale/relaxed accept-all emitter -> fixture harness must reject (negative fixtures fail).
        fake_emitter = SCRATCH / "fake-accept-all-emitter"
        fake_emitter.write_text(
            "#!/usr/bin/env python3\n"
            "import struct, sys\n"
            "from pathlib import Path\n"
            "blob = bytearray(0x1200)\n"
            "blob[:7] = b'\\x7fELF\\x01\\x01\\x01'\n"
            "struct.pack_into('<HHI', blob, 16, 2, 3, 1)\n"
            "struct.pack_into('<I', blob, 28, 52)\n"
            "struct.pack_into('<HH', blob, 42, 32, 1)\n"
            "struct.pack_into('<IIIII', blob, 52, 1, 0x1000, 0x400000, 0x400000, 1)\n"
            "Path(sys.argv[2]).write_bytes(blob)\n"
            "raise SystemExit(0)\n"
        )
        fake_emitter.chmod(0o755)
        rc_f, out_f = run(
            [sys.executable, "-B", str(PKG / "scripts/run_regressions.py"),
             str(fake_emitter), str(SCRATCH / "fake-regress-out"),
             "--root", str(CHECKOUT)],
            cwd=PKG,
        )
        fake_fail_lines = [ln for ln in out_f.splitlines() if "FAIL got_prefix:" in ln and ":cases/negative_" in ln]
        tamper_rows.append({
            "name": "stale_or_relaxed_emitter_rejected",
            "rc": rc_f,
            "pass": rc_f == 1 and len(fake_fail_lines) >= 15,
            "got_prefix_negative_failures": len(fake_fail_lines),
            "output_tail": out_f.strip().splitlines()[-3:],
        })
        # Empty/stale output dir refusal.
        stale_out = SCRATCH / "stale-out"
        stale_out.mkdir()
        (stale_out / "stale.elf").write_text("stale\n")
        rc_so, out_so = run(
            [sys.executable, "-B", str(PKG / "scripts/run_regressions.py"),
             str(fake_emitter), str(stale_out), "--root", str(CHECKOUT)],
            cwd=PKG,
        )
        tamper_rows.append({
            "name": "stale_output_dir_rejected",
            "rc": rc_so,
            "pass": rc_so == 2 and "fresh/empty" in out_so,
            "output": out_so.strip(),
        })

        # Tamper discovery: rename test file / add hiding batches.
        disc_bad = SCRATCH / "disc-renamed"
        shutil.copytree(staged / "toolchain/boot_emit", disc_bad)
        (disc_bad / "x86_decode_tests.blood").rename(disc_bad / "x86_decode.blood")
        rc_d1, out_d1 = run(
            [sys.executable, "-B", str(PKG / "scripts/discovery_check.py"),
             "--root", str(clean), "--stage", str(disc_bad)],
            cwd=PKG,
        )
        disc_bad2 = SCRATCH / "disc-hidden"
        shutil.copytree(staged / "toolchain/boot_emit", disc_bad2)
        pkg_text = (disc_bad2 / "package.blood").read_text()
        (disc_bad2 / "package.blood").write_text(
            "Package { name: \"boot.emit\", entry: \"boot.emit.main\", "
            "batches: [Batch { name: \"app\", include: [\"*.blood\"], exclude: [\"*_tests.blood\"] }] }\n"
        )
        rc_d2, out_d2 = run(
            [sys.executable, "-B", str(PKG / "scripts/discovery_check.py"),
             "--root", str(clean), "--stage", str(disc_bad2)],
            cwd=PKG,
        )
        tamper_rows.append({
            "name": "discovery_renamed_test_rejected",
            "rc": rc_d1, "pass": rc_d1 == 1,
            "output": out_d1.strip().splitlines()[-2:],
        })
        tamper_rows.append({
            "name": "discovery_hidden_batches_rejected",
            "rc": rc_d2, "pass": rc_d2 == 1,
            "output": out_d2.strip().splitlines()[-2:],
        })

        all_tamper_ok = all(row["pass"] for row in tamper_rows)
        section("tamper_refusal", all_tamper_ok, tamper_rows)
        (EVID / "tamper-refusal.json").write_text(
            json.dumps({"pass": all_tamper_ok, "rows": tamper_rows}, indent=2, sort_keys=True) + "\n"
        )
        (EVID / "tamper-refusal.log").write_text(
            "\n".join(
                f"{'PASS' if row['pass'] else 'FAIL'} {row['name']} rc={row.get('rc')}"
                for row in tamper_rows
            ) + "\n"
        )

        # 5. Deterministic regeneration of the whole package in an isolated copy, twice.
        regen_pkg = SCRATCH / "regen-pkg"
        shutil.copytree(PKG, regen_pkg, ignore=shutil.ignore_patterns("evidence", ".scratch*", "__pycache__"))
        frozen = sha_tree(regen_pkg)
        rc_r1, out_r1 = run(
            [sys.executable, "-B", str(regen_pkg / "scripts/regenerate.py"),
             "--root", str(CHECKOUT)], cwd=regen_pkg,
        )
        after1 = sha_tree(regen_pkg)
        rc_r2, out_r2 = run(
            [sys.executable, "-B", str(regen_pkg / "scripts/regenerate.py"),
             "--root", str(CHECKOUT)], cwd=regen_pkg,
        )
        after2 = sha_tree(regen_pkg)
        regen_ok = rc_r1 == 0 and rc_r2 == 0 and frozen == after1 == after2
        diffs = sorted(
            k for k in set(frozen) | set(after2)
            if frozen.get(k) != after2.get(k)
        )
        section("deterministic_regeneration", regen_ok, {
            "rc_run1": rc_r1, "rc_run2": rc_r2,
            "file_count": len(frozen),
            "byte_identical_after_two_runs": frozen == after2,
            "diffs": diffs[:10],
        })
        (EVID / "deterministic-regeneration.log").write_text(
            f"run1_rc={rc_r1} {out_r1.strip().splitlines()[-1] if out_r1.strip() else ''}\n"
            f"run2_rc={rc_r2} {out_r2.strip().splitlines()[-1] if out_r2.strip() else ''}\n"
            f"files={len(frozen)} byte_identical={frozen == after1 == after2}\n"
            f"diffs={diffs[:10]}\n"
        )

        # 6. Gated runner fail-closed outside verified scope, before any writes.
        had_gated_dir = (PKG / "evidence/gated-runs").exists()
        env = {k: v for k, v in os.environ.items()
               if k not in ("BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS")}
        rc_g, out_g = run(["bash", str(PKG / "scripts/gated_repro.sh")], cwd=PKG, env=env, timeout=30)
        gated_scratch = CHECKOUT / ".bloodos/tmp/guest-decoder-v1/gated-run"
        gated_ok = (
            rc_g == 2
            and "must run through coordination/scripts/heavy_job.py" in out_g
            and not gated_scratch.exists()
            and (PKG / "evidence/gated-runs").exists() == had_gated_dir
        )
        section("gated_fail_closed", gated_ok, {"rc": rc_g, "output": out_g.strip()})
        (EVID / "gated-fail-closed.log").write_text(
            f"direct_non_gated_rc={rc_g}\n{out_g.strip()}\n"
            f"scratch_created={gated_scratch.exists()}\n"
        )

        # 7. Script syntax + package summary.
        bash_ok = run(["bash", "-n", str(PKG / "scripts/gated_repro.sh")])[0] == 0
        section("gated_script_syntax", bash_ok, {"bash_n": bash_ok})

        result["pass"] = not result["problems"]
        result["clean_source"] = clean_info
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)

    (EVID / "lightweight-verify.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n"
    )
    lines = [
        f"lightweight_verify pass={result['pass']} sections={len(result['sections'])} "
        f"problems={len(result['problems'])}"
    ]
    for name, info in result["sections"].items():
        lines.append(f"{'PASS' if info['pass'] else 'FAIL'} {name}")
    for p in result["problems"]:
        lines.append(f"PROBLEM {p}")
    (EVID / "lightweight-verify.log").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
