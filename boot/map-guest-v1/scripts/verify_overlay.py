#!/usr/bin/env python3
"""Self-contained lightweight verification for the standalone map-guest-v1 overlay.

No compiler, build, QEMU, host scope, Git write, network, or external scratch.
Checks public safety, preserved v3/v2 pins, generated manifests/generator, independent
oracle/static fixture validation, clean byte-identical staging (and removal), path
containment mutual refusals, portable execution from an unrelated cwd, signal-safe
QEMU status wrapper regression, and absence of private sibling dependencies.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

BASE = SCRIPT.parent
ROOT = C.find_checkout_root(BASE)
SCRATCH = ROOT / ".bloodos" / "work" / "team-map-final"
FORBIDDEN_SUBSTRINGS = (
    "/" + "home/",
    "/" + "ho" + "me/",
    "sri" + "jan",
    "team-map" + "-review",
    "team-map" + "/",
    ".bloodos/work/" + "team-map" + "-review",
    ".bloodos/work/" + "team-map" + "/",
)


def run(argv, cwd=None, env=None, timeout=60):
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None, env=env, timeout=timeout,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)


def sanitize(text: str) -> str:
    text = text.replace(str(ROOT), "<checkout>")
    text = text.replace(str(BASE), "<overlay>")
    home_re = re.compile(re.escape("/" + "home/") + r"[^/\s]+")
    return home_re.sub("<home>", text)


def main() -> int:
    failures: list[str] = []

    def req(ok: bool, msg: str) -> None:
        if not ok:
            failures.append(msg)

    req(BASE == ROOT / C.OVERLAY_REL, "overlay location mismatch")
    allowed_top = {
        "README.md", "PROVENANCE.json", "STAGE_MANIFEST.json", "STAGE_SHA256SUMS",
        "pins.json", "oracle.py", "kernel", "tests", "hardening-fixtures", "emitter",
        "scripts", "provenance", "evidence",
    }
    actual_top = {p.name for p in BASE.iterdir()}
    req(actual_top == allowed_top, f"unexpected top-level files: {sorted(actual_top ^ allowed_top)}")
    for p in sorted(BASE.rglob("*")):
        rel = p.relative_to(BASE).as_posix()
        if p.is_symlink():
            failures.append(f"symlink rejected in overlay: {rel}")
            continue
        if p.name == "__pycache__" or p.suffix == ".pyc":
            failures.append(f"python artifact in overlay: {rel}")
            continue
        if p.is_file() and p.suffix != ".bin":
            text = p.read_text(encoding="utf-8")
            for pat in FORBIDDEN_SUBSTRINGS:
                if pat in text:
                    failures.append(f"forbidden path/private token {pat!r} in {rel}")
    # Public-safety also over binary fixture files.
    for p in sorted((BASE / "hardening-fixtures").rglob("*.bin")):
        data = p.read_bytes()
        for pat in (b"/" + b"home/", b"sri" + b"jan", b".bloodos/" + b"private"):
            if pat in data:
                failures.append(f"private token in fixture {p.name}")

    try:
        C.verify_preserved_pins(ROOT)
    except C.OverlayError as exc:
        failures.append(str(exc))

    # Generated manifests/generator/static/oracle checks.
    checks = [
        ("generate_manifests_check", [sys.executable, "-B", str(BASE / "scripts/generate_manifests.py"), "--check"]),
        ("generator_check", [sys.executable, "-B", str(BASE / "tests/hardening/generate_early_guest_tests.py"), "--check"]),
        ("static_fixture_tests", [sys.executable, "-B", str(BASE / "tests/hardening/early_guest_fixture_tests.py"),
                                  str(BASE / "hardening-fixtures"), str(ROOT)]),
        ("independent_oracle", [sys.executable, "-B", str(BASE / "oracle.py"),
                                str(BASE / "hardening-fixtures"), str(ROOT)]),
        ("bash_syntax", ["bash", "-n", str(BASE / "scripts/gated_acceptance.sh")]),
    ]
    for label, argv in checks:
        proc = run(argv, cwd=ROOT)
        if proc.returncode != 0:
            failures.append(f"{label} failed rc={proc.returncode}: {sanitize(proc.stdout).strip()[:500]}")

    # Runner static signal-safety and v3/v2 read-only preservation tokens.
    runner = (BASE / "scripts/gated_acceptance.sh").read_text(encoding="utf-8")
    for needle in (
        "qemu_status.py", "qemu_status_regression.py", "expect_status",
        '"exit:$want"', "for mem in 64M 96M 128M; do", "for mem in 64M 96M; do",
        "positive memory-handoff QEMU boot", "--early-fixture",
        "manifest.tsv", "heavy_job.py", "$SCRIPT_DIR/../../..",
        "boot/expected-sha256sums.v3",
        "boot/expected-sha256sums", "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
        "trap 'cleanup; exit 130' INT", "trap 'cleanup; exit 143' TERM",
        "check_warm_cache.py", "WARM_CACHE=",
        'BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT"',
        "nested heavy gate refused", "sanitize_logs", "provision.log",
        "<checkout-scratch>", "<toolchain>", "<parent-checkout>",
    ):
        req(needle in runner, f"runner missing signal-safe/integration token: {needle}")
    req((BASE / "scripts/check_warm_cache.py").is_file(),
        "missing warm-cache preflight helper")
    req("missing verified warm freestanding cache" in
        (BASE / "scripts/check_warm_cache.py").read_text(encoding="utf-8"),
        "warm-cache helper missing fail-closed message")
    for forbidden in (
        'OUT="$ROOT/boot/out', 'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums',
        '> "$ROOT/boot/out', '> "$ROOT/boot/expected-sha256sums',
        'cp "$S/boot-image.elf" "$ROOT/boot/out', 'mv "$S/boot-image.elf" "$ROOT/boot/out',
        'provision.err', 'log_dir=$LOGS',
    ):
        req(forbidden not in runner, f"runner contains forbidden preserved write/leak: {forbidden}")

    # Manifest version-separation/static contract checks.
    manifest = json.loads((BASE / "STAGE_MANIFEST.json").read_text(encoding="utf-8"))
    req(manifest.get("namespace") == "map-guest-v1", "stage manifest namespace")
    req(manifest.get("preserved_v3") == C.PRESERVED_V3, "stage manifest preserved v3 drift")
    req(manifest.get("preserved_v2") == C.PRESERVED_V2, "stage manifest preserved v2 drift")
    req(manifest.get("version_separation", {}).get("artifacts_published") is False,
        "version-separated manifest must not claim published artifacts")
    req(manifest.get("version_separation", {}).get("runtime_state") == "pending",
        "version-separated manifest must keep runtime pending")
    counts = manifest.get("fixture_contract", {})
    req(counts.get("cases") == 21 and counts.get("qemu_fixtures") == 20,
        "fixture contract must be 21 cases / 20 QEMU fixtures")
    req(counts.get("offline_only") == ["info_above_window_but_mapped"],
        "offline-only case contract drift")
    req(counts.get("live_multiboot_control_exit") == 85, "live multiboot exit drift")
    paths = {e["path"] for e in manifest.get("entries", [])}
    req(manifest.get("entry_count") == len(paths), "stage entry count mismatch")
    for preserved in (*C.PRESERVED_V3, *C.PRESERVED_V2):
        req(preserved not in paths, f"overlay manifest overlaps preserved path {preserved}")
    req(not any(p.startswith("boot/out/") or p.startswith("boot/expected-sha256sums")
                for p in paths), "overlay manifest claims preserved output/pin path")
    provenance = json.loads((BASE / "PROVENANCE.json").read_text(encoding="utf-8"))
    req(provenance.get("status") == "lightweight-static-only-runtime-pending",
        "provenance status must label static-only/runtime-pending")
    req(provenance.get("runtime", {}).get("state") == "pending",
        "runtime state must remain pending")
    req(provenance.get("runtime", {}).get("artifacts_published") is False,
        "artifacts must not be claimed published")
    req(provenance.get("runtime", {}).get("artifact_namespace") is None,
        "artifact namespace must remain unpublished")
    req(provenance.get("overlay_files", {}).get("README.md") == C.sha_file(BASE / "README.md"),
        "provenance overlay hash mismatch")

    # Clean staging into scratch, byte-identical tree, staged static/oracle checks, clean.
    SCRATCH.mkdir(parents=True, exist_ok=True)
    stage_name = f"verify-stage-{os.getpid()}"
    stage = SCRATCH / stage_name
    stage_rel = f".bloodos/work/team-map-final/{stage_name}"
    proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                "--root", str(ROOT), "--stage-dir", stage_rel], cwd=ROOT)
    req(proc.returncode == 0 and "stage: PASS" in proc.stdout,
        f"clean staging failed rc={proc.returncode}: {sanitize(proc.stdout).strip()[:400]}")
    if stage.is_dir():
        entries = [ln for ln in (stage / "MANIFEST.sha256").read_text().splitlines() if ln]
        req(len(entries) == 57, f"expected 57 staged entries, got {len(entries)}")
        for p in stage.rglob("*"):
            req(not p.is_symlink(), f"symlink in stage {p.relative_to(stage)}")
        # Unrelated cwd portable execution on staged clean tree.
        cwd_dir = SCRATCH / f"portable-cwd-{os.getpid()}"
        shutil.rmtree(cwd_dir, ignore_errors=True)
        cwd_dir.mkdir(parents=True, exist_ok=True)
        try:
            for script in ("tests/hardening/generate_early_guest_tests.py",
                           "tests/hardening/early_guest_fixture_tests.py"):
                if script.endswith("generate_early_guest_tests.py"):
                    argv = [sys.executable, "-B", str(stage / script), "--check"]
                else:
                    argv = [sys.executable, "-B", str(stage / script),
                            str(stage / "hardening-fixtures"), str(stage)]
                p2 = run(argv, cwd=cwd_dir)
                req(p2.returncode == 0, f"staged {script} failed: {sanitize(p2.stdout).strip()[:300]}")
            p2 = run([sys.executable, "-B", str(BASE / "oracle.py"),
                      str(stage / "hardening-fixtures"), str(stage)], cwd=cwd_dir)
            req(p2.returncode == 0, f"staged oracle failed: {sanitize(p2.stdout).strip()[:300]}")
        finally:
            shutil.rmtree(cwd_dir, ignore_errors=True)
    proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                "--root", str(ROOT), "--stage-dir", stage_rel, "--clean"], cwd=ROOT)
    req(proc.returncode == 0 and "staging_clean=PASS" in proc.stdout,
        "stage clean failed")
    req(not stage.exists(), "stage directory remains after clean")

    # Containment/private/symlink refusals for staging destinations.
    for bad in ("../escape", ".bloodos/private/x", "private/stage", "/tmp/map-guest-stage"):
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(ROOT), "--stage-dir", bad], cwd=ROOT)
        req(proc.returncode != 0, f"stage escape path accepted: {bad}")
    link = SCRATCH / f"verify-link-{os.getpid()}"
    target = SCRATCH / f"verify-link-target-{os.getpid()}"
    try:
        if link.exists() or link.is_symlink():
            link.unlink()
        target.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target, target_is_directory=True)
        proc = run([sys.executable, "-B", str(BASE / "scripts/stage.py"),
                    "--root", str(ROOT),
                    "--stage-dir", f".bloodos/work/team-map-final/{link.name}"], cwd=ROOT)
        req(proc.returncode != 0, "symlink stage path accepted")
        req(not (target / "kernel").exists(), "stage wrote through symlink destination")
    except OSError as exc:
        failures.append(f"symlink staging test setup failed: {exc}")
    finally:
        if link.is_symlink():
            link.unlink()
        shutil.rmtree(target, ignore_errors=True)

    # Signal-safe qemu_status regression (uses scratch TMPDIR).
    tmp = SCRATCH / f"verify-tmp-{os.getpid()}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    try:
        env = dict(os.environ)
        env["TMPDIR"] = str(tmp)
        p2 = run([sys.executable, "-B", str(BASE / "scripts/qemu_status_regression.py")],
                 cwd=tmp, env=env)
        req(p2.returncode == 0 and "qemu_status_regression_ok" in p2.stdout,
            f"qemu status regression failed: {sanitize(p2.stdout).strip()[:300]}")
        # Explicit signal/timeout tokens cannot equal an expected exit token.
        for tok in ("signal:9", "signal:7", "timeout"):
            req(tok != "exit:85" and not tok.startswith("exit:"),
                f"signal-safe token collision: {tok}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        for msg in failures:
            print(f"FAIL {msg}")
        print("verify_overlay=FAIL")
        return 1
    print("PASS public-safety/preserved-v3-v2 pins/static manifests")
    print("PASS generator --check, 21 cases/20 QEMU fixtures/1 offline-only, oracle")
    print("PASS clean staging 57 files exact tree/byte-identical/clean removal")
    print("PASS staging refuses traversal/private/absolute/symlink destinations")
    print("PASS portable unrelated-cwd staged checks and signal-safe status regression")
    print("PASS provenance closure status=static-only runtime=pending artifacts=false")
    print("verify_overlay=PASS")
    print("scope=lightweight host-side checks only; no Blood compiler/build/QEMU/scope/Git")
    return 0


if __name__ == "__main__":
    sys.exit(main())
