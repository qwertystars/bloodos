#!/usr/bin/env python3
"""Portable evidence-schema and exit-mapping negative regressions.

Builds an isolated scratch checkout from public tracked inputs (git HEAD when
available, otherwise the current checkout files) plus this overlay, constructs
synthetic lightweight evidence accepted by both evidence validators, then
requires the following injected faults to be rejected:

  1. substituted components/vm/vm.blood source
  2. substituted components/elf/elf.blood source
  3. stale results.json after overlay/provenance change
  4. missing/comment-spoofed rollback poststate marker in guest source
  5. signal status token colliding with expected guest exit
  6. timeout status token colliding with expected guest exit
  7. main.blood exit-mapping collision (source-derived parser expectations)

No compiler, build, QEMU, scope, Git write, network, or external scratch is
used. All temporary trees live under checkout-local
`.bloodos/work/team-vm-evidence-fix/` and are removed.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_paths import (  # noqa: E402
    base_from_script,
    ensure_scratch_root,
    find_repo_root,
)

OVERLAY = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(OVERLAY)

TRACKED_FILES = [
    "components/vm/vm.blood",
    "components/elf/elf.blood",
    "components/elf/placement.blood",
    "components/elf/fixtures/ubuntu_fixtures.blood",
    "components/memory/memory.blood",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "boot/kernel/package.blood",
    "boot/kernel/memory.blood",
    "boot/expected-sha256sums.v3",
    "boot/out/v3/SHA256SUMS",
    "boot/out/v3/boot-image.elf",
    "boot/out/v3/kernel-payload.elf",
    "boot/hardening-fixtures/fault_abi.json",
    "boot/hardening-fixtures/early_map_cases.json",
    "boot/tests/hardening/check_emitted_wx.py",
    "boot/tests/hardening/qemu_status.py",
]

INPUT_RELS = [
    "components/vm/vm.blood",
    "components/elf/elf.blood",
    "components/elf/placement.blood",
    "components/elf/fixtures/ubuntu_fixtures.blood",
    "components/memory/memory.blood",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "boot/vm-guest-v1/source/guest/package.blood",
    "boot/vm-guest-v1/source/guest/main.blood",
    "boot/vm-guest-v1/source/guest/vm_guest.blood",
    "boot/vm-guest-v1/source/guest/vm_guest_tests.blood",
]

STAGE_ENTRIES = [
    ("pkg/vm.blood", "components/vm/vm.blood"),
    ("pkg/elf.blood", "components/elf/elf.blood"),
    ("pkg/placement.blood", "components/elf/placement.blood"),
    ("pkg/ubuntu_fixtures.blood", "components/elf/fixtures/ubuntu_fixtures.blood"),
    ("pkg/memory.blood", "components/memory/memory.blood"),
    ("pkg/package.blood", "boot/vm-guest-v1/source/guest/package.blood"),
    ("pkg/main.blood", "boot/vm-guest-v1/source/guest/main.blood"),
    ("pkg/vm_guest.blood", "boot/vm-guest-v1/source/guest/vm_guest.blood"),
    ("pkg/vm_guest_tests.blood", "boot/vm-guest-v1/source/guest/vm_guest_tests.blood"),
    ("emit/package.blood", "toolchain/boot_emit/package.blood"),
    ("emit/main.blood", "toolchain/boot_emit/main.blood"),
]

ARTIFACTS = ("guest-map-payload.elf", "guest-map-image.elf", "boot-emit")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def public_tracked_bytes(checkout: Path, rel: str) -> bytes:
    if (checkout / ".git").exists():
        cp = subprocess.run(
            ["git", "-C", str(checkout), "show", f"HEAD:{rel}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if cp.returncode != 0:
            raise RuntimeError(f"not a public tracked HEAD file: {rel}: "
                               f"{cp.stderr.decode(errors='replace').strip()}")
        return cp.stdout
    p = checkout / rel
    if not p.is_file() or p.is_symlink():
        raise RuntimeError(f"missing/symlink public file: {rel}")
    return p.read_bytes()


def make_payload_elf() -> bytes:
    b = bytearray(0x200)
    b[0:16] = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    struct.pack_into("<H", b, 16, 2)      # ET_EXEC
    struct.pack_into("<H", b, 18, 62)     # x86-64
    struct.pack_into("<I", b, 20, 1)
    struct.pack_into("<Q", b, 24, 0x400000)
    struct.pack_into("<Q", b, 32, 64)     # e_phoff
    struct.pack_into("<H", b, 52, 64)     # e_ehsize
    struct.pack_into("<H", b, 54, 56)     # e_phentsize
    struct.pack_into("<H", b, 56, 1)      # e_phnum
    off = 64
    struct.pack_into("<IIQQQQQQ", b, off,
                     1, 5, 0x100, 0x400000, 0x400000, 1, 1, 0x1000)
    b[0x100] = 0xC3  # ret, no syscall
    return bytes(b)


def make_image_elf(payload: bytes) -> bytes:
    b = bytearray(0x1001)
    b[0:16] = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8
    struct.pack_into("<H", b, 16, 2)      # ET_EXEC
    struct.pack_into("<H", b, 18, 3)      # x86
    struct.pack_into("<I", b, 20, 1)
    struct.pack_into("<I", b, 24, 0x400000)
    struct.pack_into("<I", b, 28, 52)     # e_phoff
    struct.pack_into("<H", b, 40, 52)     # e_ehsize
    struct.pack_into("<H", b, 42, 32)     # e_phentsize
    struct.pack_into("<H", b, 44, 1)      # e_phnum
    struct.pack_into("<IIIIIIII", b, 52,
                     1, 0x1000, 0x400000, 0x400000, 1, 1, 5, 0x1000)
    b[0x1000] = payload[0x100]
    return bytes(b)


def write_artifacts(art: Path) -> None:
    payload = make_payload_elf()
    image = make_image_elf(payload)
    (art / "guest-map-payload.elf").write_bytes(payload)
    (art / "guest-map-image.elf").write_bytes(image)
    (art / "boot-emit").write_bytes(b"#!/bin/sh\n# synthetic test stub\n")


def stage_manifest_text(repo: Path) -> str:
    lines = []
    for stage_rel, owner_rel in STAGE_ENTRIES:
        owner = repo / owner_rel
        lines.append(f"{sha256_file(owner)}  {stage_rel}  owner={owner_rel}")
    return "\n".join(lines) + "\n"


def input_hash_text(repo: Path) -> str:
    return "".join(f"{sha256_file(repo / rel)}  {rel}\n" for rel in INPUT_RELS)


def artifact_hash_text(art: Path) -> str:
    return "".join(f"{sha256_file(art / name)}  {name}\n" for name in ARTIFACTS)


def build_evidence(repo: Path, run_dir: Path) -> None:
    art = run_dir / "artifacts"
    log = run_dir / "evidence" / "logs"
    art.mkdir(parents=True, exist_ok=True)
    log.mkdir(parents=True, exist_ok=True)
    write_artifacts(art)
    (log / "stage-manifest.sha256").write_text(stage_manifest_text(repo), encoding="utf-8")
    (log / "input-sha256.txt").write_text(input_hash_text(repo), encoding="utf-8")
    (log / "artifact-sha256.txt").write_text(artifact_hash_text(art), encoding="utf-8")
    (log / "qemu-status.txt").write_text(
        "qemu_version QEMU emulator version 10.2.1 (synthetic)\n"
        "guest64a exit:201\n"
        "guest64b exit:201\n"
        "guest128 exit:201\n", encoding="utf-8")
    (log / "wx-check.log").write_text(
        "emitted_wx_static_ok: synthetic fixture\n", encoding="utf-8")
    (log / "host-tests.log").write_text(
        "ok listed=0 picked=6 executed=6 passed=6 failed=0 skipped=0 refused=0\n",
        encoding="utf-8")


def update_input_hash(run_dir: Path, rel: str, digest: str) -> None:
    path = run_dir / "evidence" / "logs" / "input-sha256.txt"
    out = []
    found = False
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[1].strip() == rel:
            out.append(f"{digest}  {rel}")
            found = True
        else:
            out.append(line)
    if not found:
        raise RuntimeError(f"input log entry missing: {rel}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def update_stage_hash(run_dir: Path, stage_rel: str, digest: str) -> None:
    path = run_dir / "evidence" / "logs" / "stage-manifest.sha256"
    out = []
    found = False
    pat = re.compile(rf"^[0-9a-f]{{64}}  {re.escape(stage_rel)}  owner=(\S+)$")
    for line in path.read_text(encoding="utf-8").splitlines():
        m = pat.match(line)
        if m:
            out.append(f"{digest}  {stage_rel}  owner={m.group(1)}")
            found = True
        else:
            out.append(line)
    if not found:
        raise RuntimeError(f"stage manifest entry missing: {stage_rel}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def run_script(script: Path, run_name: str, repo: Path):
    cp = subprocess.run(
        [sys.executable, "-B", str(script), "--run-dir", run_name],
        cwd=str(repo), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, check=False)
    return cp.returncode, cp.stdout


def existing_fixture_exits(repo: Path) -> set[int]:
    out: set[int] = set()

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("exit", "success_exit") and isinstance(v, int):
                    out.add(v)
                else:
                    walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    for rel in ("boot/hardening-fixtures/fault_abi.json",
                "boot/hardening-fixtures/early_map_cases.json"):
        walk(json.loads((repo / rel).read_text(encoding="utf-8")))
    return out


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.pop(0)
    return mod


def main() -> int:
    scratch_root = ensure_scratch_root(REPO)
    tmp = Path(tempfile.mkdtemp(prefix="negative-", dir=str(scratch_root)))
    if tmp.resolve().parent != scratch_root.resolve():
        raise SystemExit("negative_tests: scratch directory escaped containment")
    repo = tmp / "repo"
    scratch = repo / ".bloodos" / "work" / "team-vm-evidence-fix"
    results: list[tuple[str, bool, str]] = []
    try:
        for rel in TRACKED_FILES:
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(public_tracked_bytes(REPO, rel))
        fake_overlay = repo / "boot" / "vm-guest-v1"
        shutil.copytree(OVERLAY, fake_overlay, symlinks=False,
                        ignore=shutil.ignore_patterns("__pycache__", "evidence"))

        scripts = fake_overlay / "scripts"
        check_py = scripts / "check_evidence.py"
        verify_py = scripts / "verify_heavy_evidence.py"

        run = scratch / "run"
        build_evidence(repo, run)
        rc, out = run_script(check_py, "run", repo)
        if rc != 0:
            raise RuntimeError(f"positive check_evidence failed rc={rc}: {out}")
        rc, out = run_script(verify_py, "run", repo)
        if rc != 0:
            raise RuntimeError(f"positive verify_heavy_evidence failed rc={rc}: {out}")
        results.append(("positive-valid-evidence", True, "accepted"))

        def clone(name: str) -> Path:
            dest = scratch / name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(run, dest)
            return dest

        # 1/2. Substituted VM and ELF owner sources with matching logs.
        for label, owner_rel, stage_rel in (
            ("sub-vm-source", "components/vm/vm.blood", "pkg/vm.blood"),
            ("sub-elf-source", "components/elf/elf.blood", "pkg/elf.blood"),
        ):
            neg = clone(f"run-{label}")
            src = repo / owner_rel
            orig = src.read_bytes()
            try:
                src.write_bytes(orig + b"\n// substituted source regression\n")
                new_hash = sha256_file(src)
                update_input_hash(neg, owner_rel, new_hash)
                update_stage_hash(neg, stage_rel, new_hash)
                rc1, _ = run_script(check_py, neg.name, repo)
                rc2, _ = run_script(verify_py, neg.name, repo)
                rejected = rc1 != 0 and rc2 != 0
                results.append((label, rejected, f"check_rc={rc1} verify_rc={rc2}"))
            finally:
                src.write_bytes(orig)

        # 3. Stale results after overlay script change + provenance refresh.
        neg = clone("run-stale-results")
        run_all = fake_overlay / "scripts" / "run_all.py"
        prov = fake_overlay / "PROVENANCE.json"
        run_all_orig = run_all.read_bytes()
        prov_orig = prov.read_bytes()
        try:
            run_all.write_bytes(run_all_orig + b"\n# stale-results regression change\n")
            regen = subprocess.run(
                [sys.executable, "-B", str(scripts / "write_provenance.py")],
                cwd=str(repo), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, check=False)
            if regen.returncode != 0:
                raise RuntimeError(f"stale provenance refresh failed: {regen.stdout}")
            rc2, _ = run_script(verify_py, neg.name, repo)
            results.append(("stale-results-after-overlay-change", rc2 != 0,
                            f"verify_rc={rc2}"))
        finally:
            run_all.write_bytes(run_all_orig)
            prov.write_bytes(prov_orig)

        # 4. Forged PASS token with no valid Blood ok summary line.
        neg = clone("run-forged-pass-token")
        (neg / "evidence" / "logs" / "host-tests.log").write_text(
            "PASS synthetic host tests\npassed=6 failed=0\n", encoding="utf-8")
        rc1, _ = run_script(check_py, neg.name, repo)
        rc2, _ = run_script(verify_py, neg.name, repo)
        results.append(("forged-pass-token-host-summary", rc1 != 0 and rc2 != 0,
                        f"check_rc={rc1} verify_rc={rc2}"))

        # 5. Missing rollback poststate assertion, comment-spoofed.
        neg = clone("run-missing-rollback")
        guest = fake_overlay / "source" / "guest" / "vm_guest.blood"
        guest_orig = guest.read_bytes()
        target_line = "    need(state3[0] == corrupted_word, 18u8)?\n"
        try:
            text = guest_orig.decode("utf-8")
            if target_line not in text:
                raise RuntimeError("rollback assertion target line missing")
            mutated = text.replace(
                target_line,
                "    // need(state3[0] == corrupted_word, 18u8)?\n", 1)
            guest.write_text(mutated, encoding="utf-8")
            new_hash = sha256_file(guest)
            update_input_hash(
                neg, "boot/vm-guest-v1/source/guest/vm_guest.blood", new_hash)
            update_stage_hash(neg, "pkg/vm_guest.blood", new_hash)
            mod = load_module("neg_check_evidence", check_py)
            marker_rejected = False
            try:
                mod.require_rollback_markers(mutated)
            except AssertionError:
                marker_rejected = True
            rc1, _ = run_script(check_py, neg.name, repo)
            rc2, _ = run_script(verify_py, neg.name, repo)
            results.append(("missing-rollback-assertion",
                            marker_rejected and rc1 != 0 and rc2 != 0,
                            f"marker_rejected={marker_rejected} "
                            f"check_rc={rc1} verify_rc={rc2}"))
        finally:
            guest.write_bytes(guest_orig)

        # 5. Signal status token colliding with expected guest exit.
        neg = clone("run-signal-exit-collision")
        qlog = neg / "evidence" / "logs" / "qemu-status.txt"
        qtext = qlog.read_text(encoding="utf-8")
        qlog.write_text(qtext.replace(
            "guest64a exit:201\n",
            "guest64a signal:73\n"
            "guest64a exit:201\n", 1), encoding="utf-8")
        rc1, _ = run_script(check_py, neg.name, repo)
        rc2, _ = run_script(verify_py, neg.name, repo)
        results.append(("signal-exit-collision-token", rc1 != 0 and rc2 != 0,
                        f"check_rc={rc1} verify_rc={rc2}"))

        # 6. Timeout status token colliding with expected guest exit.
        neg = clone("run-timeout-exit-collision")
        qlog = neg / "evidence" / "logs" / "qemu-status.txt"
        qtext = qlog.read_text(encoding="utf-8")
        qlog.write_text(qtext.replace(
            "guest64a exit:201\n",
            "guest64a timeout\n"
            "guest64a exit:201\n", 1), encoding="utf-8")
        rc1, _ = run_script(check_py, neg.name, repo)
        rc2, _ = run_script(verify_py, neg.name, repo)
        results.append(("timeout-exit-collision-token", rc1 != 0 and rc2 != 0,
                        f"check_rc={rc1} verify_rc={rc2}"))

        # 7. Source-derived main.blood exit-mapping collision parser check.
        mod = load_module("neg_static_review", scripts / "static_review.py")
        parser_fn = getattr(mod, "evaluate_exit_mapping", None)
        if parser_fn is None:
            results.append(("main-exit-mapping-collision-parser", False,
                            "static_review lacks source-derived mapping parser"))
        else:
            main_raw = (fake_overlay / "source" / "guest" / "main.blood").read_text(
                encoding="utf-8")
            main_code = "\n".join(line.split("//", 1)[0] for line in main_raw.splitlines())
            reserved = existing_fixture_exits(repo) | set(range(129, 193)) | {1, 2, 124, 255}
            good_err, good_pass, good_fail = parser_fn(main_code, reserved)
            bad_plus = main_code.replace("100u8 + rc", "64u8 + rc")
            bad_clamp = main_code.replace("return 126u8", "return 127u8")
            plus_err, _, _ = parser_fn(bad_plus, reserved)
            clamp_err, _, _ = parser_fn(bad_clamp, reserved)
            expected_fail = set(range(203, 254, 2))
            ok = (not good_err and good_pass == 201 and good_fail == expected_fail
                  and len(good_fail) == 26 and bool(plus_err) and bool(clamp_err)
                  and bad_plus != main_code and bad_clamp != main_code)
            results.append(("main-exit-mapping-collision-parser", ok,
                            f"good_err={len(good_err)} plus_err={len(plus_err)} "
                            f"clamp_err={len(clamp_err)}"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    failed = 0
    negative_count = 0
    print("== negative tests (expected: every injected fault rejected) ==")
    for name, ok, detail in results:
        if not name.startswith("positive-"):
            negative_count += 1
        print(f"{'PASS' if ok else 'FAIL'} {name} ({detail})")
        if not ok:
            failed += 1
    print(f"negative_tests passed={len(results) - failed} failed={failed} "
          f"negative_regressions={negative_count}")
    print("scope=host-side synthetic evidence/static negative tests only; "
          "no compiler/build/QEMU/scope/Git write")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
