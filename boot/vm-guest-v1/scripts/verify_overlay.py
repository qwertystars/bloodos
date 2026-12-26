#!/usr/bin/env python3
"""Self-contained lightweight checks for the tracked vm-guest-v1 overlay.

Verifies guest source static purity/markers, clean 11-entry byte-identical
staging, refusal of private/escaping/symlink stage paths, portable execution from
an unrelated working directory, provenance closure, and absence of upstream
mirrors/host paths. All mutable scratch stays under checkout-local
`.bloodos/work/team-vm-evidence-fix/` and is cleaned. No compiler, build, QEMU,
Git write, network, or heavy job is used.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
from overlay_paths import (  # noqa: E402
    GUEST_FILES,
    OVERLAY_PINNED_FILES,
    OVERLAY_REL,
    ROLLBACK_MARKERS,
    SCRATCH_REL,
    base_from_script,
    ensure_scratch_root,
    find_repo_root,
    resolve_contained_scratch_dir,
    sha256_file,
)

BASE = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(BASE)
SCRATCH = REPO / SCRATCH_REL
FORBIDDEN = [
    r"\bstd\b", r"\bVec\b", r"\bBox\b", r"\bMap\b", r"\bSet\b", r"\bmalloc\b",
    r"\bffi\b", r"\basm\b", r"\bsyscall\b", r"\bextern\b", r"\bunsafe\b", r"@c_",
]


def strip_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def balanced(text: str) -> tuple[bool, str]:
    pairs = {"{": "}", "(": ")", "[": "]"}
    stack: list[str] = []
    in_str = False
    escaped = False
    for i, ch in enumerate(text):
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in pairs:
            stack.append(pairs[ch])
        elif ch in pairs.values():
            if not stack or stack.pop() != ch:
                return False, f"unmatched {ch} at {i}"
    if stack:
        return False, f"unclosed delimiters {stack[-3:]}"
    return True, "balanced"


def run(argv: list[str], cwd: Path | None = None):
    return subprocess.run(argv, cwd=str(cwd) if cwd else None,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)


def main() -> int:
    failures: list[str] = []

    def req(ok: bool, msg: str) -> None:
        if not ok:
            failures.append(msg)

    req(BASE == REPO / OVERLAY_REL, "overlay base location mismatch")
    if BASE.is_dir():
        allowed_top = {"README.md", "PROVENANCE.json", "run.sh", "source", "scripts", "evidence"}
        actual_top = {p.name for p in BASE.iterdir()}
        extra_top = actual_top - allowed_top
        req(not extra_top, f"unexpected top-level overlay files: {sorted(extra_top)}")
        for name in ("__pycache__", ".scratch", "stage", "private"):
            req(not any(BASE.rglob(name)), f"unexpected private/cache sibling {name}")

    for rel in OVERLAY_PINNED_FILES:
        p = BASE / rel
        req(p.is_file() and not p.is_symlink(), f"missing/symlink overlay file {rel}")
    guest_dir = BASE / "source" / "guest"
    req(guest_dir.is_dir() and sorted(p.name for p in guest_dir.iterdir()) == sorted(GUEST_FILES),
        "guest directory has unexpected/private siblings")
    for name in ("elf.blood", "placement.blood", "memory.blood", "vm.blood"):
        req(not (BASE / "source" / name).exists() and not (BASE / name).exists()
            and not (guest_dir / name).exists(), f"upstream mirror present {name}")

    for name in ("vm_guest.blood", "vm_guest_tests.blood", "main.blood"):
        raw = (guest_dir / name).read_text(encoding="utf-8")
        code = strip_comments(raw)
        ok, msg = balanced(code)
        req(ok, f"{name} delimiter check: {msg}")
        for pattern in FORBIDDEN:
            req(re.search(pattern, code) is None, f"{name} forbidden token {pattern}")
        req(re.search(r"\[\s*\]", code) is None, f"{name} empty slice literal")
    core_raw = (guest_dir / "vm_guest.blood").read_text(encoding="utf-8")
    core = strip_comments(core_raw)
    tests_raw = (guest_dir / "vm_guest_tests.blood").read_text(encoding="utf-8")
    codes = [int(x) for x in re.findall(r"GuestError\s*\{\s*code:\s*(\d+)u8\s*\}", core)]
    req(bool(codes) and max(codes) <= 26, "guest error codes exceed mapping")
    req(len(re.findall(r'(?m)^test "', tests_raw)) == 6, "expected 6 host test blocks")
    for needle in (
        "scenario_negative_fixtures",
        "state_w = [0u64; 2]",
        "need_page_sentinel(bad_dyn_pages[0], 14u8)?",
        "with_kind(dyn_placed, elf.ElfKind.Exec)",
        "low_window",
        "forged_span_plan(), forged_span_placement(), 0x100u64, window",
        "rw_pages[1].zero_suffix == 0xf00u64",
        "dyn_pages[0].vaddr == 0x301000u64",
    ):
        req(needle in core, f"integrated guest missing {needle}")
    for needle in ROLLBACK_MARKERS:
        req(needle in core, f"integrated guest missing rollback marker {needle}")

    prov_path = BASE / "PROVENANCE.json"
    req(prov_path.is_file(), "missing PROVENANCE.json")
    if prov_path.is_file():
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        req(prov.get("status") == "planning-only-runtime-pending",
            "provenance status must label planning-only/runtime pending")
        req(prov.get("runtime", {}).get("state") == "pending",
            "runtime/publication must remain pending")
        req(prov.get("runtime", {}).get("artifacts_published") is False,
            "artifacts must not be claimed published")
        req(prov.get("runtime", {}).get("artifact_namespace") is None,
            "artifact_namespace must remain null")
        req(prov.get("runtime", {}).get("independent_review") == "pending",
            "independent review must remain pending")
        for rel in OVERLAY_PINNED_FILES:
            p = BASE / rel
            if p.is_file():
                req(prov.get("overlay_files", {}).get(rel) == sha256_file(p),
                    f"provenance hash mismatch {rel}")
        prov_text = prov_path.read_text(encoding="utf-8")
        home_re = re.compile(re.escape("/" + "home/") + r"[A-Za-z0-9._-]+")
        req(home_re.search(prov_text) is None, "provenance contains host path fragment")
        req(str(REPO) not in prov_text, "provenance contains checkout path")

    # Staging: byte-identical 11 entries, exact tree, no private siblings, clean removal.
    stage_py = BASE / "scripts" / "stage.py"
    stage_name = "verify-stage"
    proc = run([sys.executable, "-B", str(stage_py), "--stage-dir", stage_name], cwd=BASE)
    out = proc.stdout.decode("utf-8", "replace")
    req(proc.returncode == 0, f"stage.py failed rc={proc.returncode}")
    req("staging_result=PASS" in out, "stage result PASS missing")
    req("entries=11" in out, "stage manifest entry count not 11")
    stage = SCRATCH / stage_name
    manifest = stage / "MANIFEST.sha256"
    req(manifest.is_file(), "stage manifest missing")
    if manifest.is_file():
        lines = [ln for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        req(len(lines) == 11, f"manifest lines {len(lines)} != 11")
        expected_stage = (
            {f"pkg/{name}" for _, name in [
                ("components/vm/vm.blood", "vm.blood"),
                ("components/elf/elf.blood", "elf.blood"),
                ("components/elf/placement.blood", "placement.blood"),
                ("components/elf/fixtures/ubuntu_fixtures.blood", "ubuntu_fixtures.blood"),
                ("components/memory/memory.blood", "memory.blood"),
            ]}
            | {f"pkg/{name}" for name in GUEST_FILES}
            | {"emit/package.blood", "emit/main.blood", "MANIFEST.sha256"}
        )
        actual_stage = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
        req(actual_stage == expected_stage, f"unexpected staged entries {sorted(actual_stage)}")
        for p in stage.rglob("*"):
            req(not p.is_symlink(), f"symlink in stage {p.relative_to(stage)}")
        for line in lines:
            m = re.match(r"^([0-9a-f]{64})  (\S+)  owner=(\S+)$", line)
            req(m is not None, f"malformed manifest line {line}")
            if not m:
                continue
            digest, rel, owner_rel = m.groups()
            staged = stage / rel
            owner = BASE / owner_rel[len(OVERLAY_REL.as_posix()) + 1:] if owner_rel.startswith(
                OVERLAY_REL.as_posix() + "/") else REPO / owner_rel
            req(staged.is_file() and sha256_file(staged) == digest,
                f"staged digest mismatch {rel}")
            req(owner.is_file() and owner.read_bytes() == staged.read_bytes(),
                f"staged owner mismatch {owner_rel}")
    clean = run([sys.executable, "-B", str(stage_py), "--stage-dir", stage_name, "--clean"], cwd=BASE)
    clean_out = clean.stdout.decode("utf-8", "replace")
    req(clean.returncode == 0 and "staging_clean=PASS" in clean_out, "stage clean failed")
    req(not stage.exists(), "stage directory remains after clean")

    # Path containment / private-sibling refusals for staging destinations.
    for bad in ("../escape", ".bloodos/private", "private/stage", ".hidden", "/tmp/vm-guest-stage"):
        proc = run([sys.executable, "-B", str(stage_py), "--stage-dir", bad], cwd=BASE)
        req(proc.returncode != 0, f"stage escape path accepted: {bad}")
    # A pre-existing symlink stage path must be refused and not followed.
    link = SCRATCH / "verify-link-stage"
    target = SCRATCH / "verify-link-target"
    try:
        if link.exists() or link.is_symlink():
            link.unlink()
        target.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target, target_is_directory=True)
        proc = run([sys.executable, "-B", str(stage_py), "--stage-dir", link.name], cwd=BASE)
        req(proc.returncode != 0, "symlink stage path accepted")
        req(not (target / "pkg").exists(), "stage wrote through symlink destination")
    finally:
        if link.is_symlink():
            link.unlink()
        if target.exists():
            shutil.rmtree(target)

    # Portable discovery: run from an unrelated cwd under scratch, not checkout root.
    cwd_dir = SCRATCH / "portable-cwd"
    shutil.rmtree(cwd_dir, ignore_errors=True)
    cwd_dir.mkdir(parents=True, exist_ok=True)
    try:
        for script, marker in (
            ("static_review.py", "checks=PASS"),
            ("reference_model_test.py", "reference_model_tests=7 failed=0"),
            ("model_tests.py", "review_model_tests=6 failed=0"),
            ("independent_fixtures.py", "independent_fixtures=6 failed=0"),
        ):
            proc = run([sys.executable, "-B", str(BASE / "scripts" / script)], cwd=cwd_dir)
            text = proc.stdout.decode("utf-8", "replace")
            req(proc.returncode == 0 and marker in text,
                f"portable/check failed for {script} rc={proc.returncode}")
    finally:
        shutil.rmtree(cwd_dir, ignore_errors=True)

    if failures:
        for msg in failures:
            print(f"FAIL {msg}")
        print("verify_overlay=FAIL")
        return 1
    print("PASS guest static/purity/markers codes_max=%d host_tests=6" % max(codes))
    print("PASS clean staging entries=11 exact_tree=true no_private_siblings=true stage_absent=true")
    print("PASS path containment rejects traversal/private/hidden/absolute/symlink destinations")
    print("PASS portable discovery from unrelated cwd")
    print("PASS provenance closure planning_only=true runtime_pending=true")
    print("verify_overlay=PASS")
    print("scope=lightweight host checks only; no Blood compiler/build/QEMU/scope/Git")
    return 0


if __name__ == "__main__":
    sys.exit(main())
