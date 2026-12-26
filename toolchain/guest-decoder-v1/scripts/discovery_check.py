#!/usr/bin/env python3
"""Fail-closed static model of Blood compiler test discovery for staged boot_emit.

Mirrors the pinned Blood compiler's manifest omission rule: a standalone package
whose `package.blood` omits `batches:` splits canonical test paths
(`*_tests.blood`, `*_test.blood`, `*_spec.blood`, `tests.blood`, `tests/**`)
into an inferred `[.Test, .Leaf]` batch, excluded from ordinary production loads.
No compiler is invoked here; the gated runner additionally checks real `--list`
and `test --engine vm` receipts.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_lib as pl

EXPECTED_TEST_NAMES = [
    "real jump displacement containing 0f05 decodes as data",
    "valid executable with 0f05 bytes in branch displacement is accepted",
    "0f05 and unsupported bytes inside immediates or displacements are data",
    "actual syscall instructions are rejected at instruction boundaries",
    "direct branch targets into embedded bytes or outside the segment are rejected",
    "unsupported and truncated instructions fail closed",
    "canonical startup tail and freestanding trap stubs are accepted",
    "legacy-prefixed FF15 indirect calls reject as noncanonical",
    "indirect jumps reject while canonical GOT calls record a resolution slot",
    "66-prefixed near branches fail closed as vendor-ambiguous",
    "invalid ModRM forms reject while 8F /0 POP r/m64 is accepted",
    "prefix truncation, maximum length, overlong and prefixed syscalls are exact",
    "cross-RX direct calls validate globally and prefix-sequence targets reject",
]


def is_test_file_path(path: str) -> bool:
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return (
        norm.endswith("_tests.blood")
        or norm.endswith("_test.blood")
        or norm.endswith("_spec.blood")
        or norm == "tests.blood"
        or norm.endswith("/tests.blood")
        or norm.startswith("tests/")
        or "/tests/" in norm
    )


def parse_package_manifest(text: str) -> dict:
    m = re.search(r"Package\s*\{(.*)\}\s*$", text, re.S)
    if not m:
        raise ValueError("package.blood is not a Package { .. } value")
    body = m.group(1)
    name_m = re.search(r'\bname\s*:\s*"([^"]+)"', body)
    entry_m = re.search(r'\bentry\s*:\s*"([^"]+)"', body)
    src_m = re.search(r'\bsrc\s*:\s*"([^"]+)"', body)
    if not name_m:
        raise ValueError("Package.name missing")
    if re.search(r"\bbatches\s*:", body):
        raise ValueError("explicit batches: present; release check requires inferred discovery")
    return {
        "name": name_m.group(1),
        "entry": entry_m.group(1) if entry_m else None,
        "src": src_m.group(1) if src_m else None,
    }


def discover(pkg_dir: Path) -> dict:
    manifest_path = pkg_dir / "package.blood"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError("missing/symlinked package.blood")
    meta = parse_package_manifest(manifest_path.read_text())
    if meta["name"] != "boot.emit" or meta["entry"] != "boot.emit.main":
        raise ValueError("package name/entry changed")
    if meta["src"] not in (None, ".", "./"):
        raise ValueError("unexpected src override")
    files = []
    for p in sorted(pkg_dir.rglob("*.blood")):
        if p.is_symlink() or not p.is_file():
            raise ValueError(f"symlinked/non-file source {p}")
        rel = p.relative_to(pkg_dir).as_posix()
        if any(part.startswith(".") for part in rel.split("/")):
            raise ValueError(f"hidden source path {rel}")
        if rel == "package.blood":
            continue
        files.append(rel)
    test_paths = sorted(f for f in files if is_test_file_path(f))
    prod_paths = [f for f in files if not is_test_file_path(f)]
    batches = []
    if not test_paths:
        batches.append({"name": meta["name"], "marks": [], "include": ["*"], "exclude": []})
    else:
        batches.append({"name": meta["name"], "marks": [], "include": ["*"], "exclude": test_paths})
        batches.append({
            "name": "tests-tests" if meta["name"] == "tests" else "tests",
            "marks": ["Test", "Leaf"],
            "include": test_paths,
            "exclude": [],
        })
    return {
        "package": meta,
        "files": files,
        "ordinary": prod_paths,
        "test": test_paths,
        "batches": batches,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, help="staged boot_emit directory")
    ap.add_argument("--root", default=None, help="clean source root for package pin check")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--log", default=None)
    args = ap.parse_args()

    problems: list[str] = []
    pkg_problems = pl.verify_package_pins()
    if pkg_problems:
        problems.extend(pkg_problems[:6])
    try:
        root = Path(args.root).resolve() if args.root else pl.find_checkout(pl.PKG)
        manifest = pl.load_manifest()
        pkg_blood = root / "toolchain/boot_emit/package.blood"
        if not sha_ok(
            pkg_blood,
            manifest["support_files"]["toolchain/boot_emit/package.blood"]["sha256"],
        ):
            problems.append("clean source root support pin mismatch")
    except Exception as exc:
        problems.append(f"root check failed: {exc}")

    stage = Path(args.stage)
    if not stage.is_dir() or stage.is_symlink():
        problems.append("stage directory missing/symlinked")
        result = {"pass": False, "problems": problems}
    else:
        try:
            plan = discover(stage)
            result = {"pass": True, "plan": plan, "problems": problems}
            want_tests = ["x86_decode_tests.blood"]
            want_ord = ["main.blood", "x86.blood"]
            if plan["test"] != want_tests:
                problems.append(f"inferred test batch mismatch: {plan['test']} != {want_tests}")
            if plan["ordinary"] != want_ord:
                problems.append(f"ordinary modules mismatch: {plan['ordinary']} != {want_ord}")
            test_batch = [b for b in plan["batches"] if "Test" in b["marks"] and "Leaf" in b["marks"]]
            if len(test_batch) != 1 or test_batch[0]["include"] != want_tests:
                problems.append("missing inferred [.Test, .Leaf] batch for x86_decode_tests.blood")
            prod_batch = [b for b in plan["batches"] if b["name"] == "boot.emit"]
            if len(prod_batch) != 1 or "x86_decode_tests.blood" not in prod_batch[0]["exclude"]:
                problems.append("ordinary batch does not exclude canonical test file")
            test_path = stage / "x86_decode_tests.blood"
            names = re.findall(r'(?m)^\s*test\s+"([^"]+)"\s*\{', test_path.read_text())
            if names != EXPECTED_TEST_NAMES:
                problems.append(
                    f"Blood test declarations changed/missing: got {len(names)} expected {len(EXPECTED_TEST_NAMES)}"
                )
            main_text = (stage / "main.blood").read_text()
            if "x86_decode_tests" in main_text:
                problems.append("main.blood references test module; discovery must own tests")
            result["test_names"] = names
        except Exception as exc:
            result = {"pass": False, "problems": [str(exc)]}
    result["pass"] = not problems and result.get("pass", False)
    result["problems"] = problems
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.log:
        Path(args.log).write_text(text)
    if args.json:
        sys.stdout.write(text)
    else:
        print(
            f"discovery_check: pass={result['pass']} tests={len(result.get('test_names', []))} "
            f"ordinary={len(result.get('plan', {}).get('ordinary', []))} problems={len(problems)}"
        )
        for p in problems:
            print(f"FAIL {p}", file=sys.stderr)
    return 0 if result["pass"] else 1


def sha_ok(path: Path, want: str) -> bool:
    return path.is_file() and not path.is_symlink() and pl.sha_path(path) == want


if __name__ == "__main__":
    raise SystemExit(main())
