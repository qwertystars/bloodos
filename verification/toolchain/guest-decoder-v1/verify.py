#!/usr/bin/env python3
"""Independent static/package recheck for published toolchain/guest-decoder-v1.

Scope: host-side static verification only.  No Blood compiler execution, no
QEMU, no heavy scope, no Git writes, no external scratch, no delegation.

Inputs:
  * a clean public source export (default: git archive HEAD from this checkout)
  * the published package under toolchain/guest-decoder-v1/
  * this verification package's independent fixtures and preserved reused logs

Outputs:
  * optional JSON/log under the verification package's own evidence directory.
All temporary work is placed under
  <checkout>/.bloodos/work/team-decoder-independent/verify-run
and removed on exit.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "scripts"))
import independent_decoder as dec  # noqa: E402

FORBIDDEN_HOST_RE = re.compile(r"/(?:home|Users|root)/|" + "sri" + "jan")
EXPECTED_OVERLAY_TARGETS = [
    "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood",
]
HISTORICAL_CONTROLS = [
    "architecture/check_references.py",
    "boot/hardening-fixtures/validate_fixtures.py",
    "boot/tests/hardening/make_probe_fixtures.py",
    "toolchain/patches/blood-freestanding.patch",
    "verification/boot/v3/verify_static.py",
]


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def parse_sums(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not m:
            raise ValueError(f"bad checksum line: {line[:60]!r}")
        key = m.group(2)
        if key in out:
            raise ValueError(f"duplicate checksum entry: {key}")
        out[key] = m.group(1)
    return out


def run(argv, cwd=None, timeout=120, binary=False):
    proc = subprocess.run(
        argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )
    if binary:
        return proc.returncode, proc.stdout, proc.stderr
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def tree_hashes(root: Path, *, skip_dirs=()):
    result = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if any(rel == d or rel.startswith(d + "/") for d in skip_dirs):
            continue
        if p.is_symlink():
            result[rel] = "SYMLINK"
        elif p.is_file():
            result[rel] = sha_path(p)
    return result


def find_checkout(start: Path) -> Path:
    for p in [start.resolve(), *start.resolve().parents]:
        if (p / "PROJECT.md").is_file():
            return p
    raise RuntimeError("cannot locate checkout root (PROJECT.md)")


def checked_scratch(checkout: Path, arg: str | None) -> Path:
    root = checkout.resolve()
    base_parts = (".bloodos", "work", "team-decoder-independent")
    cur = root
    for part in base_parts:
        cur = cur / part
        if cur.is_symlink():
            raise RuntimeError(f"scratch path traverses symlink: {cur}")
        if cur.exists() and not cur.is_dir():
            raise RuntimeError(f"scratch component is not a directory: {cur}")
        cur.mkdir(mode=0o700, exist_ok=True)
    if arg:
        raw = Path(arg)
        if not raw.is_absolute():
            raw = root / raw
        norm = Path(os.path.normpath(str(raw)))
        try:
            rel = norm.relative_to(root)
        except ValueError:
            raise RuntimeError("scratch must stay inside checkout")
        if len(rel.parts) < 4 or tuple(rel.parts[:3]) != base_parts:
            raise RuntimeError("scratch must stay under checkout .bloodos/work/team-decoder-independent/")
        cur = root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise RuntimeError("scratch path traverses symlink")
        scratch = cur
    else:
        scratch = root / ".bloodos/work/team-decoder-independent/verify-run"
    if scratch.exists():
        if scratch.is_symlink() or not scratch.is_dir():
            raise RuntimeError("scratch destination is not a plain directory")
        shutil.rmtree(scratch)
    scratch.mkdir(mode=0o700, parents=True)
    return scratch


def export_clean_head(checkout: Path, dst: Path):
    rc, out, err = run(["git", "-C", str(checkout), "archive", "HEAD"], binary=True, timeout=120)
    if rc != 0:
        raise RuntimeError(f"git archive HEAD failed: {err.decode('utf-8', 'replace')[:200]}")
    dst.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(out), mode="r:") as tf:
        tf.extractall(dst, filter="data")
    return len(out)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def objdump_raw_boundaries(blob: bytes, segments, tmp_path: Path):
    out = []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        code = blob[seg["offset"]:seg["offset"] + seg["filesz"]]
        tmp_path.write_bytes(code)
        rc, stdout, stderr = run(
            ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64",
             "--insn-width=16", str(tmp_path)],
            timeout=120,
        )
        if rc != 0:
            raise RuntimeError(f"objdump failed: {stderr[:200]}")
        for line in stdout.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(.*)$", line)
            if m:
                out.append((seg["vaddr"] + int(m.group(1), 16), len(m.group(2).split())))
    return out


def objdump_raw_text(blob: bytes, segments, tmp_path: Path):
    texts = []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        tmp_path.write_bytes(blob[seg["offset"]:seg["offset"] + seg["filesz"]])
        rc, stdout, _stderr = run(
            ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64",
             "--insn-width=16", str(tmp_path)],
            timeout=120,
        )
        if rc == 0:
            texts.append(stdout)
    return "\n".join(texts)


def package_scanner_scan(scanner, blob, segments):
    issues = scanner.scan_segments(blob, segments)
    if not issues:
        return {"accepted": True, "error": "ok"}
    return {"accepted": False, "error": issues[0][0]}


def package_scanner_boundaries(scanner, blob, segments):
    out = []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        code = blob[seg["offset"]:seg["offset"] + seg["filesz"]]
        at = 0
        while at < len(code):
            ln, err, _op, _br = scanner.decode_instruction(code, at)
            if err != "ok":
                return out
            out.append((seg["vaddr"] + at, ln))
            at += ln
    return out


def package_model_boundaries(vr, blob, segments):
    out = []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        code = blob[seg["offset"]:seg["offset"] + seg["filesz"]]
        at = 0
        while at < len(code):
            ln, err, _op, _br = vr.decode_blood(code, at)
            if err != "Ok":
                return out
            out.append((seg["vaddr"] + at, ln))
            at += ln
    return out


def raw_0f05_hits(blob: bytes, segments):
    hits = []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        code = blob[seg["offset"]:seg["offset"] + seg["filesz"]]
        pos = 0
        while True:
            idx = code.find(b"\x0f\x05", pos)
            if idx < 0:
                break
            hits.append({
                "va": seg["vaddr"] + idx,
                "file_offset": seg["offset"] + idx,
            })
            pos = idx + 1
    return hits


def first_diff(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return {"index": i, "left": x, "right": y}
    if len(a) != len(b):
        return {"index": min(len(a), len(b)), "left_len": len(a), "right_len": len(b)}
    return None


def extract_source_table(text: str, name: str):
    m = re.search(r"const " + re.escape(name) + r": \[u8; \d+\] = \[(.*?)\]", text, re.S)
    if not m:
        raise ValueError(f"source table missing: {name}")
    return [int(v) for v in re.findall(r"(\d+)u8", m.group(1))]


def parse_source_op2_tag(text: str):
    marker = "priv fn op2_tag(op: u8) -> u8 {"
    start = text.index(marker)
    brace = text.index("{", start)
    depth = 0
    end = None
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    body = text[brace + 1:end]
    rules = []
    idx = 0
    while True:
        m = re.search(r"\bif\s+", body[idx:])
        if not m:
            break
        j = idx + m.end()
        b = body.index("{", j)
        cond = " ".join(body[j:b].split())
        close = body.index("}", b)
        inner = body[b + 1:close]
        rv = re.search(r"return\s+(\d+)u8", inner)
        if not rv:
            raise ValueError("op2 rule without return")
        rules.append((cond, int(rv.group(1))))
        idx = close + 1
    tail = body[idx:].strip()
    dm = re.fullmatch(r"(\d+)u8", tail)
    if not dm:
        raise ValueError(f"op2 default not parsed: {tail!r}")
    default = int(dm.group(1))

    allowed_nodes = (
        ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.Compare,
        ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
        ast.Name, ast.Load, ast.Constant,
    )

    def eval_rule(cond: str, op: int) -> bool:
        py = cond.replace("||", " or ").replace("&&", " and ")
        py = re.sub(r"(0x[0-9a-fA-F]+|\d+)u8", r"\1", py)
        py = re.sub(r"\btrue\b", "True", py)
        py = re.sub(r"\bfalse\b", "False", py)
        tree = ast.parse(py, mode="eval")
        for node in ast.walk(tree):
            if not isinstance(node, allowed_nodes):
                raise ValueError(f"unexpected op2 condition node: {type(node).__name__}")
            if isinstance(node, ast.Name) and node.id != "op":
                raise ValueError(f"unexpected op2 condition name: {node.id}")
            if isinstance(node, ast.Constant) and not isinstance(node.value, (int, bool)):
                raise ValueError("unexpected constant in op2 condition")
        return bool(eval(compile(tree, "<op2_cond>", "eval"), {"__builtins__": {}}, {"op": op}))

    mapping = {}
    for op in range(256):
        val = default
        for cond, ret in rules:
            if eval_rule(cond, op):
                val = ret
                break
        mapping[op] = val
    return mapping


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkout", default=None)
    ap.add_argument("--clean-source-root", default=None)
    ap.add_argument("--scratch-dir", default=None)
    ap.add_argument("--fixtures-dir", default=str(HERE / "fixtures"))
    ap.add_argument("--reused-evidence-dir", default=str(HERE / "reused-gated-evidence"))
    ap.add_argument("--evidence-dir", default=None)
    args = ap.parse_args()

    checkout = find_checkout(Path(args.checkout).resolve() if args.checkout else HERE)
    scratch = checked_scratch(checkout, args.scratch_dir)
    fixtures_dir = Path(args.fixtures_dir).resolve()
    reused_dir = Path(args.reused_evidence_dir).resolve()
    evidence_dir = Path(args.evidence_dir).resolve() if args.evidence_dir else None

    checks = []
    sections_detail = {}
    log_lines = []

    def scrub(value):
        if isinstance(value, str):
            s = value.replace(str(checkout), "<checkout>")
            s = s.replace(str(scratch), "<scratch>")
            s = s.replace(str(fixtures_dir), "<fixtures>")
            s = s.replace(str(reused_dir), "<reused-evidence>")
            return s
        if isinstance(value, dict):
            return {str(k): scrub(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [scrub(v) for v in value]
        if isinstance(value, Path):
            return scrub(str(value))
        return value

    def check(name: str, ok: bool, detail=None, section: str | None = None):
        sec = section or name.split(".", 1)[0]
        entry = {"name": name, "section": sec, "pass": bool(ok)}
        if detail is not None:
            entry["detail"] = scrub(detail)
        checks.append(entry)
        sections_detail.setdefault(sec, {"passed": 0, "total": 0})
        sections_detail[sec]["total"] += 1
        if ok:
            sections_detail[sec]["passed"] += 1
        suffix = ""
        if detail is not None and (not ok):
            suffix = ": " + json.dumps(scrub(detail), sort_keys=True)[:500]
        line = f"{'PASS' if ok else 'FAIL'} {name}{suffix}"
        log_lines.append(line)
        print(line)
        return ok

    clean_root = None
    exported = False
    try:
        # ---------------- environment / clean public source ----------------
        objdump = shutil.which("objdump")
        check("environment.objdump_available", objdump is not None, {"path": objdump})
        objdump_version = None
        if objdump:
            rc, out, _ = run(["objdump", "--version"])
            objdump_version = out.splitlines()[0] if out else None
            check("environment.objdump_version", rc == 0 and bool(objdump_version),
                  {"version": objdump_version})
        rc_py = subprocess.run([sys.executable, "--version"], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True).stdout.strip()
        head = None
        if (checkout / ".git").exists():
            rc_g, out_g, _ = run(["git", "-C", str(checkout), "rev-parse", "HEAD"])
            if rc_g == 0:
                head = out_g.strip()
        check("environment.python", sys.version_info >= (3, 10), {"version": rc_py})
        check("environment.objdump_present_for_disassembly", objdump is not None,
              {"version": objdump_version})

        clean_info = {"mode": "provided" if args.clean_source_root else "git-archive-HEAD",
                      "checkout_head": head}
        if args.clean_source_root:
            clean_root = Path(args.clean_source_root).resolve()
        else:
            clean_root = scratch / "clean-source"
            export_bytes = export_clean_head(checkout, clean_root)
            exported = True
            clean_info["archive_bytes"] = export_bytes
        check("clean_source.export_present", clean_root.is_dir(), clean_info)
        check("clean_source.no_git_metadata", not (clean_root / ".git").exists(),
              {"path": ".git"})
        check("clean_source.no_bloodos_metadata", not (clean_root / ".bloodos").exists(),
              {"path": ".bloodos"})
        clean_pkg = clean_root / "toolchain/guest-decoder-v1"
        work_pkg = checkout / "toolchain/guest-decoder-v1"
        check("clean_source.package_present", clean_pkg.is_dir(), {"path": "toolchain/guest-decoder-v1"})

        # Worktree published package must not have drifted from clean public export.
        skip = ("evidence",)
        clean_tree = tree_hashes(clean_pkg, skip_dirs=skip)
        work_tree = tree_hashes(work_pkg, skip_dirs=skip)
        check("clean_source.package_matches_worktree", clean_tree == work_tree,
              {"clean_files": len(clean_tree), "worktree_files": len(work_tree),
               "tree_sha256": sha_bytes(json.dumps(clean_tree, sort_keys=True).encode())})

        # ---------------- package integrity from clean source ----------------
        manifest = json.loads((clean_pkg / "manifest.json").read_text())
        check("package.manifest_identity",
              manifest.get("schema") == 1
              and manifest.get("package") == "guest-decoder-v1"
              and manifest.get("package_version") == "1.0.0",
              {"schema": manifest.get("schema"), "package": manifest.get("package"),
               "version": manifest.get("package_version"),
               "base_git_head": manifest.get("base_git_head")})

        overlay_info = manifest["overlay_files"]
        check("package.overlay_target_set",
              sorted(overlay_info) == sorted(EXPECTED_OVERLAY_TARGETS)
              and sorted(manifest.get("target_root_relative_paths", [])) == sorted(EXPECTED_OVERLAY_TARGETS),
              {"targets": sorted(overlay_info)})
        overlay_problems = []
        actual_overlay = {
            p.relative_to(clean_pkg / "overlay").as_posix()
            for p in (clean_pkg / "overlay").rglob("*") if p.is_file() or p.is_symlink()
        }
        if actual_overlay != set(overlay_info):
            overlay_problems.append("overlay file set mismatch")
        for rel, info in overlay_info.items():
            p = clean_pkg / "overlay" / rel
            if p.is_symlink() or not p.is_file() or sha_path(p) != info.get("sha256"):
                overlay_problems.append(f"overlay file pin mismatch: {rel}")
        check("package.overlay_file_hashes", not overlay_problems, overlay_problems[:5])

        overlay_sums = parse_sums((clean_pkg / "overlay.sha256").read_text())
        want_overlay_sums = {f"overlay/{rel}": info["sha256"] for rel, info in overlay_info.items()}
        check("package.overlay_sha256_manifest", overlay_sums == want_overlay_sums,
              {"entries": len(overlay_sums)})

        patch_info = {p["name"]: p["sha256"] for p in manifest["patches"]}
        actual_patches = {f"patches/{p.name}": sha_path(p) for p in (clean_pkg / "patches").glob("*.patch")}
        want_patches = {f"patches/{name}": sha for name, sha in patch_info.items()}
        patch_sums = parse_sums((clean_pkg / "patches/SHA256SUMS").read_text())
        check("package.patch_hashes",
              actual_patches == want_patches and patch_sums == want_patches,
              {"patches": sorted(patch_info)})
        check("package.combined_patch_present",
              "00-03-integrated.patch" in patch_info and len(patch_info) == 5,
              {"patches": sorted(patch_info)})

        fixture_sums = parse_sums((clean_pkg / "fixtures/SHA256SUMS").read_text())
        fixture_problems = []
        actual_fixture_files = {}
        for p in sorted((clean_pkg / "fixtures").rglob("*")):
            if p.is_symlink():
                fixture_problems.append(f"symlink in fixtures: {p.relative_to(clean_pkg)}")
                continue
            if not p.is_file():
                continue
            rel = p.relative_to(clean_pkg).as_posix()
            if rel == "fixtures/SHA256SUMS":
                continue
            actual_fixture_files[rel] = sha_path(p)
        if set(fixture_sums) != set(actual_fixture_files):
            fixture_problems.append("fixtures/SHA256SUMS coverage mismatch")
        for rel, h in actual_fixture_files.items():
            if fixture_sums.get(rel) != h:
                fixture_problems.append(f"fixture hash mismatch: {rel}")
        fixture_manifest_info = manifest.get("fixture_sums", {})
        if sha_path(clean_pkg / "fixtures/SHA256SUMS") != fixture_manifest_info.get("sha256"):
            fixture_problems.append("fixtures SHA256SUMS manifest pin mismatch")
        if len(fixture_sums) != fixture_manifest_info.get("file_count"):
            fixture_problems.append("fixtures SHA256SUMS count mismatch")
        check("package.fixture_tree_pins", not fixture_problems,
              {"files": len(actual_fixture_files), "problems": fixture_problems[:5]})
        fixture_set_counts = {}
        set_problems = []
        for setname, info in manifest.get("fixture_sets", {}).items():
            mpath = clean_pkg / info["manifest"]
            if mpath.is_symlink() or not mpath.is_file() or sha_path(mpath) != info.get("manifest_sha256"):
                set_problems.append(f"manifest pin mismatch: {setname}")
                continue
            cases = json.loads(mpath.read_text()).get("cases", [])
            fixture_set_counts[setname] = len(cases)
            if len(cases) != info.get("case_count"):
                set_problems.append(f"case count mismatch: {setname}")
        if sum(fixture_set_counts.values()) != 82:
            set_problems.append("fixture case total is not 82")
        for rel, info in manifest.get("real_fixtures", {}).items():
            p = clean_pkg / "fixtures" / rel
            if p.is_symlink() or not p.is_file() or sha_path(p) != info.get("sha256"):
                set_problems.append(f"real fixture pin mismatch: {rel}")
        check("package.fixture_sets", not set_problems,
              {"sets": fixture_set_counts, "problems": set_problems[:5]})

        baseline_problems = []
        for rel, info in manifest.get("base_files", {}).items():
            p = clean_root / rel
            if info.get("exists"):
                if p.is_symlink() or not p.is_file():
                    baseline_problems.append(f"baseline missing: {rel}")
                    continue
                data = p.read_bytes()
                if sha_bytes(data) != info.get("sha256"):
                    baseline_problems.append(f"baseline sha mismatch: {rel}")
                if git_blob_sha1(data) != info.get("git_blob_sha1"):
                    baseline_problems.append(f"baseline blob mismatch: {rel}")
            else:
                if p.exists() or p.is_symlink():
                    baseline_problems.append(f"new-file baseline unexpectedly present: {rel}")
        check("package.clean_baseline_files", not baseline_problems,
              {"files": len(manifest.get("base_files", {})), "problems": baseline_problems[:5]})

        support_problems = []
        for rel, info in manifest.get("support_files", {}).items():
            p = clean_root / rel
            if p.is_symlink() or not p.is_file():
                support_problems.append(f"support missing: {rel}")
                continue
            data = p.read_bytes()
            if sha_bytes(data) != info.get("sha256"):
                support_problems.append(f"support sha mismatch: {rel}")
            if info.get("git_blob_sha1") and git_blob_sha1(data) != info["git_blob_sha1"]:
                support_problems.append(f"support blob mismatch: {rel}")
        check("package.support_file_pins", not support_problems,
              {"files": len(manifest.get("support_files", {})), "problems": support_problems[:5]})

        hist_problems = []
        for rel in HISTORICAL_CONTROLS:
            info = manifest["historical_controls"].get(rel)
            p = clean_root / rel
            if not info or p.is_symlink() or not p.is_file():
                hist_problems.append(f"historical control missing: {rel}")
                continue
            data = p.read_bytes()
            if sha_bytes(data) != info.get("sha256") or git_blob_sha1(data) != info.get("git_blob_sha1"):
                hist_problems.append(f"historical control hash mismatch: {rel}")
        if set(manifest.get("historical_controls", {})) != set(HISTORICAL_CONTROLS):
            hist_problems.append("historical control set differs")
        check("package.historical_control_pins", not hist_problems,
              {"controls": len(HISTORICAL_CONTROLS), "problems": hist_problems[:5]})

        published_problems = []
        for rel, info in manifest.get("published_files", {}).items():
            p = clean_root / rel
            if p.is_symlink() or not p.is_file() or sha_path(p) != info.get("sha256"):
                published_problems.append(rel)
        check("package.published_file_pins", not published_problems,
              {"files": len(manifest.get("published_files", {})), "problems": published_problems[:5]})

        v3_expected = parse_sums((clean_root / "boot/expected-sha256sums.v3").read_text())
        v2_expected = parse_sums((clean_root / "boot/expected-sha256sums").read_text())
        version_problems = []
        for label, base, expected, manifest_file in (
            ("v3", clean_root / "boot/out/v3", v3_expected, "boot/out/v3/SHA256SUMS"),
            ("v2", clean_root / "boot/out", v2_expected, "boot/out/SHA256SUMS"),
        ):
            for name, want in expected.items():
                p = base / name
                if p.is_symlink() or not p.is_file() or sha_path(p) != want:
                    version_problems.append(f"{label}:{name}")
            if parse_sums((clean_root / manifest_file).read_text()) != expected:
                version_problems.append(f"{label}:SHA256SUMS differs")
        if v3_expected == v2_expected:
            version_problems.append("v2/v3 pin sets not distinct")
        legacy_payload = clean_root / "boot/out/legacy-v1/kernel-payload.elf"
        if b"\x0f\x05" not in legacy_payload.read_bytes():
            version_problems.append("legacy-v1 raw 0f05 tail missing")
        for rel in ("boot/out/kernel-payload.elf", "boot/out/v3/kernel-payload.elf"):
            if b"\x0f\x05" in (clean_root / rel).read_bytes():
                version_problems.append(f"raw 0f05 in {rel}")
        check("package.version_pin_separation", not version_problems, version_problems[:5])

        # ---------------- patch series/combined reproduction ----------------
        patch_dir = clean_pkg / "patches"
        targets = manifest["target_root_relative_paths"]
        combined_targets = set()
        series_targets = {}
        for patch in sorted(patch_dir.glob("*.patch")):
            touched = set()
            for line in patch.read_text().splitlines():
                if line.startswith("--- a/") or line.startswith("+++ b/"):
                    rel = line[6:].strip()
                    if rel != "/dev/null":
                        touched.add(rel)
            if patch.name == "00-03-integrated.patch":
                combined_targets = touched
            else:
                series_targets[patch.name] = touched
        check("patch.targets_active_only",
              combined_targets == set(targets)
              and all(t <= set(targets) for t in series_targets.values())
              and all(t.isdisjoint(HISTORICAL_CONTROLS) for t in [combined_targets, *series_targets.values()]),
              {"combined": sorted(combined_targets),
               "series": {k: sorted(v) for k, v in series_targets.items()}})

        def stage_baseline(dst: Path):
            for rel in targets:
                src = clean_root / rel
                p = dst / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                if src.is_file():
                    shutil.copyfile(src, p)

        series_tree = scratch / "patch-series"
        combined_tree = scratch / "patch-combined"
        stage_baseline(series_tree)
        stage_baseline(combined_tree)
        series_rcs = []
        for patch in sorted(patch_dir.glob("*.patch")):
            if patch.name == "00-03-integrated.patch":
                continue
            rc, out, err = run(
                ["patch", "-p1", "--batch", "--forward", "-i", str(patch)],
                cwd=series_tree, timeout=120,
            )
            series_rcs.append((patch.name, rc))
        rc_c, out_c, err_c = run(
            ["patch", "-p1", "--batch", "--forward", "-i",
             str(patch_dir / "00-03-integrated.patch")],
            cwd=combined_tree, timeout=120,
        )
        series_ok = all(rc == 0 for _, rc in series_rcs) and rc_c == 0
        hash_ok = True
        for rel in targets:
            want = overlay_info[rel]["sha256"]
            for tree in (series_tree, combined_tree):
                p = tree / rel
                if p.is_symlink() or not p.is_file() or sha_path(p) != want:
                    hash_ok = False
        check("patch.series_and_combined_reproduce_overlay", series_ok and hash_ok,
              {"series_rcs": series_rcs, "combined_rc": rc_c, "overlay_hashes_match": hash_ok})

        diff_chunks = []
        diff_ok = True
        for rel in targets:
            new = clean_pkg / "overlay" / rel
            old = clean_root / rel
            if old.is_file():
                rc_d, out_d, _ = run(
                    ["diff", "-u", "--label", f"a/{rel}", "--label", f"b/{rel}",
                     str(old), str(new)],
                    binary=False,
                )
            else:
                rc_d, out_d, _ = run(
                    ["diff", "-u", "--label", "/dev/null", "--label", f"b/{rel}",
                     "/dev/null", str(new)],
                    binary=False,
                )
            if rc_d not in (0, 1):
                diff_ok = False
            diff_chunks.append(out_d)
        regen_combined = "".join(diff_chunks)
        frozen_combined = (patch_dir / "00-03-integrated.patch").read_text()
        check("patch.combined_patch_matches_independent_diff",
              diff_ok and regen_combined == frozen_combined,
              {"frozen_sha256": sha_bytes(frozen_combined.encode()),
               "regenerated_sha256": sha_bytes(regen_combined.encode())})

        # ---------------- source contract + table audit ----------------
        x86_text = (clean_pkg / "overlay/toolchain/boot_emit/x86.blood").read_text()
        scanner_path = clean_pkg / "overlay/evaluation/bloodos_eval/x86_code_purity.py"
        scanner_text = scanner_path.read_text()
        tests_text = (clean_pkg / "overlay/toolchain/boot_emit/x86_decode_tests.blood").read_text()
        main_text = (clean_pkg / "overlay/toolchain/boot_emit/main.blood").read_text()

        blood_guard_block = re.search(
            r"if\s+modrm_reg == 2u8\s*\{(.*?)\}\s*else if", x86_text, re.S
        )
        scanner_guard_block = re.search(
            r"if\s+modrm_reg == 2:(.*?)elif\s+modrm_reg not in", scanner_text, re.S
        )
        source_guard_ok = (
            blood_guard_block is not None
            and scanner_guard_block is not None
            and "if modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8" in blood_guard_block.group(1)
            and "return decode_fail(.IndirectBranch, opcode)" in blood_guard_block.group(1)
            and "if modrm_val != 0x15 or (pf & 0x1F):" in scanner_guard_block.group(1)
            and 'return 0, "indirect_branch", opcode, None' in scanner_guard_block.group(1)
        )
        check("source.guard_text_present", source_guard_ok)
        check("source.integrated_scanner_calls",
              "x86.scan_segment(code, s.vaddr)" in main_text
              and "x86.validate_targets(all_starts, all_targets)" in main_text
              and "payload_u64_at(pay, segs, slot)" in main_text
              and 'b"\\x0f\\x05"' not in scanner_text)

        test_names = re.findall(r'(?m)^\s*test\s+"([^"]+)"\s*\{', tests_text)
        startup_block_m = re.search(
            r'test\s+"canonical startup tail and freestanding trap stubs are accepted"\s*\{(.*?)(?=\ntest\s+"|\Z)',
            tests_text, re.S,
        )
        startup_block = startup_block_m.group(1) if startup_block_m else ""
        startup_source_ok = (
            len(test_names) == 13
            and "canonical startup tail and freestanding trap stubs are accepted" in test_names
            and "0x0Fu8, 0x0Bu8, 0xF4u8, 0xEBu8, 0xFEu8" in startup_block
            and "assert scan_tail.instructions == 3u64" in startup_block
            and "assert scan_tail.instructions == 4u64" not in tests_text
            and not re.search(r"(?m)^\s*skip\b|@skip", tests_text)
        )
        check("source.startup_tail_correction", startup_source_ok,
              {"test_count": len(test_names),
               "has_3u64": "assert scan_tail.instructions == 3u64" in startup_block,
               "has_stale_4u64": "assert scan_tail.instructions == 4u64" in tests_text})

        src_prefix = extract_source_table(x86_text, "PREFIX_LUT")
        prefix_expected = [dec.prefix_flags(i) for i in range(256)]
        check("tables.source_prefix_lut", src_prefix == prefix_expected,
              {"length": len(src_prefix)})
        src_op1 = extract_source_table(x86_text, "OP1_LUT")
        norm_src_op1 = [9 if v in (19, 20) else v for v in src_op1]
        expected_op1 = [dec.op1_tag(i) for i in range(256)]
        check("tables.source_op1_lut", norm_src_op1 == expected_op1,
              {"length": len(src_op1)})
        src_modrm = extract_source_table(x86_text, "MODRM_LUT")
        expected_modrm = []
        for mod in range(4):
            for rm in range(8):
                if mod == 3:
                    val = 1
                elif rm == 4:
                    val = 0 if mod == 0 else (3 if mod == 1 else 6)
                elif mod == 0:
                    val = 5 if rm == 5 else 1
                elif mod == 1:
                    val = 2
                else:
                    val = 5
                expected_modrm.append(val)
        check("tables.source_modrm_lut", src_modrm == expected_modrm,
              {"length": len(src_modrm)})
        source_op2_map = parse_source_op2_tag(x86_text)
        expected_op2 = [dec.op2_tag(i) for i in range(256)]
        check("tables.source_op2_function",
              [source_op2_map[i] for i in range(256)] == expected_op2)

        scanner_mod = load_module("guest_decoder_pkg_scanner", scanner_path)
        check("tables.scanner_prefix_lut",
              scanner_mod.PREFIX_LUT == prefix_expected,
              {"length": len(scanner_mod.PREFIX_LUT)})
        scanner_op1_norm = [9 if v in (19, 20) else v for v in scanner_mod.OP1_LUT]
        check("tables.scanner_op1_lut", scanner_op1_norm == expected_op1,
              {"length": len(scanner_mod.OP1_LUT)})
        check("tables.scanner_op2_function",
              [scanner_mod._op2_tag(i) for i in range(256)] == expected_op2)
        modrm_mismatch = []
        for m in range(256):
            for tail in (b"", b"\x00", b"\x05", b"\x25", b"\x00" * 4, b"\x05" + b"\x00" * 4):
                if dec.modrm_bytes(bytes([m]) + tail, 0) != scanner_mod._modrm_bytes(bytes([m]) + tail, 0):
                    modrm_mismatch.append(m)
                    break
        check("tables.scanner_modrm_shape", not modrm_mismatch,
              {"mismatches": modrm_mismatch[:5]})

        # Package source model is loaded only as a comparison subject.
        vr_path = clean_pkg / "scripts/verify_release.py"
        vr_mod = load_module("guest_decoder_pkg_release_model", vr_path)

        # ---------------- independent fixture generation / verification ----------------
        fixture_manifest = json.loads((fixtures_dir / "manifest.json").read_text())
        fixture_sums = parse_sums((fixtures_dir / "SHA256SUMS").read_text())
        fixture_files = {
            p.relative_to(fixtures_dir).as_posix(): sha_path(p)
            for p in sorted(fixtures_dir.rglob("*"))
            if p.is_file() and p.name != "SHA256SUMS"
        }
        check("fixtures.manifest_and_pins",
              fixture_manifest.get("schema") == 1
              and fixture_manifest.get("case_count") == len(fixture_manifest.get("cases", []))
              and len(fixture_manifest.get("cases", [])) == 83
              and fixture_sums == fixture_files,
              {"cases": len(fixture_manifest.get("cases", [])),
               "files": len(fixture_files)})

        regen_fixtures = scratch / "regen-fixtures"
        rc_rg, out_rg, err_rg = run(
            [sys.executable, "-B", str(HERE / "scripts/make_fixtures.py"),
             "--out-dir", str(regen_fixtures)],
            timeout=120,
        )
        regen_tree = tree_hashes(regen_fixtures)
        frozen_tree = dict(fixture_files)
        frozen_tree["SHA256SUMS"] = sha_path(fixtures_dir / "SHA256SUMS")
        check("fixtures.deterministic_regeneration",
              rc_rg == 0 and regen_tree == frozen_tree,
              {"rc": rc_rg, "files": len(regen_tree),
               "match": regen_tree == frozen_tree,
               "stdout": out_rg.strip()[-160:]})

        tmp_objdump = scratch / "objdump.bin"
        independent_rows = []
        independent_failures = []
        indep_cat = {}
        for case in fixture_manifest["cases"]:
            p = fixtures_dir / case["file"]
            blob = p.read_bytes()
            segs = dec.parse_segments(blob, require_x64=True)
            ours = dec.scan_segments(blob, segs)
            pkg_scan = package_scanner_scan(scanner_mod, blob, segs)
            pkg_model = vr_mod.scan_blood(blob, segs)
            problems = []
            if sha_bytes(blob) != case.get("sha256"):
                problems.append("file sha256 mismatch")
            expect_accept = case["expect"] == "accept"
            if ours["accepted"] != expect_accept:
                problems.append(f"ours decision {ours['accepted']}")
            if ours["error"] != case.get("expect_error"):
                problems.append(f"ours error {ours['error']} != {case.get('expect_error')}")
            if pkg_scan["accepted"] != expect_accept or pkg_scan["error"] != ours["error"]:
                problems.append(f"package scanner {pkg_scan}")
            if pkg_model["accepted"] != expect_accept or pkg_model["error"] != ours["error"]:
                problems.append(f"package model {pkg_model.get('accepted')}/{pkg_model.get('error')}")
            if "instructions" in case and len(ours["starts"]) != case["instructions"]:
                problems.append(f"instructions {len(ours['starts'])} != {case['instructions']}")
            if expect_accept:
                ours_bounds = dec.decode_boundaries(blob, segs)
                pkg_bounds = package_scanner_boundaries(scanner_mod, blob, segs)
                model_bounds = package_model_boundaries(vr_mod, blob, segs)
                if ours_bounds != pkg_bounds:
                    problems.append("package scanner boundary mismatch")
                if ours_bounds != model_bounds:
                    problems.append("package model boundary mismatch")
                if case.get("objdump_comparable", True):
                    obj_bounds = objdump_raw_boundaries(blob, segs, tmp_objdump)
                    if obj_bounds != ours_bounds:
                        problems.append({"objdump_boundary_diff": first_diff(ours_bounds, obj_bounds)})
                independent_rows.append({
                    "name": case["name"], "category": case["category"],
                    "expected": case["expect"], "error": ours["error"],
                    "instructions": len(ours["starts"]),
                    "objdump_compared": bool(case.get("objdump_comparable", True)),
                    "pass": not problems, "problems": problems,
                })
            else:
                objdump_note = "not compared for rejected encoding"
                independent_rows.append({
                    "name": case["name"], "category": case["category"],
                    "expected": case["expect"], "error": ours["error"],
                    "instructions": len(ours["starts"]),
                    "objdump_compared": False, "objdump_note": objdump_note,
                    "pass": not problems, "problems": problems,
                })
            cat = indep_cat.setdefault(case["category"], {"passed": 0, "total": 0})
            cat["total"] += 1
            if not problems:
                cat["passed"] += 1
            else:
                independent_failures.append({"name": case["name"], "problems": problems})
        check("fixtures.independent_decisions_and_disassembly",
              not independent_failures,
              {"cases": len(fixture_manifest["cases"]), "categories": indep_cat,
               "failures": independent_failures[:5]})
        startup_row = next(r for r in independent_rows if r["name"] == "positive_startup_tail")
        check("fixtures.startup_tail_is_three_instructions",
              startup_row["pass"] and startup_row["instructions"] == 3,
              {"instructions": startup_row["instructions"],
               "bytes": "0f0bf4ebfe", "disassembly": "ud2; hlt; jmp $"})
        malformed = [r for r in independent_rows if r["category"] == "got_prefix"
                     and r["expected"] == "reject"]
        rex_pos = [r for r in independent_rows if r["name"].startswith("positive_got_rex_")]
        check("fixtures.malformed_got_prefix_matrix",
              len(malformed) == 18
              and all(r["pass"] and r["error"] == "indirect_branch" for r in malformed)
              and len(rex_pos) == 16
              and all(r["pass"] and r["error"] == "ok" for r in rex_pos),
              {"rejected_legacy_or_mixed": len(malformed),
               "accepted_rex_only": len(rex_pos)})
        unsupported_rows = [r for r in independent_rows if r["category"] == "unsupported_isa"]
        check("fixtures.unsupported_isa_fail_closed",
              len(unsupported_rows) == 10
              and all(r["pass"] and r["error"] in ("unsupported", "invalid_form")
                      for r in unsupported_rows),
              {"cases": len(unsupported_rows),
               "errors": sorted({r["error"] for r in unsupported_rows})})
        dyn_row = next(r for r in independent_rows if r["name"] == "static_limit_dynamic_ret")
        check("fixtures.dynamic_return_static_limit_control",
              dyn_row["pass"] and dyn_row["instructions"] == 1 and dyn_row["error"] == "ok",
              {"fixture": "static_limit_dynamic_ret", "note": "C3 accepted; no dynamic target tracked"})

        # ---------------- package fixture set independent recheck ----------------
        pkg_fixture_summary = {}
        pkg_fixture_failures = []
        total_pkg_cases = 0
        for setname, info in manifest.get("fixture_sets", {}).items():
            mpath = clean_pkg / info["manifest"]
            cases = json.loads(mpath.read_text())["cases"]
            passed = 0
            for case in cases:
                total_pkg_cases += 1
                p = mpath.parent / case["file"]
                blob = p.read_bytes()
                segs = dec.parse_segments(blob, require_x64=True)
                ours = dec.scan_segments(blob, segs)
                pkg_scan = package_scanner_scan(scanner_mod, blob, segs)
                pkg_model = vr_mod.scan_blood(blob, segs)
                expect_accept = case["expect"] == "accept"
                problems = []
                if case.get("sha256") and sha_bytes(blob) != case["sha256"]:
                    problems.append("fixture sha mismatch")
                if ours["accepted"] != expect_accept:
                    problems.append(f"ours decision {ours['accepted']}")
                if not expect_accept and case.get("expect_error") and ours["error"] != case["expect_error"]:
                    problems.append(f"ours error {ours['error']} != {case['expect_error']}")
                if pkg_scan["accepted"] != ours["accepted"] or pkg_scan["error"] != ours["error"]:
                    problems.append(f"package scanner {pkg_scan} vs {ours['error']}")
                if pkg_model["accepted"] != ours["accepted"] or pkg_model["error"] != ours["error"]:
                    problems.append(f"package model {pkg_model.get('accepted')}/{pkg_model.get('error')} vs {ours['error']}")
                if expect_accept:
                    ours_bounds = dec.decode_boundaries(blob, segs)
                    pkg_bounds = package_scanner_boundaries(scanner_mod, blob, segs)
                    model_bounds = package_model_boundaries(vr_mod, blob, segs)
                    if ours_bounds != pkg_bounds:
                        problems.append("package scanner boundary mismatch")
                    if ours_bounds != model_bounds:
                        problems.append("package model boundary mismatch")
                if not problems:
                    passed += 1
                else:
                    pkg_fixture_failures.append({"set": setname, "file": case["file"], "problems": problems})
            pkg_fixture_summary[setname] = f"{passed}/{len(cases)}"
        check("package_fixtures.independent_decisions",
              not pkg_fixture_failures and total_pkg_cases == 82,
              {"sets": pkg_fixture_summary, "total": total_pkg_cases,
               "failures": pkg_fixture_failures[:5]})

        # ---------------- actual pinned payloads ----------------
        payload_specs = [
            ("v3-kernel-payload.elf", "boot/out/v3/kernel-payload.elf", "published-v3",
             True, "ok", 16573, 193, 0),
            ("v2-kernel-payload.elf", "boot/out/kernel-payload.elf", "preserved-v2",
             True, "ok", 14923, 174, 0),
            ("legacy-v1-kernel-payload.elf", "boot/out/legacy-v1/kernel-payload.elf", "legacy-v1",
             False, "syscall", None, None, None),
            ("guest-tasks-payload.elf", "toolchain/guest-decoder-v1/fixtures/candidate/real_guest_tasks_payload.elf",
             "frozen-real", True, "ok", 44391, 645, 1),
            ("guest-guard-payload.elf", "toolchain/guest-decoder-v1/fixtures/real/guest-guard-payload.elf",
             "frozen-real", True, "ok", 268, 6, 0),
        ]
        payload_rows = []
        payload_failures = []
        for label, rel, version, expect_accept, expect_error, exp_ins, exp_slots, exp_raw_n in payload_specs:
            p = clean_root / rel
            blob = p.read_bytes()
            segs = dec.parse_segments(blob, require_x64=True)
            ours = dec.scan_segments(blob, segs)
            pkg_scan = package_scanner_scan(scanner_mod, blob, segs)
            pkg_model = vr_mod.scan_blood(blob, segs)
            raw_hits = raw_0f05_hits(blob, segs)
            problems = []
            if not p.is_file():
                problems.append("payload missing")
            if ours["accepted"] != expect_accept or ours["error"] != expect_error:
                problems.append(f"ours {ours['accepted']}/{ours['error']} expected {expect_accept}/{expect_error}")
            if pkg_scan["accepted"] != expect_accept or pkg_scan["error"] != expect_error:
                problems.append(f"package scanner {pkg_scan}")
            if pkg_model["accepted"] != expect_accept or pkg_model["error"] != expect_error:
                problems.append(f"package model {pkg_model.get('accepted')}/{pkg_model.get('error')}")
            row = {
                "label": label, "path": rel, "version": version,
                "sha256": sha_bytes(blob), "accepted": ours["accepted"],
                "error": ours["error"], "instructions": len(ours["starts"]),
                "got_slots": len(ours["slots"]),
                "raw_0f05_hits": [hex(h["va"]) for h in raw_hits],
            }
            if expect_accept:
                if exp_ins is not None and len(ours["starts"]) != exp_ins:
                    problems.append(f"instructions {len(ours['starts'])} != {exp_ins}")
                if exp_slots is not None and len(ours["slots"]) != exp_slots:
                    problems.append(f"slots {len(ours['slots'])} != {exp_slots}")
                if exp_raw_n is not None and len(raw_hits) != exp_raw_n:
                    problems.append(f"raw 0f05 count {len(raw_hits)} != {exp_raw_n}")
                ours_bounds = dec.decode_boundaries(blob, segs)
                pkg_bounds = package_scanner_boundaries(scanner_mod, blob, segs)
                model_bounds = package_model_boundaries(vr_mod, blob, segs)
                obj_bounds = objdump_raw_boundaries(blob, segs, tmp_objdump)
                if ours_bounds != pkg_bounds:
                    problems.append("package scanner boundary mismatch")
                if ours_bounds != model_bounds:
                    problems.append("package model boundary mismatch")
                if ours_bounds != obj_bounds:
                    problems.append({"objdump_boundary_diff": first_diff(ours_bounds, obj_bounds)})
                row.update({
                    "objdump_boundaries": len(obj_bounds),
                    "boundaries_match_objdump": ours_bounds == obj_bounds,
                    "decoded_syscalls": 0,
                })
                if label == "guest-tasks-payload.elf":
                    expected_hits = [0x435B62]
                    if [h["va"] for h in raw_hits] != expected_hits:
                        problems.append(f"raw hit addresses {[hex(h['va']) for h in raw_hits]}")
                    cover = [b for b in ours_bounds if b[0] == 0x435B61]
                    cover_bytes = b""
                    if cover:
                        off = 0x435B61 - 0x405000 + 0x5000
                        cover_bytes = blob[off:off + cover[0][1]]
                    if len(cover) != 1 or cover[0][1] != 5 or cover_bytes != bytes.fromhex("e90f050000"):
                        problems.append("covering jmp rel32 bytes mismatch")
                    row["covering_instruction"] = {
                        "va": "0x435b61", "bytes": cover_bytes.hex(),
                        "instruction_len": cover[0][1] if cover else None,
                    }
                if label == "guest-guard-payload.elf":
                    row["raw_0f05_note"] = "zero raw literal bytes"
            else:
                objtxt = objdump_raw_text(blob, segs, tmp_objdump)
                row["objdump_mentions_syscall"] = "syscall" in objtxt
                if "syscall" not in objtxt:
                    problems.append("objdump did not disassemble legacy syscall")
                if len(raw_hits) < 1:
                    problems.append("legacy raw 0f05 tail missing")
            row["pass"] = not problems
            row["problems"] = problems
            payload_rows.append(row)
            if problems:
                payload_failures.append(row)
        check("payloads.actual_pinned_decisions",
              not payload_failures,
              {"rows": [{k: r[k] for k in ("label", "accepted", "error", "instructions", "got_slots", "raw_0f05_hits", "pass")}
                        for r in payload_rows],
               "failures": payload_failures[:5]})
        accepted_payload_rows = [r for r in payload_rows if r["accepted"]]
        check("payloads.actual_objdump_boundary_equality",
              all(r.get("boundaries_match_objdump") for r in accepted_payload_rows)
              and all(r["objdump_boundaries"] == r["instructions"] for r in accepted_payload_rows),
              {"rows": {r["label"]: {"instructions": r["instructions"],
                                     "objdump": r.get("objdump_boundaries")}
                        for r in accepted_payload_rows}})
        guest_row = next(r for r in payload_rows if r["label"] == "guest-tasks-payload.elf")
        check("payloads.guest_tasks_false_positive_is_data",
              guest_row["pass"] and guest_row["raw_0f05_hits"] == ["0x435b62"]
              and guest_row.get("covering_instruction", {}).get("bytes") == "e90f050000",
              {"raw_hits": guest_row["raw_0f05_hits"],
               "covering": guest_row.get("covering_instruction")})
        check("payloads.legacy_v1_intentional_syscall_rejection",
              next(r for r in payload_rows if r["label"] == "legacy-v1-kernel-payload.elf")["pass"]
              and all(r["error"] == "syscall" for r in payload_rows
                      if r["label"] == "legacy-v1-kernel-payload.elf"),
              {"error": "syscall"})

        # ---------------- v3/v2 boot image windows ----------------
        boot_rows = []
        boot_failures = []
        for label, rel, kernel_rel, version in (
            ("v3-boot-image", "boot/out/v3/boot-image.elf", "boot/out/v3/kernel-payload.elf", "published-v3"),
            ("v2-boot-image", "boot/out/boot-image.elf", "boot/out/kernel-payload.elf", "preserved-v2"),
        ):
            blob = (clean_root / rel).read_bytes()
            kernel_blob = (clean_root / kernel_rel).read_bytes()
            segs = dec.parse_segments(blob, require_x64=False)
            full = dec.scan_segments(blob, segs, allow_elf32=True)
            full_pkg = package_scanner_scan(scanner_mod, blob, segs)
            window = [s for s in segs if s["vaddr"] >= 0x400000]
            win = dec.scan_segments(blob, window, allow_elf32=True)
            win_pkg = package_scanner_scan(scanner_mod, blob, window)
            win_bounds = dec.decode_boundaries(blob, window)
            pkg_bounds = package_scanner_boundaries(scanner_mod, blob, window)
            obj_bounds = objdump_raw_boundaries(blob, window, tmp_objdump)
            # Confirm the embedded payload bytes equal the independently pinned kernel payload RX bytes.
            ksegs = dec.parse_segments(kernel_blob, require_x64=True)
            k_rx = [s for s in ksegs if s["flags"] & 1]
            w_rx = [s for s in window if s["flags"] & 1]
            payload_bytes_match = (
                len(k_rx) == 1 and len(w_rx) == 1
                and blob[w_rx[0]["offset"]:w_rx[0]["offset"] + w_rx[0]["filesz"]]
                == kernel_blob[k_rx[0]["offset"]:k_rx[0]["offset"] + k_rx[0]["filesz"]]
            )
            problems = []
            if full["accepted"] or full["error"] != "unsupported":
                problems.append(f"full image not rejected unsupported: {full['error']}")
            if full_pkg["accepted"] or full_pkg["error"] != "unsupported":
                problems.append(f"package full image: {full_pkg}")
            if not win["accepted"] or not win_pkg["accepted"]:
                problems.append("payload window mismatch")
            if win_bounds != pkg_bounds or win_bounds != obj_bounds:
                problems.append({"objdump_boundary_diff": first_diff(win_bounds, obj_bounds)})
            if not payload_bytes_match:
                problems.append("boot image payload window != pinned kernel RX bytes")
            row = {
                "label": label, "version": version,
                "full_accepted": full["accepted"], "full_error": full["error"],
                "full_instructions": len(full["starts"]),
                "window_accepted": win["accepted"], "window_error": win["error"],
                "window_instructions": len(win["starts"]),
                "window_objdump_instructions": len(obj_bounds),
                "payload_bytes_match_pinned_kernel_rx": payload_bytes_match,
                "pass": not problems, "problems": problems,
            }
            boot_rows.append(row)
            if problems:
                boot_failures.append(row)
        check("boot_images.full_rejection_and_payload_window",
              not boot_failures,
              {"rows": [{k: r[k] for k in ("label", "full_accepted", "full_error",
                                           "window_accepted", "window_instructions",
                                           "payload_bytes_match_pinned_kernel_rx")}
                        for r in boot_rows],
               "failures": boot_failures[:5]})

        # ---------------- reused gated evidence (separate, not rerun) ----------------
        reused_sums = parse_sums((reused_dir / "SHA256SUMS").read_text())
        preserved_files = [
            p for p in sorted(reused_dir.rglob("*"))
            if p.is_file() and p.name not in ("SHA256SUMS", "README.md")
        ]
        reused_problems = []
        if any(p.is_symlink() for p in reused_dir.rglob("*")):
            reused_problems.append("symlink in reused evidence")
        wanted_keys = {p.relative_to(reused_dir).as_posix() for p in preserved_files}
        if set(reused_sums) != wanted_keys:
            reused_problems.append("reused SHA256SUMS coverage mismatch")
        for p in preserved_files:
            rel = p.relative_to(reused_dir).as_posix()
            if reused_sums.get(rel) != sha_path(p):
                reused_problems.append(f"reused hash mismatch: {rel}")
        check("reused_evidence.preserved_byte_for_byte",
              not reused_problems,
              {"files": len(preserved_files), "problems": reused_problems[:5]})

        attempt4 = reused_dir / "attempt4/logs"
        staged_text = (attempt4 / "staged-sources.sha256").read_text()
        staged = {}
        for line in staged_text.splitlines():
            m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if m:
                staged[Path(m.group(2)).name] = m.group(1)
        parity = {
            "main.blood": overlay_info["toolchain/boot_emit/main.blood"]["sha256"],
            "x86.blood": overlay_info["toolchain/boot_emit/x86.blood"]["sha256"],
            "x86_decode_tests.blood": overlay_info["toolchain/boot_emit/x86_decode_tests.blood"]["sha256"],
            "package.blood": manifest["support_files"]["toolchain/boot_emit/package.blood"]["sha256"],
        }
        actual_sources = {
            "main.blood": sha_path(clean_pkg / "overlay/toolchain/boot_emit/main.blood"),
            "x86.blood": sha_path(clean_pkg / "overlay/toolchain/boot_emit/x86.blood"),
            "x86_decode_tests.blood": sha_path(clean_pkg / "overlay/toolchain/boot_emit/x86_decode_tests.blood"),
            "package.blood": sha_path(clean_root / "toolchain/boot_emit/package.blood"),
        }
        check("reused_evidence.exact_source_parity",
              staged == parity == actual_sources and len(staged) == 4,
              {"attempt4_staged": staged, "published_pins": parity, "clean_sources": actual_sources})

        compiler_test_log = (attempt4 / "compiler-test.log").read_text().strip()
        got_summary = (attempt4 / "emitter-got-fixtures.log").read_text().strip().splitlines()[-1]
        oracle_summary = (attempt4 / "emitter-oracle-fixtures.log").read_text().strip().splitlines()[-1]
        regression_summary = (attempt4 / "emitter-regressions.log").read_text().strip().splitlines()[-1]
        v3_before = parse_sums((attempt4 / "published-v3-before.sha256").read_text())
        v3_after = parse_sums((attempt4 / "published-v3-after.sha256").read_text())
        v3_payload_clean = sha_path(clean_root / "boot/out/v3/kernel-payload.elf")
        v3_boot_clean = sha_path(clean_root / "boot/out/v3/boot-image.elf")
        v3_expected_entries = [
            ("kernel-payload.elf", v3_payload_clean),
            ("boot-image.elf", v3_boot_clean),
            ("SHA256SUMS", sha_path(clean_root / "boot/out/v3/SHA256SUMS")),
            ("expected-sha256sums.v3", sha_path(clean_root / "boot/expected-sha256sums.v3")),
        ]
        v3_pins_match = all(
            any(
                (p.endswith("/" + name) or p.endswith(name)) and value == want
                for p, value in sums.items()
            )
            for sums in (v3_before, v3_after)
            for name, want in v3_expected_entries
        )
        v3_logs_match = v3_before == v3_after and v3_pins_match
        reused_result_ok = (
            (attempt4 / "RESULT").read_text().strip() == "RUN_DECODER_RUNTIME_PASS label=attempt4"
            and "ok: check" in (attempt4 / "compiler-check.log").read_text()
            and compiler_test_log == "ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0"
            and regression_summary == "code_validation_regressions: 27/27"
            and got_summary == "fixture_manifest: 23/23"
            and oracle_summary == "fixture_manifest: 32/32"
            and (attempt4 / "v3-image-match.txt").read_text().strip() == "v3 image match: byte-identical"
            and v3_logs_match
        )
        check("reused_evidence.attempt4_receipt_consistency", reused_result_ok,
              {"compiler_test_receipt": compiler_test_log,
               "regressions": regression_summary, "got": got_summary,
               "oracle": oracle_summary, "v3_image": "byte-identical",
               "v3_before_equals_after": v3_before == v3_after,
               "v3_pins_match_clean": v3_pins_match})
        check("reused_evidence.attempt4_not_overclaimed_as_list_receipt",
              "listed=0" in compiler_test_log
              and not any("test-list" in p.name for p in preserved_files),
              {"note": "attempt4 logs show listed=0; no --list listed=13 receipt is reused"})
        reused_public_issues = []
        for p in preserved_files:
            try:
                text = p.read_text()
            except UnicodeDecodeError:
                continue
            if FORBIDDEN_HOST_RE.search(text):
                reused_public_issues.append(p.relative_to(reused_dir).as_posix())
        check("reused_evidence.preserved_text_public_safe",
              not reused_public_issues,
              {"issues": reused_public_issues[:5]})

        # ---------------- static limits documented/measured ----------------
        limits = {
            "dynamic_returns": {
                "status": "static limit",
                "detail": "C3 return is accepted with one instruction and no tracked target; "
                          "dynamic return addresses and general CFG soundness are not validated.",
                "evidence": "fixtures/cases/static_limit_dynamic_ret.elf; x86.blood branch tracking only direct branch_kind 1/2 and GOT slot kind 3",
            },
            "unsupported_isa": {
                "status": "fail-closed narrow subset",
                "detail": "Baseline integer/control-flow and scalar SSE subset is decoded; "
                          "VEX2/VEX3, EVEX, XOP-like 8F form, 0F38/0F3A and unsupported opcodes reject.",
                "evidence": "10 independent unsupported_isa fixtures; source table audit",
            },
            "got_resolution": {
                "status": "static payload model",
                "detail": "Canonical/Rex-only FF15 slot must be file-backed in a non-exec segment; "
                          "pointer must land on a decoded RX instruction boundary. Runtime loader/GOT mutation is not modeled.",
            },
            "section": "scope_labels",
        }
        check("static_limits.dynamic_returns_and_unsupported_isa_documented",
              dyn_row["pass"] and all(r["pass"] for r in unsupported_rows)
              and len(unsupported_rows) == 10,
              limits)

        # ---------------- public-safe verification package scan ----------------
        static_text_issues = []
        for p in sorted(HERE.rglob("*")):
            rel = p.relative_to(HERE).as_posix()
            if rel.startswith("evidence/") or p.suffix == ".elf" or not p.is_file():
                continue
            if p.is_symlink():
                static_text_issues.append(f"symlink: {rel}")
                continue
            try:
                text = p.read_text()
            except UnicodeDecodeError:
                continue
            if FORBIDDEN_HOST_RE.search(text):
                static_text_issues.append(f"host path pattern: {rel}")
        check("public_safety.verification_package_text", not static_text_issues,
              {"issues": static_text_issues[:5]})

        # Build candidate serialization and ensure generated evidence is relative/public-safe.
        env = {
            "python": rc_py,
            "objdump": objdump_version,
            "checkout_head": head,
            "clean_source_mode": clean_info["mode"],
            "clean_source_archive_bytes": clean_info.get("archive_bytes"),
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "git_writes": False,
            "compiler_runs": 0,
            "qemu_runs": 0,
            "heavy_scope_runs": 0,
        }
        result = {
            "schema": 1,
            "subject": "toolchain/guest-decoder-v1",
            "scope": "independent host-side static verification from clean public sources",
            "environment": env,
            "independent_fixtures": independent_rows,
            "package_fixture_summary": pkg_fixture_summary,
            "payloads": payload_rows,
            "boot_images": boot_rows,
            "limits": limits,
            "reused_gated_evidence": {
                "preserved_separately": "reused-gated-evidence/",
                "rerun_here": False,
                "independent": False,
                "source_parity": {"staged": staged, "published": parity, "clean": actual_sources},
                "attempt4_compiler_test_log": compiler_test_log,
                "attempt4_got_regressions": got_summary,
                "attempt4_oracle_fixtures": oracle_summary,
                "attempt4_emitter_regressions": regression_summary,
                "attempt4_v3_image_match": "byte-identical",
            },
            "checks": checks,
        }
        candidate_json = json.dumps(result, indent=2, sort_keys=True) + "\n"
        generated_issue = bool(FORBIDDEN_HOST_RE.search(candidate_json))
        check("public_safety.generated_evidence_text", not generated_issue,
              {"issue": "host path pattern in generated JSON" if generated_issue else None})

        passed = sum(1 for c in checks if c["pass"])
        failures = [c for c in checks if not c["pass"]]
        section_summary = {}
        for sec, counts in sections_detail.items():
            section_summary[sec] = f"{counts['passed']}/{counts['total']}"
        summary = {
            "pass": not failures,
            "checks": len(checks),
            "passed": passed,
            "failed": len(failures),
            "sections": section_summary,
            "independent_fixture_cases": len(fixture_manifest["cases"]),
            "package_fixture_cases": total_pkg_cases,
            "actual_payloads": len(payload_rows),
            "boot_images": len(boot_rows),
            "reused_evidence_files": len(preserved_files),
        }
        result["summary"] = summary
        result["failures"] = failures
        final_json = json.dumps(result, indent=2, sort_keys=True) + "\n"
        final_log = "\n".join(log_lines) + "\n" + (
            f"INDEPENDENT GUEST-DECODER RECHECK {'PASS' if not failures else 'FAIL'}: "
            f"{len(checks)} checks; passed={passed}; failures={len(failures)}\n"
        )
        print(final_log.splitlines()[-1])
        if evidence_dir is not None:
            evidence_dir.mkdir(parents=True, exist_ok=True)
            (evidence_dir / "independent-verify.json").write_text(final_json)
            (evidence_dir / "independent-verify.log").write_text(final_log)
        return 0 if not failures else 1
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        # Remove our empty scratch base if nothing else belongs to this lane.
        base = checkout / ".bloodos/work/team-decoder-independent"
        try:
            if base.is_dir() and not any(base.iterdir()):
                base.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
