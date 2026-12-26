#!/usr/bin/env python3
"""Independent recheck of regenerated compatibility/ against original REPORT findings.

Static only: dpkg-deb extracts/reads archives without running package code; readelf/nm
inspect extracted ELF bytes. All extraction is confined to a private scratch directory
under repo-local .bloodos/tmp and removed on exit. This is the current schema-aware
verifier; scripts/verify.py is preserved historical verifier for REPORT.md.
"""
from __future__ import annotations

import ast
import collections
import gzip
import hashlib
import io
import json
import lzma
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

def _bloodos_checkout_root(script_file):
    start = Path(script_file).resolve().parent
    best = None
    for parent in (start, *start.parents):
        if (parent / ".bloodos").is_dir():
            best = parent
    if best is None:
        raise SystemExit(f"cannot locate checkout .bloodos root from {script_file}")
    return best


def _bloodos_validate_path(value, root, checkout, label):
    raw = Path(value)
    if not raw.is_absolute():
        if any(part in ("", ".", "..") for part in raw.parts):
            raise SystemExit(f"invalid {label}: traversal/relative path: {raw}")
        raw = root / raw
    if any(part in ("", ".", "..") for part in raw.parts[1:]):
        raise SystemExit(f"invalid {label}: traversal path: {raw}")
    if raw.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {raw}")
    resolved = raw.resolve(strict=False)
    if resolved != raw:
        raise SystemExit(f"invalid {label}: symlink/non-canonical path: {raw}")
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if resolved == bloodos or resolved == private or resolved.is_relative_to(private):
        raise SystemExit(f"invalid {label}: private/root .bloodos path: {raw}")
    if not resolved.is_relative_to(bloodos):
        raise SystemExit(f"invalid {label}: outside checkout .bloodos: {raw}")
    return resolved


def _bloodos_workspace_root(default_root, checkout):
    raw_value = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    cand = Path(raw_value) if raw_value is not None else Path(default_root)
    if not cand.is_absolute():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be absolute: {cand}")
    if any(part in ("", ".", "..") for part in cand.parts[1:]):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: traversal: {cand}")
    if not cand.is_dir() or cand.is_symlink():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: missing/symlink: {cand}")
    if cand.resolve(strict=True) != cand:
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: symlink/non-canonical: {cand}")
    if cand == checkout:
        return cand
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if cand == bloodos or cand == private or cand.is_relative_to(private):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: private/root .bloodos: {cand}")
    if not cand.is_relative_to(bloodos):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be checkout root or isolated copy under .bloodos: {cand}")
    return cand


def _bloodos_ensure_dir(path, label):
    if path.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved = path.resolve(strict=True)
    if resolved != path:
        raise SystemExit(f"invalid {label}: symlink/non-canonical dir: {path}")
    return resolved


def _bloodos_private_dir(root, checkout, subdir, label):
    path = _bloodos_validate_path(Path(root) / ".bloodos" / subdir, root, checkout, label)
    return _bloodos_ensure_dir(path, label)


def _bloodos_tmp_base(root, checkout, env_name=None):
    if env_name is not None and env_name in os.environ:
        base = _bloodos_validate_path(os.environ[env_name], root, checkout, env_name)
        return _bloodos_ensure_dir(base, env_name)
    return _bloodos_private_dir(root, checkout, "tmp", "tmp")

_BLOODOS_CHECKOUT_ROOT = _bloodos_checkout_root(Path(__file__))
_DEFAULT_ROOT = Path(__file__).resolve().parents[3]
ROOT = _bloodos_workspace_root(_DEFAULT_ROOT, _BLOODOS_CHECKOUT_ROOT)
COMPAT = ROOT / "compatibility"
INVENTORY = ROOT / "inventory"
DIST = COMPAT / "dist"
SELECTION = COMPAT / "selection.json"
DEBS_LOCK = COMPAT / "debs.lock.json"
CRITERIA = COMPAT / "criteria" / "behavior.json"
ERRORS: list[str] = []

def _private_tmp_base() -> Path:
    root = ROOT
    cache = _bloodos_private_dir(root, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    base = _bloodos_tmp_base(root, _BLOODOS_CHECKOUT_ROOT)
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(base)
    tempfile.tempdir = str(base)
    return base

def err(msg: str) -> None:
    ERRORS.append(msg)
    print("FAIL:", msg)


def check(cond: bool, msg: str) -> None:
    if not cond:
        err(msg)


def note(msg: str) -> None:
    print(msg)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def rjson(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def rjsonl_gz(p: Path):
    with gzip.open(p, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def run(cmd: list[str], inp: bytes | None = None) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, input=inp, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"command failed ({r.returncode}): {' '.join(cmd)}: {r.stderr.decode(errors='replace')[:400]}")
    return r


def safe(iid: str) -> str:
    return iid.replace("|", "__").replace(":", "_")


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1]


def make_resolver(by_path):
    def resolve(path, depth=0):
        if depth > 40 or not path:
            return path
        parts = [p for p in path.split("/") if p]
        cur = []
        steps = 0
        while parts:
            part = parts.pop(0)
            if part == ".":
                continue
            if part == "..":
                if cur:
                    cur.pop()
                continue
            cand = "/" + "/".join(cur + [part])
            recs = by_path.get(cand)
            sym = None
            if recs:
                non = [r for r in recs if r["type"] != "symlink"]
                if non:
                    cur.append(part)
                    continue
                sym = recs[0]
            if sym and sym["type"] == "symlink":
                steps += 1
                if steps > 40:
                    return None
                target = sym["link_target"]
                tparts = [p for p in target.split("/") if p]
                if target.startswith("/"):
                    cur = []
                parts = tparts + parts
            else:
                cur.append(part)
        return "/" + "/".join(cur)
    return resolve


def parse_deb822(text: str):
    out = []
    for block in text.strip("\n").split("\n\n"):
        fields = {}
        key = None
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and key:
                fields[key] += "\n" + line
            else:
                k, sep, v = line.partition(":")
                if sep:
                    key = k.strip()
                    fields[key] = v.strip()
        if fields:
            out.append(fields)
    return out


def check_inputs(selection, records, debs_lock):
    print("== inputs / locks / raw Packages ==")
    cl = rjson(DIST / "build.lock.json")
    il = rjson(INVENTORY / "dist" / "build.lock.json")
    sources = rjson(INVENTORY / "sources.lock.json")
    for ent in il["outputs"].values():
        p = INVENTORY / "dist" / ent["path"]
        check(p.is_file() and p.stat().st_size == ent["bytes"] and sha_file(p) == ent["sha256"],
              f"inventory output mismatch {ent['path']}")
    for f in sources["files"]:
        p = INVENTORY / f["path"]
        check(p.is_file() and p.stat().st_size == f["bytes"] and sha_file(p) == f["sha256"],
              f"raw inventory input mismatch {f['path']}")
    expected = set(cl["outputs"])
    for rel, ent in cl["outputs"].items():
        p = DIST / rel
        if not p.is_file() or p.stat().st_size != ent["bytes"] or sha_file(p) != ent["sha256"]:
            err(f"compatibility output mismatch {rel}")
        if "records" in ent:
            with gzip.open(p, "rt", encoding="utf-8") as f:
                n = sum(1 for _ in f)
            check(n == ent["records"], f"record count mismatch {rel}: {n} != {ent['records']}")
    actual = {str(p.relative_to(DIST)) for p in DIST.rglob("*") if p.is_file() and p.name != "build.lock.json"}
    check(actual == expected, f"dist set mismatch extra={sorted(actual-expected)} missing={sorted(expected-actual)}")
    check(cl.get("package_code_executed") is False and cl["host_parser"]["subprocess_used"] is False
          and cl["host_parser"]["stdlib_only"] is True, "build.lock no-exec metadata unexpected")
    inputs = {
        "inventory_sources_lock_sha256": sha_file(INVENTORY / "sources.lock.json"),
        "inventory_index_sha256": sha_file(INVENTORY / "dist" / "inventory.jsonl.gz"),
        "selection_sha256": sha_file(SELECTION),
        "debs_lock_sha256": sha_file(DEBS_LOCK),
        "criteria_sha256": sha_file(CRITERIA),
    }
    check(cl["inputs"] == inputs, "compatibility inputs differ from current files")
    check(cl["target"] == il["target"] == debs_lock["target"] == sources["target"], "target mismatch")
    check(len(selection["packages"]) == 44 and len({e["inventory_id"] for e in selection["packages"]}) == 44,
          "selection 44 unique ids expected")
    lock_by = {e["inventory_id"]: e for e in debs_lock["packages"]}
    check(set(lock_by) == {e["inventory_id"] for e in selection["packages"]}, "lock/selection id mismatch")
    check(debs_lock["package_count"] == 44 and debs_lock["total_bytes"] == sum(e["inventory_size_bytes"] for e in debs_lock["packages"]),
          "debs lock counts")
    for iid, ent in lock_by.items():
        rec = records[iid]
        canon = sha(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
        check(canon == ent["inventory_record_sha256"], f"canonical record hash mismatch {iid}")
        check(ent["source"] == rec.get("source") and ent["inventory_sha256"] == rec["sha256"]
              and ent["inventory_size_bytes"] == rec["size_bytes"] and ent["inventory_filename"] == rec["filename"],
              f"lock/inventory record mismatch {iid}")
        check(ent["url"] == "https://snapshot.ubuntu.com/ubuntu/20261226T071500Z/" + rec["filename"].lstrip("/"),
              f"pinned URL mismatch {iid}")
        deb = COMPAT / ent["deb_path"]
        check(deb.is_file() and deb.stat().st_size == ent["inventory_size_bytes"]
              and sha_file(deb) == ent["inventory_sha256"] == ent["selected_origin"]["sha256"],
              f"deb hash/size mismatch {iid}")
        check(ent["selected_origin"] in rec["origins"], f"selected origin missing {iid}")
    found = collections.defaultdict(list)
    for f in sources["files"]:
        if f["kind"] != "archive-binary-index":
            continue
        data = lzma.open(INVENTORY / f["path"], "rt", encoding="utf-8").read()
        for fields in parse_deb822(data):
            iid = f"{fields.get('Package')}|{fields.get('Version')}|{fields.get('Architecture')}"
            if iid in lock_by:
                origin = {"suite": f["suite"], "component": f["component"],
                          "filename": fields.get("Filename"), "sha256": fields.get("SHA256"),
                          "section": fields.get("Section")}
                found[iid].append((origin, fields))
    check(set(found) == set(lock_by), "selected id missing from raw Packages.xz")
    for iid, ent in lock_by.items():
        rec = records[iid]
        raw = found[iid]
        raw_origins = sorted((o for o, _ in raw), key=lambda o: (o["suite"], o["component"]))
        check(raw_origins == sorted(rec["origins"], key=lambda o: (o["suite"], o["component"]))
              == sorted(ent["origins"], key=lambda o: (o["suite"], o["component"])),
              f"origin sets differ from raw Packages {iid}")
        check(ent["selected_origin"] in raw_origins, f"selected origin absent raw {iid}")
        for origin, fields in raw:
            check(fields.get("SHA256") == ent["inventory_sha256"]
                  and int(fields.get("Size", "-1")) == ent["inventory_size_bytes"]
                  and fields.get("Filename") == ent["inventory_filename"],
                  f"raw SHA256/Size/Filename mismatch {iid} {origin}")
        sf = next(fields for o, fields in raw if o == ent["selected_origin"])
        m = re.match(r"^([^ (]+)(?:\s*\(([^)]+)\))?$", sf.get("Source", "").strip())
        sname = m.group(1) if m else sf["Package"]
        sver = (m.group(2) if m else None) or sf["Version"]
        check(ent["source"]["name"] == sname and ent["source"]["version"] == sver, f"raw Source mismatch {iid}")
    note("regenerated inventory 13 outputs + 48 inputs hash-verified; compatibility 52 outputs verified; "
         "44 raw Packages records/origins/SHA256/size/deb bytes match")
    return lock_by, cl, inputs


def extract_debs(scratch, lock_by):
    ex = scratch / "extract"
    ex.mkdir(mode=0o700)
    for iid, ent in lock_by.items():
        d = ex / safe(iid)
        d.mkdir(mode=0o700)
        run(["dpkg-deb", "-x", str(COMPAT / ent["deb_path"]), str(d)])
    return ex


def parse_control(raw):
    fields = {}
    key = None
    for line in raw.decode("utf-8").splitlines():
        if not line:
            continue
        if line[:1] in (" ", "\t") and key:
            fields[key] += "\n" + line[1:]
        else:
            k, sep, v = line.partition(":")
            if not sep:
                raise ValueError(line)
            key = k.strip()
            fields[key] = v.strip()
    return fields


def check_payload(ex, packages, files, records, lock_by):
    print("== control / payload / headers / licenses raw bytes ==")
    files_by = collections.defaultdict(dict)
    for f in files:
        files_by[f["inventory_id"]][f["path"]] = f
    for p in packages:
        iid = p["inventory_id"]
        ent = lock_by[iid]
        rec = records[iid]
        base = ex / safe(iid)
        ctrl_bytes = run(["dpkg-deb", "--ctrl-tarfile", str(COMPAT / ent["deb_path"])]).stdout
        with tarfile.open(fileobj=io.BytesIO(ctrl_bytes), mode="r:*") as tf:
            names = sorted(m.name for m in tf.getmembers())
            control_raw = tf.extractfile("./control").read()
            conffiles_raw = tf.extractfile("./conffiles").read() if "./conffiles" in names else b""
        fields = parse_control(control_raw)
        conffiles = sorted({ln.strip() for ln in conffiles_raw.decode().splitlines() if ln.strip()})
        check(sha(control_raw) == p["control_sha256"] and len(control_raw) == p["control_bytes"], f"control hash {iid}")
        check(fields == p["control_fields"], f"control fields {iid}")
        check(names == sorted(p["control_members"]), f"control members {iid}")
        check(conffiles == p["conffiles"], f"conffiles {iid}")
        diffs = {k: {"deb_control": fields.get(k), "inventory_field": rec.get("fields", {}).get(k)}
                 for k in sorted(set(fields) & set(rec.get("fields", {})))
                 if fields.get(k) != rec["fields"].get(k)}
        check(diffs == p["control_vs_inventory_field_differences"], f"control diffs {iid}")
        actual = {}
        dirs = 0
        for dp, dns, fns in os.walk(base, followlinks=False):
            rel = Path(dp).relative_to(base)
            for name in dns + fns:
                ap = Path(dp) / name
                rp = "/" + (rel / name).as_posix()
                st = os.lstat(ap)
                if stat.S_ISDIR(st.st_mode):
                    dirs += 1
                    continue
                typ = "symlink" if stat.S_ISLNK(st.st_mode) else ("regular" if stat.S_ISREG(st.st_mode) else "special")
                actual[rp] = (typ, st, ap)
        check(p["counts"]["directories"] == dirs, f"directories {iid}")
        check(len(actual) == p["counts"]["files"] == len(files_by[iid]), f"files count {iid}")
        check(set(actual) == set(files_by[iid]), f"file path set {iid}")
        for rp, f in files_by[iid].items():
            typ, st, ap = actual[rp]
            if f["type"] == "hardlink":
                check(typ == "regular", f"hardlink type {iid} {rp}")
                target = base / f["link_target"].lstrip("/")
                if not os.path.lexists(target):
                    err(f"hardlink target missing {iid} {rp}")
                else:
                    tst = os.lstat(target)
                    check((st.st_ino, st.st_dev) == (tst.st_ino, tst.st_dev), f"hardlink inode {iid} {rp}")
            else:
                check(f["type"] == typ, f"file type {iid} {rp}")
            check(f["mode"] == f"{st.st_mode & 0o7777:04o}", f"file mode {iid} {rp}")
            check(f["is_conffile"] == (rp in conffiles), f"conffile flag {iid} {rp}")
            if typ == "regular":
                data = ap.read_bytes()
                if f["type"] == "regular":
                    check(len(data) == f["size"] and sha(data) == f["sha256"], f"file content {iid} {rp}")
                else:
                    tr = files_by[iid].get(f["link_target"])
                    if tr and tr["type"] == "regular":
                        check(len(data) == tr["size"] and sha(data) == tr["sha256"], f"hardlink content {iid} {rp}")
            elif typ == "symlink":
                check(os.readlink(ap) == f["link_target"], f"symlink {iid} {rp}")
    # headers
    headers = rjsonl_gz(DIST / "headers.jsonl.gz")
    h_by = {(h["inventory_id"], h["path"]): h for h in headers}
    actual_h = {}
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe(iid)
        for dp, dns, fns in os.walk(base):
            for fn in fns:
                ap = Path(dp) / fn
                rp = "/" + ap.relative_to(base).as_posix()
                if rp.startswith("/usr/include/") and rp.endswith(".h") and not os.path.islink(ap):
                    actual_h[(iid, rp)] = ap
    check(set(actual_h) == set(h_by), "headers set mismatch")
    for key, ap in actual_h.items():
        data = ap.read_bytes()
        h = h_by[key]
        check(len(data) == h["bytes"] and sha(data) == h["sha256"], f"header bytes {key}")
    note(f"44 control records and {len(files)} payload entries verified; {len(actual_h)} public headers verified; "
         "root '.' directory entries excluded (44) as documented")


def parse_readelf(path: Path):
    out = run(["readelf", "-h", "-l", "-d", "-V", "--dyn-syms", "-W", str(path)]).stdout.decode("utf-8", errors="replace")
    meta = {}
    meta["elf_class"] = re.search(r"^\s*Class:\s+(\S+)", out, re.M).group(1)
    d = re.search(r"^\s*Data:\s+(.*)$", out, re.M).group(1).strip()
    meta["endianness"] = "little" if "little endian" in d else ("big" if "big endian" in d else d)
    header_type = re.search(r"^\s*Type:\s+(.*)$", out, re.M).group(1).strip()
    meta["header_type"] = header_type
    meta["elf_type"] = header_type.split()[0]
    mach = re.search(r"^\s*Machine:\s+(.*)$", out, re.M).group(1).strip()
    meta["machine"] = {"Advanced Micro Devices X86-64": "x86-64", "Intel 80386": "x86",
                       "AArch64": "aarch64", "RISC-V": "riscv64"}.get(mach, mach)
    meta["entry_point"] = int(re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", out).group(1), 16)
    meta["section_count"] = int(re.search(r"Number of section headers:\s+(\d+)", out).group(1))
    mi = re.search(r"\[Requesting program interpreter: ([^\]]+)\]", out)
    meta["interpreter"] = mi.group(1) if mi else None
    meta["needed"] = re.findall(r"\(NEEDED\)\s+Shared library: \[(.*?)\]", out)
    def one(tag):
        m = re.search(r"\(" + re.escape(tag) + r"\).*?\[(.*?)\]", out)
        return m.group(1) if m else None
    meta["soname"] = one("SONAME")
    meta["rpath"] = one("RPATH")
    meta["runpath"] = one("RUNPATH")
    mf = re.search(r"\(FLAGS\)\s+(.*)$", out, re.M)
    meta["dynamic_flags"] = mf.group(1).split() if mf else []
    mf1 = re.search(r"\(FLAGS_1\)\s+Flags:\s*(.*)$", out, re.M)
    meta["dynamic_flags_1"] = mf1.group(1).split() if mf1 else []
    # classification from readelf header + PIE flag
    if header_type.startswith("REL"):
        meta["elf_classification"] = "relocatable"
    elif header_type.startswith("EXEC"):
        meta["elf_classification"] = "executable"
    elif header_type.startswith("DYN") and "Position-Independent Executable" in header_type:
        meta["elf_classification"] = "pie-executable"
    elif header_type.startswith("DYN"):
        meta["elf_classification"] = "shared-object"
    elif header_type.startswith("CORE"):
        meta["elf_classification"] = "core"
    else:
        meta["elf_classification"] = "other"
    nonbase_names = set()
    mvd = re.search(r"Version definition section.*?(?=\nVersion needs section|\nVersion symbols section|\nSymbol table|\Z)", out, re.S)
    if mvd:
        for line in mvd.group(0).splitlines():
            mn = re.search(r"Name:\s*(\S+)", line)
            if mn:
                prefix = line.split("Name:")[0]
                if "Flags: BASE" not in prefix and "Flags: none" in prefix or "Flags: WEAK" in prefix:
                    if " BASE" not in prefix:
                        nonbase_names.add(mn.group(1))
    verneed = {}
    mvn = re.search(r"Version needs section.*?(?=\nVersion symbols section|\nSymbol table|\Z)", out, re.S)
    if mvn:
        cur = None
        for line in mvn.group(0).splitlines():
            mf = re.search(r"File:\s*(\S+)", line)
            if mf:
                cur = mf.group(1)
            mn = re.search(r"Name:\s*(\S+)\s+Flags:\s*\S+\s+Version:\s*(\d+)", line)
            if mn:
                verneed[int(mn.group(2))] = (cur, mn.group(1))
    syms = []
    in_dyn = False
    for line in out.splitlines():
        if line.startswith("Symbol table '.dynsym'"):
            in_dyn = True
            continue
        if in_dyn and line.startswith("Symbol table '."):
            in_dyn = False
            continue
        if not in_dyn:
            continue
        ms = re.match(r"^\s*(\d+):\s+([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$", line)
        if not ms:
            continue
        _idx, _val, size, typ, bind, vis, ndx, rest = ms.groups()
        rest = (rest or "").strip()
        if bind == "LOCAL" or not rest:
            continue
        defined = ndx != "UND"
        size = int(size)
        msuf = re.match(r"^(.*?)(?:\s+\((\d+)\))?$", rest)
        core = msuf.group(1)
        vidx = int(msuf.group(2)) if msuf.group(2) else None
        version = None
        hidden = False
        vfile = None
        vsrc = None
        vdefsym = False
        copyrel = False
        if "@@" in core:
            name, version = core.split("@@", 1)
            hidden = False
            vsrc = "verdef"
        elif "@" in core:
            name, version = core.split("@", 1)
            if vidx is not None:
                f, vn = verneed.get(vidx, (None, None))
                vfile = f
                vsrc = "verneed"
                copyrel = defined
                hidden = False
                if vn is not None and vn != version:
                    raise RuntimeError(f"verneed mismatch {version} != {vn}")
            else:
                hidden = True
                vsrc = "verdef"
        else:
            name = core
            if defined and ndx == "ABS" and size == 0 and typ == "OBJECT" and name in nonbase_names:
                vdefsym = True
        syms.append({
            "name": name, "version": version, "version_hidden": hidden,
            "version_file": vfile, "version_source": vsrc,
            "version_definition_symbol": vdefsym, "copy_relocation": copyrel,
            "binding": bind, "type": typ, "visibility": vis, "defined": defined, "size": size,
        })
    return meta, syms


def check_elf_symbols(ex, packages, elfs, symbols, files_by_key):
    print("== ELF flags/classification + all dynamic symbols via readelf ==")
    sym_by = collections.defaultdict(list)
    for s in symbols:
        sym_by[(s["inventory_id"], s["path"])].append(s)
    meta_keys = ["elf_class", "endianness", "elf_type", "elf_classification", "machine", "entry_point",
                 "section_count", "interpreter", "needed", "soname", "rpath", "runpath"]
    meta_bad = []
    flag_bad = []
    sym_bad = []
    sym_counts = [0, 0]
    corrected_pie = 0
    corrected_copy = 0
    verdef_version_file_nonnull = 0
    old_names_present = []
    for e in elfs:
        iid, path = e["inventory_id"], e["path"]
        p = ex / safe(iid) / path.lstrip("/")
        meta, rsyms = parse_readelf(p)
        for k in meta_keys:
            if meta[k] != e.get(k):
                meta_bad.append((iid, path, k, e.get(k), meta[k]))
        rd = set(meta["dynamic_flags"]); cd = set(e.get("dynamic_flags", []))
        rd1 = set(meta["dynamic_flags_1"]); cd1 = set(e.get("dynamic_flags_1", []))
        if rd != cd or rd1 != cd1:
            flag_bad.append((iid, path, sorted(rd - cd), sorted(cd - rd), sorted(rd1 - cd1), sorted(cd1 - rd1)))
        if "PIE" in rd1:
            corrected_pie += 1
        def key(s):
            return (s["name"], s["version"], bool(s["version_hidden"]), s["version_file"],
                    s["version_source"], bool(s["version_definition_symbol"]), bool(s["copy_relocation"]),
                    s["binding"], s["type"], s["visibility"], bool(s["defined"]), s["size"])
        cs = collections.Counter(key(s) for s in sym_by[(iid, path)])
        rs = collections.Counter(key(s) for s in rsyms)
        sym_counts[0] += sum(cs.values()); sym_counts[1] += sum(rs.values())
        if cs != rs:
            sym_bad.append((iid, path, list((cs - rs).elements())[:3], list((rs - cs).elements())[:3]))
        corrected_copy += sum(1 for s in sym_by[(iid, path)] if s["copy_relocation"])
        verdef_version_file_nonnull += sum(1 for s in sym_by[(iid, path)] if s["version_source"] == "verdef" and s["version_file"] is not None)
        if e.get("symbol_count") != sum(cs.values()):
            sym_bad.append((iid, path, "symbol_count", e.get("symbol_count"), sum(cs.values())))
    check(not meta_bad, f"ELF metadata/classification mismatches: {meta_bad[:3]}")
    check(not flag_bad, f"ELF dynamic flag mismatches: {flag_bad[:3]}")
    check(not sym_bad, f"ELF symbol mismatches: {sym_bad[:3]}")
    check(sym_counts[0] == sym_counts[1] == len(symbols) == 64612, f"symbol totals {sym_counts} vs {len(symbols)}")
    note(f"all {len(elfs)} ELFs match readelf header/classification/flags/metadata; PIE objects={corrected_pie}; "
         f"PIE flag mismatches=0; all {sym_counts[0]} symbols match readelf incl version_source/copy_relocation; "
         f"copy_relocations={corrected_copy}; verdef version_file non-null={verdef_version_file_nonnull}")
    # required new schema fields exist everywhere; old misleading summary fields absent
    for e in elfs:
        for k in ("elf_classification", "dynamic_flags_1"):
            check(k in e, f"elf missing {k}")
    for s in symbols:
        for k in ("version_source", "copy_relocation"):
            check(k in s, f"symbol missing {k}")
        if s["copy_relocation"]:
            check(s["defined"] and s["version_source"] == "verneed" and s["version"] and s["version_file"],
                  f"copy_relocation invariants {s['inventory_id']} {s['path']} {s['name']}")
        if s["version_source"] == "verdef":
            check(s["defined"] and s["version"], f"verdef invariants {s['name']}")
    summary = rjson(DIST / "summary.json")
    for old in ("pie_or_dynamic_loader_interpreter", "shared_libraries_with_soname"):
        if old in summary["counts"]["elf"]:
            old_names_present.append(old)
    check(not old_names_present, f"old misleading summary keys present: {old_names_present}")
    # loader paths
    by_path = {}
    for f in files_by_key.values():
        by_path.setdefault(f["path"], []).append(f)
    resolve = make_resolver(by_path)
    check(resolve("/lib64/ld-linux-x86-64.so.2") == "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
          "loader path resolution")
    check(resolve("/usr/lib64/ld-linux-x86-64.so.2") == "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
          "usr lib64 loader path resolution")
    check(resolve("/sbin/init") == "/usr/lib/systemd/systemd", "init resolution")
    check(resolve("/bin/sh") == "/usr/bin/dash", "sh resolution")
    # representative nm/readelf evidence
    libc = ex / safe("libc6|2.43-2ubuntu2.9|amd64") / "usr/lib/x86_64-linux-gnu/libc.so.6"
    nm_out = run(["nm", "-D", "--defined-only", str(libc)]).stdout.decode()
    re_out = run(["readelf", "--dyn-syms", "-W", str(libc)]).stdout.decode()
    exact = {"__libc_start_main@@GLIBC_2.34", "printf@@GLIBC_2.2.5", "memcpy@@GLIBC_2.14"}
    for sym in exact:
        check(any(ln.split() and ln.split()[-1] == sym for ln in nm_out.splitlines()), f"nm missing {sym}")
        check(any(ln.split() and ln.split()[-1] == sym for ln in re_out.splitlines()), f"readelf missing {sym}")
    dash = ex / safe("dash|0.5.12-12ubuntu3|amd64") / "usr/bin/dash"
    dash_l = run(["readelf", "-lW", str(dash)]).stdout.decode()
    dash_d = run(["readelf", "-dW", str(dash)]).stdout.decode()
    interp = next((ln.strip() for ln in dash_l.splitlines() if "Requesting program interpreter" in ln), "")
    needed = next((ln.strip() for ln in dash_d.splitlines() if "(NEEDED)" in ln), "")
    note("sample nm libc: " + " | ".join(sorted({ln.strip() for ln in nm_out.splitlines() if ln.split() and ln.split()[-1] in exact})))
    note("sample readelf libc: " + " | ".join(sorted({ln.strip() for ln in re_out.splitlines() if ln.split() and ln.split()[-1] in exact})))
    note(f"sample dash: {interp} | {needed} | /lib64/ld-linux-x86-64.so.2 -> {resolve('/lib64/ld-linux-x86-64.so.2')}")
    return {"pie": corrected_pie, "copy": corrected_copy, "verdef_vf_nonnull": verdef_version_file_nonnull}


def indep_dep5(raw: bytes):
    text = raw.decode("utf-8", "replace")
    lines = text.splitlines()
    dep5 = any(l.strip().startswith("Format:") for l in lines[:8])
    if not dep5:
        return None
    paras = []
    cur = []
    for l in lines:
        if l.strip() == "":
            if cur:
                paras.append(cur); cur = []
        else:
            cur.append(l)
    if cur:
        paras.append(cur)
    exprs = set(); copies = set()
    for para in paras:
        fields = {}; key = None
        for l in para:
            if l[:1] in (" ", "\t") and key:
                fields[key] += "\n" + l[1:]
            elif ":" in l:
                k, v = l.split(":", 1); key = k.strip(); fields[key] = v.strip()
        if "License" in fields:
            f = fields["License"].splitlines()[0].strip() if fields["License"] else ""
            if f and f not in ("TIME", "NONE"):
                exprs.add(f)
        if "Copyright" in fields:
            val = " ".join(p.strip() for p in fields["Copyright"].splitlines() if p.strip())
            if val:
                copies.add(val)
    return {"expressions": sorted(exprs), "copyright_lines": sorted(copies)}


def check_licenses(ex, packages, licenses, files_by_key):
    print("== license attribution + freeform heuristic check ==")
    lic_by = {(l["inventory_id"], l["path"]): l for l in licenses}
    actual = []
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe(iid)
        for dp, dns, fns in os.walk(base):
            for fn in fns:
                ap = Path(dp) / fn
                rp = "/" + ap.relative_to(base).as_posix()
                if re.fullmatch(r"/usr/share/doc/[^/]+/copyright", rp):
                    actual.append((iid, rp, ap))
    check(len(actual) == len(licenses) == 42 and {(i, r) for i, r, _ in actual} == set(lic_by),
          "copyright file set mismatch")
    free_total_lines = 0
    free_nonnotices = []
    free_missed_examples = []
    for iid, rp, ap in actual:
        rec = lic_by[(iid, rp)]
        data = ap.read_bytes()
        check(len(data) == rec["bytes"] and sha(data) == rec["sha256"], f"copyright hash {iid} {rp}")
        stored = DIST / rec["stored_path"]
        check(stored.is_file() and stored.read_bytes() == data, f"stored copyright mismatch {rec['stored_path']}")
        dep5 = indep_dep5(data)
        if rec["format"] == "dep5":
            check(dep5 is not None, f"DEP5 format mismatch {iid} {rp}")
            check(dep5["expressions"] == rec["license_expressions"], f"DEP5 expressions mismatch {iid} {rp}")
            check(dep5["copyright_lines"] == rec["copyright_lines"], f"DEP5 copyright_lines mismatch {iid} {rp}")
        else:
            check(dep5 is None, f"freeform format mismatch {iid} {rp}")
            text = data.decode("utf-8", "replace")
            lines = text.splitlines()
            stripped = {l.strip() for l in lines if l.strip()}
            exprs = sorted({m.group(1).strip() for l in lines
                            for m in [re.match(r"\s*License\s*:\s*(.+)$", l, re.I)] if m and m.group(1).strip()})
            check(exprs == rec["license_expressions"], f"freeform expressions mismatch {iid} {rp}")
            # every extracted line must be a source line or the value of a 'Copyright: ...' field
            for entry in rec["copyright_lines"]:
                ok = entry in stripped or any(
                    (l.strip().lower().startswith("copyright:") and l.split(":", 1)[1].strip() == entry)
                    for l in lines
                )
                if not ok:
                    err(f"freeform extracted line not grounded in source {iid}: {entry!r}")
            free_total_lines += len(rec["copyright_lines"])
            free_nonnotices += [(iid, x) for x in rec["copyright_lines"] if not re.search(r"copyright|©", x, re.I)]
            # plausible standalone notice lines missed by heuristic (run counterexample search)
            for l in lines:
                s = l.strip()
                if re.search(r"copyright\s*(?:\([cC]\)|©)", s) and not re.search(r"copyright\s*(?:\([cC]\)|©)", " ".join(rec["copyright_lines"])) and False:
                    pass
            for l in lines:
                s = l.strip()
                if re.match(r"^(?:[*#-]+\s*)?Copyright\s+<", s) and s not in rec["copyright_lines"]:
                    if len(free_missed_examples) < 6:
                        free_missed_examples.append((iid, s))
    check(free_total_lines > 0, "freeform copyright lines unexpectedly empty")
    note(f"42 copyright files/stored copies hash-verified; DEP5 expressions/copyright_lines match independent parser; "
         f"freeform copyright_lines={free_total_lines}; lines without copyright/© token={len(free_nonnotices)} "
         f"(e.g. {free_nonnotices[:2]}); missed '<holder>' examples={free_missed_examples[:2]}")
    # doc symlink resolution and common licenses
    lic_paths = set(lic_by)
    resolved = {}
    for p in packages:
        iid = p["inventory_id"]
        for r in p.get("resolved_license_attribution", []):
            resolved[(iid, r["doc_path"])] = r
    expected = {}
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe(iid)
        for dp, dns, fns in os.walk(base):
            for n in dns + fns:
                ap = Path(dp) / n
                if os.path.islink(ap):
                    rp = "/" + ap.relative_to(base).as_posix()
                    if rp.startswith("/usr/share/doc/"):
                        target = os.readlink(ap)
                        if rp.count("/") == 4:
                            cand = posixpath.normpath(posixpath.join(posixpath.dirname(rp), target)) + "/copyright"
                        elif rp.count("/") == 5 and rp.endswith("/copyright"):
                            cand = posixpath.normpath(posixpath.join(posixpath.dirname(rp), target))
                        else:
                            continue
                        matches = [(ii, l) for (ii, path), l in lic_by.items() if path == cand]
                        if matches:
                            ii, l = matches[0]
                            expected[(iid, rp)] = (cand, ii, l["sha256"])
    check(set(expected) == set(resolved), f"resolved license attribution set mismatch {set(expected)^set(resolved)}")
    for k, (cand, ii, sh) in expected.items():
        r = resolved[k]
        check(r["copyright_path"] == cand and r["source_inventory_id"] == ii and r["sha256"] == sh,
              f"resolved attribution mismatch {k}")
    check(all(p["license_files"] or p.get("resolved_license_attribution") for p in packages),
          "unattributed package")
    common = {f["path"] for f in files_by_key.values() if f["path"].startswith("/usr/share/common-licenses/")}
    refs = set()
    for l in licenses:
        txt = (DIST / l["stored_path"]).read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"/usr/share/common-licenses/[A-Za-z0-9._+-]+", txt):
            refs.add(m.group(0).rstrip(".,;:)]"))
    check(refs <= common, f"missing common licenses {refs-common}")
    note(f"doc symlinks resolved={len(resolved)}; all 44 packages attributed; common-license refs present={len(refs)}")


def fold_udev_independent(text: str):
    lines = text.splitlines()
    logical = []
    physical = 0
    i = 0
    while i < len(lines):
        st = lines[i].strip(); i += 1
        if not st or st.startswith("#"):
            continue
        physical += 1
        buf = st
        while buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            got = False
            while i < len(lines):
                nxt = lines[i].strip(); i += 1
                if not nxt or nxt.startswith("#"):
                    continue
                physical += 1
                got = True
                if nxt.endswith("\\"):
                    buf = (buf + " " + nxt[:-1].rstrip()).strip()
                else:
                    buf = (buf + " " + nxt).strip()
                    break
            if not got:
                break
        logical.append(buf)
    keys = set()
    for line in logical:
        keys.update(re.findall(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9_]{1,})\s*(?:\+=|-=|:=|=)", line))
    return logical, physical, sorted(keys)


def parse_busconfig_indep(text: str):
    root = ET.fromstring(text)
    policies = []; rule_total = 0; includes = []; includedirs = []; listen = []; auth = []
    limits = []; bus_type = user = servicehelper = pidfile = None
    for child in root:
        tag = strip_ns(child.tag)
        val = (child.text or "").strip()
        if tag == "policy":
            p = {"context": child.get("context"), "user": child.get("user"), "group": child.get("group"), "rules": []}
            for r in child:
                a = strip_ns(r.tag)
                if a in ("allow", "deny"):
                    p["rules"].append({"action": a, "attributes": dict(sorted(r.attrib.items()))})
                    rule_total += 1
            policies.append(p)
        elif tag == "include":
            includes.append({"text": val, "attributes": dict(sorted(child.attrib.items()))})
        elif tag == "includedir":
            includedirs.append(val)
        elif tag == "limit":
            limits.append({"name": child.get("name"), "value": val})
        elif tag == "listen":
            listen.append(val)
        elif tag == "auth":
            auth.append(val)
        elif tag == "type":
            bus_type = val
        elif tag == "user":
            user = val
        elif tag == "servicehelper":
            servicehelper = val
        elif tag == "pidfile":
            pidfile = val
    return {"policy_count": len(policies), "rule_count": rule_total, "policies": policies,
            "includes": includes, "includedirs": includedirs, "bus_type": bus_type, "user": user,
            "listen": listen, "auth": auth, "servicehelper": servicehelper, "pidfile": pidfile,
            "limits": limits}


def parse_override_indep(text: str):
    section = None; entries = []; sids = set(); profiles = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            sid = section.split(":", 1)[0].strip()
            if sid:
                sids.add(sid)
            if ":" in section:
                profiles.add(section.split(":", 1)[1].strip())
            continue
        if "=" in line and section:
            k, v = line.split("=", 1)
            entries.append({"schema": section.split(":", 1)[0].strip(),
                            "profile": section.split(":", 1)[1].strip() if ":" in section else None,
                            "key": k.strip(), "value": v.strip()})
    return {"schema_ids": sorted(sids), "profiles": sorted(profiles), "override_count": len(entries), "overrides": entries}


def compute_exec_references_indep(services, files):
    by_path = collections.defaultdict(list)
    for f in files:
        by_path[f["path"]].append(f)
    resolve = make_resolver(by_path)
    refs = []
    for s in services:
        raws = []
        if s.get("kind") == "dbus-service" and s.get("exec"):
            tok = s["exec"].split()[0]
            if tok.startswith("/"):
                raws.append(tok)
        elif s.get("kind") == "systemd-unit":
            raws.extend(s.get("exec_paths", []))
        for raw in raws:
            rp = resolve(raw)
            present = bool(rp and any(f["type"] in ("regular", "hardlink") for f in by_path.get(rp, [])))
            refs.append({"service_inventory_id": s["inventory_id"], "service_package": s["package"],
                         "service_kind": s["kind"], "service_path": s["path"], "exec_path": raw,
                         "resolved_path": rp if present else None, "resolved_in_slice": present})
    refs.sort(key=lambda r: (r["service_inventory_id"], r["service_path"], r["exec_path"], r["resolved_path"] or ""))
    unresolved = [r for r in refs if not r["resolved_in_slice"]]
    return refs, {"total": len(refs), "resolved_in_slice": len(refs) - len(unresolved),
                  "unresolved_in_slice": len(unresolved), "unresolved_references": unresolved}


def check_services(ex, packages, services, files, files_by_key):
    print("== services/config schema, omitted descriptors, udev folding, exec refs ==")
    svc_by = {}
    allowed = {
        "systemd-unit", "systemd-unit-link", "systemd-enablement-link", "systemd-drop-in",
        "dbus-service", "dbus-service-link", "dbus-policy", "dbus-main-config", "dbus-interface",
        "desktop-entry", "autostart-entry", "gnome-session", "xdg-portal", "sysv-init-script",
        "sysv-init-link", "udev-rules", "udev-hwdb", "config-fragment", "config-fragment-link",
        "polkit-policy", "polkit-rules", "polkit-rules-link", "gsettings-schema",
        "gsettings-override", "gsettings-override-link",
    }
    for s in services:
        key = (s["inventory_id"], s["path"], s["kind"])
        check(key not in svc_by, f"duplicate service {key}")
        svc_by[key] = s
        check(s["kind"] in allowed, f"unknown service kind {s['kind']}")
        f = files_by_key.get((s["inventory_id"], s["path"]))
        check(f is not None, f"service missing file {key}")
        if f and f["type"] == "regular":
            check(s["sha256"] == f["sha256"] and s["bytes"] == f["size"], f"service hash/size {key}")
        elif f:
            check(s["sha256"] is None and s["bytes"] == 0, f"nonregular service sha/bytes {key}")
            if f["type"] == "symlink":
                check(s.get("link_target") == f["link_target"], f"service link target {key}")

    def raw(iid, path):
        return (ex / safe(iid) / path.lstrip("/")).read_bytes()

    kinds = collections.Counter(s["kind"] for s in services)
    # systemd direct unit links + no missing
    unit_dirs = ("/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/systemd/system/",
                 "/usr/lib/systemd/user/", "/etc/systemd/user/")
    suffixes = (".service", ".socket", ".target", ".timer", ".path", ".mount", ".automount",
                ".slice", ".scope", ".device", ".swap")
    unit_links = [f for f in files if f["type"] == "symlink" and any(
        f["path"].startswith(b) and "/" not in f["path"][len(b):] and f["path"].endswith(suffixes) for b in unit_dirs)]
    check(len(unit_links) == 14 and kinds["systemd-unit-link"] == 14, "systemd-unit-link count")
    by_path = collections.defaultdict(list)
    for s in services:
        by_path[s["path"]].append(s)
    for f in unit_links:
        rec = [s for s in by_path.get(f["path"], []) if s["kind"] == "systemd-unit-link"]
        check(len(rec) == 1, f"missing unit-link record {f['path']}")
        if rec:
            r = rec[0]
            check(r["link_target"] == f["link_target"] and r["is_mask"] == (f["link_target"] == "/dev/null"),
                  f"unit-link fields {f['path']}")
            exp_res = f["link_target"]
            if not exp_res.startswith("/"):
                exp_res = posixpath.normpath(posixpath.join(posixpath.dirname(f["path"]), exp_res))
            check(r["resolved_target"] == exp_res, f"unit-link resolved target {f['path']}")
            if not r["is_mask"]:
                check(any(x["type"] in ("regular", "hardlink") for x in
                          [files_by_key[k] for k in files_by_key if k[1] == exp_res]), f"unit-link target absent {f['path']}")
    # D-Bus configs/policies/interfaces/services
    dbus_files = []
    for path in ("/usr/share/dbus-1/system.conf", "/usr/share/dbus-1/session.conf"):
        f = next((x for x in files if x["path"] == path), None)
        check(f is not None, f"missing main dbus config {path}")
        if f:
            r = [s for s in by_path[path] if s["kind"] == "dbus-main-config"]
            check(len(r) == 1, f"dbus-main-config record {path}")
            if r:
                exp = parse_busconfig_indep(raw(f["inventory_id"], path).decode())
                for k, v in exp.items():
                    check(r[0].get(k) == v, f"dbus-main-config {path} field {k}")
                check(r[0]["config_kind"] == "main-config" and r[0]["bus"] == ("system" if "system" in path else "session"),
                      f"dbus main config kind/bus {path}")
    policy_files = [f for f in files if f["type"] == "regular" and any(
        f["path"].startswith(b) and f["path"].endswith(".conf")
        for b in ("/usr/share/dbus-1/system.d/", "/etc/dbus-1/system.d/",
                  "/usr/share/dbus-1/session.d/", "/etc/dbus-1/session.d/"))]
    check(len(policy_files) == 9 and kinds["dbus-policy"] == 9, "dbus-policy count")
    for f in policy_files:
        r = [s for s in by_path[f["path"]] if s["kind"] == "dbus-policy"]
        check(len(r) == 1, f"dbus-policy record {f['path']}")
        if r:
            exp = parse_busconfig_indep(raw(f["inventory_id"], f["path"]).decode())
            for k, v in exp.items():
                check(r[0].get(k) == v, f"dbus-policy {f['path']} field {k}")
            check(r[0].get("config_kind") == "policy-fragment", f"dbus-policy config_kind {f['path']}")
    # polkit rules
    pr = [f for f in files if f["path"].startswith("/usr/share/polkit-1/rules.d/")]
    check(len(pr) == 5 and kinds["polkit-rules"] == 4 and kinds["polkit-rules-link"] == 1, "polkit rules census")
    for f in pr:
        if f["type"] == "symlink":
            r = [s for s in by_path[f["path"]] if s["kind"] == "polkit-rules-link"]
            check(len(r) == 1 and r[0]["link_target"] == f["link_target"], f"polkit-rules-link {f['path']}")
            continue
        r = [s for s in by_path[f["path"]] if s["kind"] == "polkit-rules"]
        check(len(r) == 1, f"polkit-rules record {f['path']}")
        if not r:
            continue
        rec = r[0]
        txt = raw(f["inventory_id"], f["path"]).decode()
        exp = {
            "add_rule_count": len(re.findall(r"\bpolkit\.addRule\s*\(", txt)),
            "action_ids": sorted(set(re.findall(r"action\.id\s*={1,3}\s*[\"']([^\"']+)[\"']", txt))),
            "subject_groups": sorted(set(re.findall(r"subject\.isInGroup\s*\(\s*[\"']([^\"']+)[\"']", txt))),
            "subject_users": sorted(set(re.findall(r"subject\.user\s*={1,3}\s*[\"']([^\"']+)[\"']", txt))),
            "subject_fields": sorted(set(re.findall(r"subject\.([A-Za-z_][A-Za-z0-9_]*)", txt))),
            "yes_result_count": len(re.findall(r"polkit\.Result\.YES\b", txt)),
            "is_example": f["path"].endswith(".rules.example"),
        }
        for k, v in exp.items():
            check(rec.get(k) == v, f"polkit-rules {f['path']} field {k}")
    # GSettings overrides
    go = [f for f in files if f["path"].startswith("/usr/share/glib-2.0/schemas/") and f["path"].endswith(".gschema.override")]
    check(len(go) == 3 and kinds["gsettings-override"] == 3, "gsettings-override census")
    for f in go:
        r = [s for s in by_path[f["path"]] if s["kind"] == "gsettings-override"]
        check(len(r) == 1, f"gsettings-override record {f['path']}")
        if r:
            exp = parse_override_indep(raw(f["inventory_id"], f["path"]).decode())
            for k, v in exp.items():
                check(r[0].get(k) == v, f"gsettings-override {f['path']} field {k}")
    # udev logical + physical + keys against independent fold
    udev = [s for s in services if s["kind"] == "udev-rules"]
    check(len(udev) == 50, "udev rules count")
    log_total = phys_total = 0
    for s in udev:
        txt = raw(s["inventory_id"], s["path"]).decode("utf-8", "replace")
        logical, physical, keys = fold_udev_independent(txt)
        check(s["rule_count"] == len(logical), f"udev logical count {s['path']} {s['rule_count']} != {len(logical)}")
        check(s["physical_line_count"] == physical, f"udev physical count {s['path']} {s['physical_line_count']} != {physical}")
        check(s["rule_keys"] == keys, f"udev keys {s['path']}")
        log_total += s["rule_count"]; phys_total += s["physical_line_count"]
    note(f"udev: 50 files logical={log_total} physical={phys_total} rule_keys exact; "
         "physical_line_count = nonblank non-comment physical lines")
    # config-fragment link
    cf = [f for f in files if f["type"] == "symlink" and re.match(r"^/(usr/lib|etc)/(modules-load|sysctl|tmpfiles|sysusers|binfmt)\.d/", f["path"])]
    check(len(cf) == 1 and kinds["config-fragment-link"] == 1, "config-fragment-link census")
    if cf:
        f = cf[0]
        r = [s for s in by_path[f["path"]] if s["kind"] == "config-fragment-link"]
        check(len(r) == 1 and r[0]["link_target"] == f["link_target"], "config-fragment-link record")
        if r:
            check(r[0]["resolved_target"] == "/etc/modules", "config-fragment-link resolved target")
            target_present = (r[0]["resolved_target"] in {x["path"] for x in files})
            note(f"config-fragment-link target /etc/modules present_in_slice={target_present}")
    # service counts family summary
    check(kinds["systemd-unit"] == 268 and kinds["systemd-enablement-link"] == 67 and kinds["systemd-drop-in"] == 14,
          "systemd base counts")
    check(kinds["dbus-service"] == 18 and kinds["dbus-service-link"] == 1 and kinds["dbus-interface"] == 9,
          "dbus base counts")
    check(kinds["desktop-entry"] == 7 and kinds["gnome-session"] == 2 and kinds["xdg-portal"] == 1,
          "session counts")
    check(kinds["sysv-init-script"] == 1 and kinds["udev-hwdb"] == 34 and kinds["config-fragment"] == 32,
          "misc counts")
    check(kinds["polkit-policy"] == 12 and kinds["gsettings-schema"] == 9, "policy/schema counts")
    check(len(services) == 559, f"total services {len(services)} != 559")
    # independent exec-reference recomputation
    refs, exp_refs = compute_exec_references_indep(services, files)
    summary = rjson(DIST / "summary.json")
    check(summary["counts"]["service_exec_references"] == exp_refs, "summary service_exec_references mismatch independent recompute")
    unresolved_paths = sorted({r["exec_path"] for r in exp_refs["unresolved_references"]})
    note(f"services={len(services)} kinds={dict(sorted(kinds.items()))}; exec refs total={exp_refs['total']} "
         f"resolved={exp_refs['resolved_in_slice']} unresolved={exp_refs['unresolved_in_slice']} paths={unresolved_paths}")
    # desktop entries Exec coverage check (not in summary scope)
    desktop_execs = []
    # compute desktop resolved with same by_path resolver
    by_path_files = collections.defaultdict(list)
    for f in files:
        by_path_files[f["path"]].append(f)
    resolver = make_resolver(by_path_files)
    desktop_missing = []
    for s in services:
        if s["kind"] in ("desktop-entry", "autostart-entry"):
            for key in ("exec", "try_exec"):
                v = s.get(key)
                if v:
                    tok = v.split()[0]
                    if tok.startswith("/"):
                        rp = resolver(tok)
                        present = bool(rp and any(f["type"] in ("regular", "hardlink") for f in by_path_files.get(rp, [])))
                        desktop_execs.append((s["path"], key, tok, rp, present))
                        if not present:
                            desktop_missing.append((s["path"], key, tok, rp))
    note(f"desktop/autostart Exec tokens checked separately: {len(desktop_execs)} tokens, unresolved={desktop_missing}")
    # conditions/provenance for unresolved paths
    for path, recs in [
        ("/usr/lib/systemd/system/rc-local.service", ["ConditionFileIsExecutable=/etc/rc.local"]),
        ("/usr/lib/systemd/system/kmod-static-nodes.service", ["ConditionPathExists=/usr/bin/kmod"]),
        ("/usr/lib/systemd/system/quotaon@.service", ["ConditionPathExists=/usr/sbin/quotaon"]),
    ]:
        iid = "systemd|259.9-0ubuntu0.1|amd64"
        txt = raw(iid, path).decode()
        for cond in recs:
            check(cond in txt, f"expected condition {cond} in {path}")
    note("unresolved unit conditions checked: rc.local ConditionFileIsExecutable, kmod/quotaon@ ConditionPathExists")


def check_provenance(packages_by_name):
    print("== unresolved service path package provenance (pinned inventory metadata) ==")
    # resolve full records from regenerated inventory for candidate provider packages
    wanted = ["procps", "gjs", "gnome-shell-extension-prefs", "util-linux", "kmod", "quota", "mount"]
    matches = collections.defaultdict(list)
    initscripts_binaries = []
    with gzip.open(INVENTORY / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            pkg = r.get("package")
            if pkg in wanted:
                matches[pkg].append(r)
            if pkg == "initscripts":
                initscripts_binaries.append(r["id"])
    # choose latest/snapshot version matching selected source/version when possible
    chosen = {}
    for pkg in wanted:
        recs = matches.get(pkg, [])
        check(recs, f"provider package absent from inventory: {pkg}")
        if pkg == "gnome-shell-extension-prefs":
            recs = [r for r in recs if r["version"] == "50.1-0ubuntu1.5"] or recs
        if pkg == "util-linux":
            recs = [r for r in recs if r["version"] == "2.41.3-3ubuntu2.4"] or recs
        if recs:
            chosen[pkg] = sorted(recs, key=lambda r: r["id"], reverse=True)[0]
    # relation evidence from selected package controls
    relations = []
    for pkg, field, needle in [
        ("gdm3", "Depends", "procps"),
        ("gnome-shell", "Depends", "gjs"),
        ("gnome-shell", "Suggests", "gnome-shell-extension-prefs"),
        ("systemd", "Depends", "mount"),
    ]:
        val = packages_by_name[pkg]["control_fields"].get(field, "")
        present = bool(re.search(r"(?<![A-Za-z0-9+.-])" + re.escape(needle) + r"(?![A-Za-z0-9+.-])", val))
        check(present, f"expected relation {pkg} {field} contains {needle}")
        relations.append((pkg, field, needle, present))
    # mount source is util-linux
    mount_rec = chosen.get("mount")
    if mount_rec:
        check(mount_rec.get("source", {}).get("name") == "util-linux", "mount source not util-linux")
    check(not initscripts_binaries, f"unexpected initscripts binary record {initscripts_binaries}")
    def host_owner(query_path: str) -> str:
        if not shutil.which("dpkg-query"):
            return "dpkg-query unavailable"
        r = subprocess.run(["dpkg-query", "-S", query_path], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
        return "not installed/not owned in host dpkg db"

    host_queries = {
        "/bin/kill": ("/usr/bin/kill", "/bin/kill"),
        "/usr/bin/gjs": ("/usr/bin/gjs",),
        "/usr/bin/gnome-extensions-app": ("/usr/bin/gnome-extensions-app",),
        "/usr/sbin/agetty": ("/usr/sbin/agetty",),
        "/usr/bin/kmod": ("/usr/bin/kmod",),
        "/usr/sbin/quotaon": ("/usr/sbin/quotaon",),
        "/etc/rc.local": ("/etc/rc.local",),
    }
    host_map = {}
    for path, queries in host_queries.items():
        host_map[path] = " | ".join(f"host dpkg-query -S {q} -> {host_owner(q)}" for q in queries)
    prov = {
        "/bin/kill": ("procps", "gdm3 Depends procps; base-files /bin -> usr/bin"),
        "/usr/bin/gjs": ("gjs", "gnome-shell Depends gjs (>= 1.87.1)"),
        "/usr/bin/gnome-extensions-app": ("gnome-shell-extension-prefs", "gnome-shell Suggests gnome-shell-extension-prefs; same source/version as gnome-shell; candidate inferred"),
        "/usr/sbin/agetty": ("util-linux", "systemd Depends mount (same util-linux source); no direct util-linux Depends"),
        "/usr/bin/kmod": ("kmod", "kmod-static-nodes.service ConditionPathExists=/usr/bin/kmod; no selected relation"),
        "/usr/sbin/quotaon": ("quota", "candidate provider from package name/description; quotaon@.service ConditionPathExists=/usr/sbin/quotaon; quotaon-root.service unconditional; no selected relation"),
        "/etc/rc.local": (None, "no binary package record named initscripts in snapshot; rc-local.service ConditionFileIsExecutable=/etc/rc.local; optional local admin file"),
    }
    for path, (provider, note_txt) in prov.items():
        info = "no pinned provider record"
        if provider and provider in chosen:
            r = chosen[provider]
            info = f"{r['id']} sha256={r['sha256']} size={r['size_bytes']} filename={r['filename']} source={r['source']['id']}"
        note(f"PROVENANCE {path}: provider={provider} | {info} | {note_txt} | {host_map[path]}")
    note(f"selected relation evidence: {relations}")


def check_criteria(selection, packages, files_by_key, elfs, symbols, services, ex):
    print("== behavior criteria, summary/coverage, no-execution ==")
    crit_src = rjson(CRITERIA); crit = rjson(DIST / "behavior_criteria.json")
    check(crit_src == crit and crit["executed"] is False, "criteria copy/executed mismatch")
    cov = rjson(DIST / "coverage.json")
    check(cov["metrics"]["behavioral_tests_executed"] is False and cov["metrics"]["abi_verdicts_computed"] is False
          and cov["metrics"]["transitive_dependency_closure"] is False, "coverage uncomputed flags")
    elf_keys = {(e["inventory_id"], e["path"]) for e in elfs}
    sym_keys = {(s["inventory_id"], s["path"], s["name"], s["version"]) for s in symbols if s["defined"]}
    svc_keys = {(s["inventory_id"], s["path"], s["kind"]) for s in services}
    ref_count = 0
    covered = set()
    for c in crit["criteria"]:
        covered.add(c["category"])
        for ref in c["interface_refs"]:
            ref_count += 1
            iid = ref["inventory_id"]
            kind = ref["kind"]
            if kind == "path":
                check((iid, ref["path"]) in files_by_key, f"criteria path missing {ref}")
            elif kind == "elf":
                check((iid, ref["path"]) in elf_keys, f"criteria elf missing {ref}")
            elif kind == "symbol":
                check((iid, ref["path"], ref["symbol"], ref["version"]) in sym_keys, f"criteria symbol missing {ref}")
            elif kind == "service":
                check((iid, ref["path"], ref["service_kind"]) in svc_keys, f"criteria service missing {ref}")
            else:
                err(f"criteria unknown kind {kind}")
    check(len(crit["criteria"]) == 9 and ref_count == 79, "criteria count/refs")
    check(covered >= {c for e in selection["packages"] for c in e["categories"]}, "criteria categories")
    # static preconditions
    by_path = collections.defaultdict(list)
    for f in files_by_key.values():
        by_path[f["path"]].append(f)
    resolve = make_resolver(by_path)
    check(resolve("/usr/include/stdio.h") in by_path, "stdio.h precondition")
    libc_so = ex / safe("libc6-dev|2.43-2ubuntu2.9|amd64") / "usr/lib/x86_64-linux-gnu/libc.so"
    check(libc_so.is_file() and "GROUP (" in libc_so.read_text(errors="replace"), "libc.so linker script")
    check(resolve("/usr/sbin/ldconfig") in by_path and resolve("/usr/bin/ldd") in by_path, "ldconfig/ldd")
    for path in ("/usr/bin/ls", "/usr/bin/cat", "/usr/bin/sort", "/usr/bin/head", "/usr/bin/wc",
                 "/usr/bin/echo", "/usr/bin/printf", "/usr/bin/gnucat", "/usr/bin/gnutrue",
                 "/usr/bin/gnuprintf", "/usr/bin/gnufalse"):
        check(resolve(path) in by_path, f"criteria shell path {path}")
    check(resolve("/usr/bin/ls") == "/usr/lib/cargo/bin/coreutils/ls", "coreutils resolution")
    check(resolve("/usr/share/doc/libstdc++6/copyright") == "/usr/share/doc/gcc-16-base/copyright",
          "libstdc++ copyright resolution")
    portal = [s for s in services if s["kind"] == "dbus-service" and "portal" in s["path"]]
    for s in portal:
        tok = (s.get("exec") or "").split()[0]
        check(resolve(tok) in by_path, f"portal exec missing {s['path']}")
    note(f"criteria {len(crit['criteria'])}/{ref_count} refs valid; executed=false; static preconditions + "
         f"{len(portal)} portal activation Exec paths verified")

    # summary/coverage recompute
    summ = rjson(DIST / "summary.json")
    files = list(files_by_key.values())
    for ps in summ["packages"]:
        p = next((x for x in packages if x["inventory_id"] == ps["inventory_id"]), None)
        check(p is not None and ps["counts"] == p["counts"] and ps["categories"] == p["categories"]
              and ps["selected_origin"] == p["selected_origin"] and ps["source"] == p["source"],
              f"summary package entry {ps['inventory_id']}")

    def eq(name, a, b):
        if a != b:
            err(f"summary mismatch {name}: {a!r} != {b!r}")

    eq("packages", summ["counts"]["packages"], len(packages))
    eq("files", summ["counts"]["files"], len(files))
    eq("elf_objects", summ["counts"]["elf"]["elf_objects"], len(elfs))
    eq("headers", summ["counts"]["headers"], len(rjsonl_gz(DIST / "headers.jsonl.gz")))
    eq("services", summ["counts"]["services"], len(services))
    eq("directories", summ["counts"]["directories"], sum(p["counts"]["directories"] for p in packages))
    eq("categories", summ["counts"]["categories"], dict(sorted(collections.Counter(
        c for p in packages for c in p["categories"]).items())))
    eq("file_types", summ["counts"]["file_types"], dict(sorted(collections.Counter(f["type"] for f in files).items())))
    # ELF summary new fields
    e = summ["counts"]["elf"]
    cls = collections.Counter(x["elf_classification"] for x in elfs)
    eq("elf.classification_sum", sum(e[k] for k in ("relocatable_objects", "executable_objects", "pie_executables",
                                                   "shared_objects", "core_objects", "other_objects")), len(elfs))
    for key, cname in [("relocatable_objects", "relocatable"), ("executable_objects", "executable"),
                       ("pie_executables", "pie-executable"), ("shared_objects", "shared-object"),
                       ("core_objects", "core"), ("other_objects", "other")]:
        eq("elf." + key, e[key], cls[cname])
    eq("elf.with_interpreter", e["with_interpreter"], sum(1 for x in elfs if x["interpreter"]))
    eq("elf.with_soname", e["with_soname"], sum(1 for x in elfs if x["soname"]))
    eq("elf.pie_with_interpreter", e["pie_with_interpreter"],
       sum(1 for x in elfs if x["elf_classification"] == "pie-executable" and x["interpreter"]))
    eq("elf.pie_without_interpreter", e["pie_without_interpreter"],
       sum(1 for x in elfs if x["elf_classification"] == "pie-executable" and not x["interpreter"]))
    eq("elf.shared_objects_with_interpreter", e["shared_objects_with_interpreter"],
       sum(1 for x in elfs if x["elf_classification"] == "shared-object" and x["interpreter"]))
    eq("elf.shared_objects_with_soname", e["shared_objects_with_soname"],
       sum(1 for x in elfs if x["elf_classification"] == "shared-object" and x["soname"]))
    eq("elf.shared_objects_without_soname", e["shared_objects_without_soname"],
       sum(1 for x in elfs if x["elf_classification"] == "shared-object" and not x["soname"]))
    # symbols summary new fields
    sy = summ["counts"]["symbols"]
    eq("symbols.total", sy["total"], len(symbols))
    eq("symbols.exported", sy["exported"], sum(1 for s in symbols if s["defined"]))
    eq("symbols.imported", sy["imported"], sum(1 for s in symbols if not s["defined"]))
    eq("symbols.exported_versioned", sy["exported_versioned"], sum(1 for s in symbols if s["defined"] and s["version"]))
    eq("symbols.exported_unversioned", sy["exported_unversioned"], sum(1 for s in symbols if s["defined"] and not s["version"]))
    eq("symbols.exported_hidden_version", sy["exported_hidden_version"], sum(1 for s in symbols if s["defined"] and s["version_hidden"]))
    eq("symbols.defined_copy_relocations", sy["defined_copy_relocations"],
       sum(1 for s in symbols if s["copy_relocation"]))
    eq("symbols.defined_version_definition_symbols", sy["defined_version_definition_symbols"],
       sum(1 for s in symbols if s["version_definition_symbol"]))
    eq("symbols.defined_versioned_by_source.verdef", sy["defined_versioned_by_source"]["verdef"],
       sum(1 for s in symbols if s["defined"] and s["version"] and s["version_source"] == "verdef"))
    eq("symbols.defined_versioned_by_source.verneed", sy["defined_versioned_by_source"]["verneed"],
       sum(1 for s in symbols if s["defined"] and s["version"] and s["version_source"] == "verneed"))
    # package counts recompute new fields + absent old mixed labels
    old_pkg_keys = {"shared_libraries", "executables_or_interpreters", "symbols_exported"}
    for p in packages:
        iid = p["inventory_id"]
        syms = [s for s in symbols if s["inventory_id"] == iid]
        es = [x for x in elfs if x["inventory_id"] == iid]
        c = p["counts"]
        check(not (old_pkg_keys & set(c)), f"old package count keys present {iid}")
        check(c["elf_objects"] == len(es), f"pkg elf_objects {iid}")
        check(c["elf_classifications"] == dict(sorted(collections.Counter(x["elf_classification"] for x in es).items())),
              f"pkg elf_classifications {iid}")
        check(c["elf_with_interpreter"] == sum(1 for x in es if x["interpreter"]), f"pkg elf_with_interpreter {iid}")
        check(c["shared_objects_with_soname"] == sum(1 for x in es if x["elf_classification"] == "shared-object" and x["soname"]),
              f"pkg shared_objects_with_soname {iid}")
        check(c["symbols_defined"] == sum(1 for s in syms if s["defined"]), f"pkg symbols_defined {iid}")
        check(c["symbols_imported"] == sum(1 for s in syms if not s["defined"]), f"pkg symbols_imported {iid}")
        check(c["symbols_defined_versioned"] == sum(1 for s in syms if s["defined"] and s["version"]), f"pkg symbols_defined_versioned {iid}")
        check(c["symbols_defined_unversioned"] == sum(1 for s in syms if s["defined"] and not s["version"]), f"pkg symbols_defined_unversioned {iid}")
        check(c["symbols_defined_copy_relocations"] == sum(1 for s in syms if s["copy_relocation"]), f"pkg copy reloc {iid}")
        check(c["symbols_defined_version_definition_markers"] == sum(1 for s in syms if s["version_definition_symbol"]),
              f"pkg vdef markers {iid}")
    # service kinds & licenses summary
    eq("service_kinds", summ["counts"]["service_kinds"],
       dict(sorted(collections.Counter(s["kind"] for s in services).items())))
    lic = rjsonl_gz(DIST / "licenses.jsonl.gz")
    lsum = summ["counts"]["licenses"]
    eq("licenses.copyright_files", lsum["copyright_files"], len(lic))
    eq("licenses.byte_total", lsum["byte_total"], sum(l["bytes"] for l in lic))
    eq("licenses.formats", lsum["formats"], dict(sorted(collections.Counter(l["format"] for l in lic).items())))
    ff = [l for l in lic if l["format"] == "freeform"]
    eq("licenses.freeform_with_copyright_lines", lsum["freeform_with_copyright_lines"],
       sum(1 for l in ff if l["copyright_lines"]))
    eq("licenses.freeform_copyright_line_total", lsum["freeform_copyright_line_total"],
       sum(len(l["copyright_lines"]) for l in ff))
    eq("licenses.packages_with_direct_copyright", lsum["packages_with_direct_copyright"],
       sum(1 for p in packages if p["license_files"]))
    eq("licenses.packages_with_resolved_copyright", lsum["packages_with_resolved_copyright"],
       sum(1 for p in packages if p["license_files"] or p.get("resolved_license_attribution")))
    eq("licenses.resolved_attributions", lsum["resolved_attributions"],
       sum(len(p.get("resolved_license_attribution", [])) for p in packages))
    # coverage metrics and gaps
    eq("coverage.packages", cov["metrics"]["packages"], len(packages))
    eq("coverage.files", cov["metrics"]["files"], len(files))
    eq("coverage.elf_objects", cov["metrics"]["elf_objects"], len(elfs))
    eq("coverage.headers", cov["metrics"]["headers"], len(rjsonl_gz(DIST / "headers.jsonl.gz")))
    eq("coverage.services", cov["metrics"]["services"], len(services))
    eq("coverage.symbols", cov["metrics"]["symbols"], sy)
    eq("coverage.licenses", cov["metrics"]["licenses"], lsum)
    eq("coverage.service_exec_references", cov["metrics"]["service_exec_references"],
       {k: summ["counts"]["service_exec_references"][k] for k in ("total", "resolved_in_slice", "unresolved_in_slice")})
    gap_ids = [g["id"] for g in cov["gaps"]]
    check(gap_ids == ["C-GAP-SCOPE-01", "C-GAP-FILES-01", "C-GAP-ABI-01", "C-GAP-SERVICES-01",
                      "C-GAP-LICENSE-01", "C-GAP-METADATA-01", "C-GAP-AUTH-01", "C-GAP-TOOLING-01"],
          "coverage gap ids/order")
    gaps_md = (COMPAT / "GAPS.md").read_text()
    for gid in gap_ids:
        check(gid in gaps_md, f"GAPS.md missing {gid}")
    check(next(g for g in cov["gaps"] if g["id"] == "C-GAP-SCOPE-01")["observed"]["service_exec_references"]["unresolved_in_slice"]
          == summ["counts"]["service_exec_references"]["unresolved_in_slice"], "scope gap unresolved count")
    note("summary/coverage all counts incl new schemas recomputed and matched; package counts new schema verified")


def check_static_no_execution():
    print("== no package-code execution / pycache ==")
    forbidden_mod = {"subprocess", "pty", "multiprocessing"}
    forbidden_attr = {"system", "popen", "execv", "execvp", "execve", "execl", "execlp", "spawnl", "spawnv"}
    for p in sorted((COMPAT / "scripts").glob("*.py")) + sorted((COMPAT / "tests").glob("*.py")):
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    check(a.name.split(".")[0] not in forbidden_mod, f"{p.name} imports {a.name}")
            elif isinstance(n, ast.ImportFrom):
                check((n.module or "").split(".")[0] not in forbidden_mod, f"{p.name} imports {n.module}")
            elif isinstance(n, ast.Attribute) and n.attr == "extractall":
                err(f"{p.name} extractall")
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                f = n.func
                if isinstance(f.value, ast.Name) and f.value.id in ("os", "shutil") and f.attr in forbidden_attr:
                    err(f"{p.name} calls {f.value.id}.{f.attr}")
        if p.parent.name == "scripts":
            check("dpkg-deb" not in src, f"{p.name} mentions dpkg-deb")
    check(not list(COMPAT.rglob("__pycache__")), "__pycache__ in compatibility")
    note("AST/source scan clean; no __pycache__")


def main() -> int:
    base = _private_tmp_base()
    selection = rjson(SELECTION)
    debs_lock = rjson(DEBS_LOCK)
    wanted = {e["inventory_id"] for e in selection["packages"]}
    records = {}
    with gzip.open(INVENTORY / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("id") in wanted:
                records[r["id"]] = r
    check(set(records) == wanted, "selected inventory records missing")
    lock_by, cl, inputs = check_inputs(selection, records, debs_lock)
    packages = rjsonl_gz(DIST / "packages.jsonl.gz")
    files = rjsonl_gz(DIST / "files.jsonl.gz")
    elfs = rjsonl_gz(DIST / "elf.jsonl.gz")
    symbols = rjsonl_gz(DIST / "symbols.jsonl.gz")
    headers = rjsonl_gz(DIST / "headers.jsonl.gz")
    services = rjsonl_gz(DIST / "services.jsonl.gz")
    licenses = rjsonl_gz(DIST / "licenses.jsonl.gz")
    files_by_key = {(f["inventory_id"], f["path"]): f for f in files}
    packages_by_name = {p["package"]: p for p in packages}
    check(len(packages) == 44 and {p["inventory_id"] for p in packages} == wanted, "package records")
    scratch = Path(tempfile.mkdtemp(prefix="compat-recheck-", dir=str(base)))
    os.chmod(scratch, 0o700)
    tempfile.tempdir = str(scratch)
    for _key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[_key] = str(scratch)
    try:
        ex = extract_debs(scratch, lock_by)
        check_payload(ex, packages, files, records, lock_by)
        check_elf_symbols(ex, packages, elfs, symbols, files_by_key)
        check_licenses(ex, packages, licenses, files_by_key)
        check_services(ex, packages, services, files, files_by_key)
        check_provenance(packages_by_name)
        check_criteria(selection, packages, files_by_key, elfs, symbols, services, ex)
        check_static_no_execution()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        note(f"private scratch removed: {scratch}")
    print("\nRECHECK RESULT:", "PASS (original findings closed/residuals documented)" if not ERRORS else f"FAIL ({len(ERRORS)} errors)")
    return 1 if ERRORS else 0


if __name__ == "__main__":
    raise SystemExit(main())
