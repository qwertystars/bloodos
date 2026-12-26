#!/usr/bin/env python3
"""Independent read-only verification of compatibility/ against regenerated inventory.

Uses host dpkg-deb only to statically extract/read .deb archives and readelf/nm only to
inspect extracted ELF files. It never executes any extracted package binary nor any
maintainer script. All extraction happens in a private temporary directory under
repo-local .bloodos/tmp (removed on exit), and no repository files other than logs written
by the caller are modified.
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
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()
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
NOTES: list[str] = []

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


def note(msg: str) -> None:
    NOTES.append(msg)
    print(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl_gz(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def run(cmd: list[str], input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, input=input_bytes, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"command failed ({r.returncode}): {' '.join(cmd)}: {r.stderr.decode(errors='replace')[:500]}")
    return r


def safe_name(iid: str) -> str:
    return iid.replace("|", "__").replace(":", "_")


def make_resolver(files_by_path: dict):
    """Resolve symlink chains across the union of selected payloads (merged-/usr aware)."""
    def resolve(path: str, depth: int = 0) -> str:
        if depth > 40:
            return path
        parts = [p for p in path.split("/") if p]
        cur: list[str] = []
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
            recs = files_by_path.get(cand)
            symlink = None
            if recs:
                nonlinks = [r for r in recs if r["type"] != "symlink"]
                if nonlinks:
                    cur.append(part)
                    continue
                symlink = recs[0]
            if symlink and symlink["type"] == "symlink":
                steps += 1
                if steps > 40:
                    return "/" + "/".join(cur + [part])
                target = symlink["link_target"]
                tparts = [p for p in target.split("/") if p]
                if target.startswith("/"):
                    cur = []
                parts = tparts + parts
            else:
                cur.append(part)
        return "/" + "/".join(cur)
    return resolve


def check(cond: bool, msg: str) -> None:
    if not cond:
        err(msg)


# ---------------------------------------------------------------------------
# 1. Locks, inputs, regenerated inventory, raw Packages metadata
# ---------------------------------------------------------------------------
def parse_deb822(text: str) -> list[dict[str, str]]:
    stanzas = []
    for block in text.strip("\n").split("\n\n"):
        fields: dict[str, str] = {}
        key = None
        for line in block.splitlines():
            if line[:1] in (" ", "\t"):
                if key is not None:
                    fields[key] += "\n" + line
            else:
                k, sep, v = line.partition(":")
                if not sep:
                    continue
                key = k.strip()
                fields[key] = v.strip()
        if fields:
            stanzas.append(fields)
    return stanzas


def check_locks(selection: dict, records: dict[str, dict], lock: dict) -> dict:
    print("== inputs, build locks, regenerated inventory, raw Packages metadata ==")
    cl = read_json(DIST / "build.lock.json")
    il = read_json(INVENTORY / "dist" / "build.lock.json")
    sources = read_json(INVENTORY / "sources.lock.json")

    # inventory build lock outputs match the current regenerated inventory files
    for key, ent in il["outputs"].items():
        p = INVENTORY / "dist" / ent["path"]
        check(p.is_file() and p.stat().st_size == ent["bytes"] and sha256_file(p) == ent["sha256"],
              f"regenerated inventory output mismatch: {ent['path']}")
    # all 48 raw primary files match sources.lock
    raw_bytes = 0
    for f in sources["files"]:
        p = INVENTORY / f["path"]
        if not p.is_file() or p.stat().st_size != f["bytes"] or sha256_file(p) != f["sha256"]:
            err(f"raw inventory input mismatch: {f['path']}")
        raw_bytes += f["bytes"]
    note(f"regenerated inventory: {len(il['outputs'])} outputs + {len(sources['files'])} raw inputs ({raw_bytes} bytes) hash-verified")

    # compatibility build lock outputs / no extra files
    expected_outputs = set(cl["outputs"])
    for rel, ent in cl["outputs"].items():
        p = DIST / rel
        if not p.is_file() or p.stat().st_size != ent["bytes"] or sha256_file(p) != ent["sha256"]:
            err(f"compatibility output mismatch: {rel}")
        if "records" in ent:
            n = sum(1 for _ in gzip.open(p, "rt", encoding="utf-8"))
            check(n == ent["records"], f"record count mismatch {rel}: {n} != {ent['records']}")
    actual_dist = {
        str(p.relative_to(DIST))
        for p in DIST.rglob("*")
        if p.is_file() and p.name != "build.lock.json"
    }
    if actual_dist != expected_outputs:
        err(f"dist file set differs from build.lock: extra={sorted(actual_dist - expected_outputs)} missing={sorted(expected_outputs - actual_dist)}")
    check(not cl.get("package_code_executed"), "build.lock claims package_code_executed true")
    check(cl["host_parser"]["subprocess_used"] is False and cl["host_parser"]["stdlib_only"] is True,
          "host_parser flags unexpected")
    note(f"compatibility outputs: {len(cl['outputs'])} files byte/hash/record verified; no extra dist files")

    # input hashes / target identity across inventory and compatibility
    input_checks = {
        "inventory_sources_lock_sha256": sha256_file(INVENTORY / "sources.lock.json"),
        "inventory_index_sha256": sha256_file(INVENTORY / "dist" / "inventory.jsonl.gz"),
        "selection_sha256": sha256_file(SELECTION),
        "debs_lock_sha256": sha256_file(DEBS_LOCK),
        "criteria_sha256": sha256_file(CRITERIA),
    }
    check(cl["inputs"] == input_checks, "build.lock inputs differ from actual current inputs")
    check(cl["target"] == il["target"] == lock["target"] == sources["target"],
          "target identity differs across compatibility/inventory locks")
    check(lock["inputs"]["inventory_sources_lock"]["sha256"] == input_checks["inventory_sources_lock_sha256"],
          "debs.lock sources lock hash mismatch")
    check(lock["inputs"]["inventory_index"]["sha256"] == input_checks["inventory_index_sha256"] and
          lock["inputs"]["inventory_index"]["bytes"] == (INVENTORY / "dist" / "inventory.jsonl.gz").stat().st_size,
          "debs.lock inventory index hash/size mismatch")
    check(lock["inputs"]["selection"]["sha256"] == input_checks["selection_sha256"],
          "debs.lock selection hash mismatch")
    check(selection["schema"] == 1 and selection["type"] == "compatibility_selection"
          and len(selection["packages"]) == 44, "selection schema/count unexpected")
    ids = [e["inventory_id"] for e in selection["packages"]]
    check(len(ids) == len(set(ids)) == 44, "selection ids not unique/44")
    check(lock["package_count"] == len(lock["packages"]) == 44, "debs.lock package count")
    check(lock["total_bytes"] == sum(e["inventory_size_bytes"] for e in lock["packages"]), "debs.lock total_bytes")

    # exact canonical record ties and actual .deb hashes
    lock_by = {e["inventory_id"]: e for e in lock["packages"]}
    check(set(lock_by) == set(ids), "debs.lock/selection package sets differ")
    check([e["inventory_id"] for e in lock["packages"]] == sorted(lock_by), "debs.lock entries not sorted by id")
    for iid in ids:
        rec = records[iid]
        ent = lock_by[iid]
        canon = sha256_bytes(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
        check(canon == ent["inventory_record_sha256"], f"canonical record hash mismatch {iid}")
        check(ent["package"] == rec["package"] and ent["version"] == rec["version"] and ent["architecture"] == rec["architecture"],
              f"lock identity mismatch {iid}")
        check(ent["source"] == rec.get("source"), f"lock source mismatch {iid}")
        check(ent["inventory_sha256"] == rec["sha256"] and ent["inventory_size_bytes"] == rec["size_bytes"]
              and ent["inventory_filename"] == rec["filename"], f"lock file identity mismatch {iid}")
        check(ent["categories"] == sorted(next(e["categories"] for e in selection["packages"] if e["inventory_id"] == iid)),
              f"lock categories mismatch {iid}")
        check(ent["url"] == lock["target"]["snapshot_url"].rstrip("/") + "/" + rec["filename"].lstrip("/"),
              f"snapshot URL mismatch {iid}")
        check(ent["deb_path"] == f"primary/debs/{Path(rec['filename']).name}", f"deb_path mismatch {iid}")
        deb = COMPAT / ent["deb_path"]
        check(deb.is_file() and deb.stat().st_size == ent["inventory_size_bytes"]
              and sha256_file(deb) == ent["inventory_sha256"] == ent["selected_origin"]["sha256"],
              f"actual deb hash/size mismatch {iid}")
        check(ent["selected_origin"] in rec["origins"], f"selected_origin not in record origins {iid}")
    note("44 selection records tie by canonical record hash, origin/source, pinned URL, and actual deb SHA-256/size")

    # independent raw Packages.xz scan (signed-index-derived metadata on disk)
    found: dict[str, list[tuple[dict, dict]]] = {}
    binary_indexes = 0
    for f in sources["files"]:
        if f["kind"] != "archive-binary-index":
            continue
        binary_indexes += 1
        data = lzma.open(INVENTORY / f["path"], "rt", encoding="utf-8").read()
        for fields in parse_deb822(data):
            iid = f"{fields.get('Package')}|{fields.get('Version')}|{fields.get('Architecture')}"
            if iid in lock_by:
                found.setdefault(iid, []).append((
                    {"suite": f["suite"], "component": f["component"], "filename": fields.get("Filename"),
                     "sha256": fields.get("SHA256"), "section": fields.get("Section")},
                    fields,
                ))
    check(set(found) == set(ids), f"selected ids missing from raw Packages.xz: {sorted(set(ids) - set(found))}")
    origin_counts = collections.Counter()
    for iid in ids:
        rec = records[iid]
        ent = lock_by[iid]
        raw_origins = sorted((o for o, _ in found[iid]), key=lambda o: (o["suite"], o["component"]))
        inv_origins = sorted(rec["origins"], key=lambda o: (o["suite"], o["component"]))
        lock_origins = sorted(ent["origins"], key=lambda o: (o["suite"], o["component"]))
        check(raw_origins == inv_origins == lock_origins, f"origin set differs from raw Packages metadata {iid}")
        check(ent["selected_origin"] in raw_origins, f"selected origin absent from raw metadata {iid}")
        origin_counts[len(raw_origins)] += 1
        for origin, fields in found[iid]:
            check(fields.get("SHA256") == ent["inventory_sha256"]
                  and int(fields.get("Size", "-1")) == ent["inventory_size_bytes"]
                  and fields.get("Filename") == ent["inventory_filename"],
                  f"raw Packages SHA256/Size/Filename mismatch {iid} {origin}")
        sel_fields = next(fields for origin, fields in found[iid] if origin == ent["selected_origin"])
        # raw Source field maps to inventory source name/version
        sf = sel_fields.get("Source", "")
        m = re.match(r"^([^ (]+)(?:\s*\(([^)]+)\))?$", sf.strip())
        src_name = m.group(1) if sf else sel_fields["Package"]
        src_ver = (m.group(2) if m else None) or sel_fields["Version"]
        check(ent["source"]["name"] == src_name and ent["source"]["version"] == src_ver
              and ent["source"]["explicit"] == (m is not None and m.group(2) is not None if sf else False),
              f"source attribution differs from raw Packages Source field {iid}")
        # all fields except Description first-line normalization must match
        for k, v in rec["fields"].items():
            rv = sel_fields.get(k)
            if rv is None:
                continue
            if k == "Description":
                check(v == rv.split("\n")[0], f"inventory Description not first-line normalized {iid}")
            else:
                check(v == rv, f"inventory field {k} differs from raw Packages for {iid}")
    note(f"raw Packages.xz scan: {binary_indexes} binary indexes, 44/44 selected records matched; "
         f"origin counts={dict(sorted(origin_counts.items()))}")

    # source tree hash check data for caller; return db metadata
    return {"lock_by": lock_by, "cl": cl, "il": il, "sources": sources}


# ---------------------------------------------------------------------------
# 2. Static extraction and payload/control verification
# ---------------------------------------------------------------------------
def extract_debs(scratch: Path, lock_by: dict) -> Path:
    ex = scratch / "extract"
    ex.mkdir(mode=0o700)
    for iid, ent in lock_by.items():
        dest = ex / safe_name(iid)
        dest.mkdir(mode=0o700)
        run(["dpkg-deb", "-x", str(COMPAT / ent["deb_path"]), str(dest)])
    return ex


def check_packages_and_files(ex: Path, packages: list[dict], files: list[dict], records: dict, lock_by: dict) -> None:
    print("== control metadata, payload files, conffiles ==")
    files_by: dict[str, dict[str, dict]] = collections.defaultdict(dict)
    for f in files:
        files_by[f["inventory_id"]][f["path"]] = f
    issues = 0
    root_dirs = 0
    for p in packages:
        iid = p["inventory_id"]
        ent = lock_by[iid]
        base = ex / safe_name(iid)
        rec = records[iid]

        # static control tar read in memory via dpkg-deb (no maintainer script execution)
        ctrl_bytes = run(["dpkg-deb", "--ctrl-tarfile", str(COMPAT / ent["deb_path"])]).stdout
        with tarfile.open(fileobj=io.BytesIO(ctrl_bytes), mode="r:*") as tf:
            names = sorted(m.name for m in tf.getmembers())
            control_raw = tf.extractfile("./control").read()
            conffiles_raw = tf.extractfile("./conffiles").read() if "./conffiles" in names else b""
        control_fields = parse_control_text(control_raw)
        conffiles = sorted({line.strip() for line in conffiles_raw.decode("utf-8").splitlines() if line.strip()})
        check(sha256_bytes(control_raw) == p["control_sha256"] and len(control_raw) == p["control_bytes"],
              f"control member hash/bytes mismatch {iid}")
        check(control_fields == p["control_fields"], f"control_fields mismatch {iid}")
        check(names == sorted(p["control_members"]), f"control_members mismatch {iid}: {names} vs {sorted(p['control_members'])}")
        check(conffiles == p["conffiles"], f"conffiles mismatch {iid}")
        check(p["control_fields"].get("Package") == p["package"]
              and p["control_fields"].get("Version") == p["version"]
              and p["control_fields"].get("Architecture") == p["architecture"], f"control identity mismatch {iid}")
        # control-vs-inventory differences must be exactly the recorded dict
        inv_fields = rec.get("fields", {})
        diffs = {
            k: {"deb_control": control_fields.get(k), "inventory_field": inv_fields.get(k)}
            for k in sorted(set(control_fields) & set(inv_fields))
            if control_fields.get(k) != inv_fields.get(k)
        }
        check(diffs == p["control_vs_inventory_field_differences"], f"control_vs_inventory diffs mismatch {iid}")

        # actual extracted payload vs files.jsonl
        actual_files: dict[str, dict] = {}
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
                if stat.S_ISLNK(st.st_mode):
                    typ = "symlink"
                elif stat.S_ISREG(st.st_mode):
                    typ = "regular"
                else:
                    typ = "special"
                actual_files[rp] = {"type": typ, "st": st, "ap": ap}
        # directory count excludes package root "." entry (dpkg-deb --contents adds one per package)
        check(p["counts"]["directories"] == dirs, f"directory count mismatch {iid}: {p['counts']['directories']} != {dirs}")
        root_dirs += 1
        check(len(actual_files) == p["counts"]["files"] == len(files_by[iid]),
              f"file count mismatch {iid}: actual={len(actual_files)} record={p['counts']['files']} stream={len(files_by[iid])}")
        check(set(actual_files) == set(files_by[iid]), f"payload path set mismatch {iid}")
        for rp, f in files_by[iid].items():
            af = actual_files.get(rp)
            if not af:
                issues += 1
                continue
            st = af["st"]
            if f["type"] == "hardlink":
                if af["type"] != "regular":
                    err(f"hardlink not regular in extraction {iid} {rp}")
                target = base / f["link_target"].lstrip("/")
                if not os.path.lexists(target):
                    err(f"hardlink target missing {iid} {rp} -> {f['link_target']}")
                else:
                    tst = os.lstat(target)
                    if (st.st_ino, st.st_dev) != (tst.st_ino, tst.st_dev):
                        err(f"hardlink inode mismatch {iid} {rp} -> {f['link_target']}")
            else:
                check(f["type"] == af["type"], f"file type mismatch {iid} {rp}: {f['type']} vs {af['type']}")
            mode = f"{st.st_mode & 0o7777:04o}"
            check(f["mode"] == mode, f"mode mismatch {iid} {rp}: {f['mode']} vs {mode}")
            check(f["is_conffile"] == (rp in conffiles), f"conffile flag mismatch {iid} {rp}")
            if af["type"] == "regular":
                data = af["ap"].read_bytes()
                if f["type"] == "regular":
                    if len(data) != f["size"] or sha256_bytes(data) != f["sha256"]:
                        err(f"regular file content mismatch {iid} {rp}")
                else:  # hardlink content equals its target
                    target_rec = files_by[iid].get(f["link_target"])
                    if target_rec and target_rec["type"] == "regular":
                        if len(data) != target_rec["size"] or sha256_bytes(data) != target_rec["sha256"]:
                            err(f"hardlink content mismatch target {iid} {rp}")
            elif af["type"] == "symlink":
                check(os.readlink(af["ap"]) == f["link_target"], f"symlink target mismatch {iid} {rp}")
    # cross-stream package/file counts
    for p in packages:
        iid = p["inventory_id"]
        check(p["counts"]["files"] == len(files_by[iid]), f"package files count mismatch {iid}")
    note(f"44 control records and {len(files)} payload entries verified against static extraction "
         f"(hashes/modes/symlinks/hardlinks/conffile flags; {root_dirs} root entries excluded from directory counts)")


def parse_control_text(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8")
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if not line:
            continue
        if line[:1] in (" ", "\t"):
            if key is None:
                raise ValueError("continuation without field")
            fields[key] += "\n" + line[1:]
        else:
            k, sep, v = line.partition(":")
            if not sep:
                raise ValueError(f"malformed control line: {line!r}")
            key = k.strip()
            fields[key] = v.strip()
    return fields


def check_headers(ex: Path, packages: list[dict], headers: list[dict], files_by_key: dict) -> None:
    print("== headers enumeration ==")
    h_by = {(h["inventory_id"], h["path"]): h for h in headers}
    actual = {}
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe_name(iid)
        for dp, dns, fns in os.walk(base):
            for fn in fns:
                ap = Path(dp) / fn
                rp = "/" + ap.relative_to(base).as_posix()
                if rp.startswith("/usr/include/") and rp.endswith(".h") and not os.path.islink(ap):
                    actual[(iid, rp)] = ap
    check(set(actual) == set(h_by), f"headers set mismatch: actual={len(actual)} records={len(h_by)}")
    for key, ap in actual.items():
        h = h_by[key]
        data = ap.read_bytes()
        check(len(data) == h["bytes"] and sha256_bytes(data) == h["sha256"], f"header content mismatch {key}")
        f = files_by_key.get(key)
        check(f is not None and f["type"] == "regular" and f["sha256"] == h["sha256"] and f["size"] == h["bytes"],
              f"header/file tie mismatch {key}")
    note(f"{len(actual)} public /usr/include/*.h headers match extracted payload bytes/hashes")


# ---------------------------------------------------------------------------
# 3. ELF metadata, loader paths, dynamic symbols via readelf + nm
# ---------------------------------------------------------------------------
def parse_readelf_output(out: str):
    meta = {}
    meta["elf_class"] = re.search(r"^\s*Class:\s+(\S+)", out, re.M).group(1)
    data_desc = re.search(r"^\s*Data:\s+(.*)$", out, re.M).group(1).strip()
    meta["endianness"] = "little" if "little endian" in data_desc else ("big" if "big endian" in data_desc else data_desc)
    header_type = re.search(r"^\s*Type:\s+(.*)$", out, re.M).group(1).strip()
    meta["elf_type"] = header_type.split()[0]
    meta["header_type"] = header_type
    mach = re.search(r"^\s*Machine:\s+(.*)$", out, re.M).group(1).strip()
    meta["machine"] = {
        "Advanced Micro Devices X86-64": "x86-64", "Intel 80386": "x86",
        "AArch64": "aarch64", "RISC-V": "riscv64",
    }.get(mach, mach)
    meta["entry_point"] = int(re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", out).group(1), 16)
    meta["section_count"] = int(re.search(r"Number of section headers:\s+(\d+)", out).group(1))
    mi = re.search(r"\[Requesting program interpreter: ([^\]]+)\]", out)
    meta["interpreter"] = mi.group(1) if mi else None
    meta["needed"] = re.findall(r"\(NEEDED\)\s+Shared library: \[(.*?)\]", out)

    def dynamic_one(tag: str):
        m = re.search(r"\(" + re.escape(tag) + r"\).*?\[(.*?)\]", out)
        return m.group(1) if m else None

    meta["soname"] = dynamic_one("SONAME")
    meta["rpath"] = dynamic_one("RPATH")
    meta["runpath"] = dynamic_one("RUNPATH")
    mf = re.search(r"\(FLAGS\)\s+(.*)$", out, re.M)
    meta["dynamic_flags"] = mf.group(1).split() if mf else []
    mf1 = re.search(r"\(FLAGS_1\)\s+Flags:\s*(.*)$", out, re.M)
    meta["dynamic_flags_1"] = mf1.group(1).split() if mf1 else []

    nonbase_verdef_names: set[str] = set()
    mvd = re.search(r"Version definition section.*?(?=\nVersion needs section|\nVersion symbols section|\nSymbol table|\Z)", out, re.S)
    if mvd:
        for line in mvd.group(0).splitlines():
            mn = re.search(r"Name:\s*(\S+)", line)
            if mn:
                prefix = line.split("Name:")[0]
                if "Flags: BASE" not in prefix and "Flags: none" in prefix or "Flags: WEAK" in prefix:
                    if " BASE" not in prefix:
                        nonbase_verdef_names.add(mn.group(1))
    verneed_map: dict[int, tuple[str | None, str]] = {}
    mvn = re.search(r"Version needs section.*?(?=\nVersion symbols section|\nSymbol table|\Z)", out, re.S)
    if mvn:
        cur_file = None
        for line in mvn.group(0).splitlines():
            mf = re.search(r"File:\s*(\S+)", line)
            if mf:
                cur_file = mf.group(1)
            mn = re.search(r"Name:\s*(\S+)\s+Flags:\s*\S+\s+Version:\s*(\d+)", line)
            if mn:
                verneed_map[int(mn.group(2))] = (cur_file, mn.group(1))

    symbols = []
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
        _idx, _value, size, typ, bind, vis, ndx, rest = ms.groups()
        rest = (rest or "").strip()
        if bind == "LOCAL" or not rest:
            continue
        defined = ndx != "UND"
        size = int(size)
        m_suf = re.match(r"^(.*?)(?:\s+\((\d+)\))?$", rest)
        core = m_suf.group(1)
        vidx = int(m_suf.group(2)) if m_suf.group(2) else None
        version = None
        hidden = False
        vdefsym = False
        vfile = None
        if "@@" in core:
            name, version = core.split("@@", 1)
            hidden = False
        elif "@" in core:
            name, version = core.split("@", 1)
            hidden = vidx is None  # single @ from a version definition = non-default
        else:
            name = core
            if defined and ndx == "ABS" and size == 0 and typ == "OBJECT" and name in nonbase_verdef_names:
                vdefsym = True
        if version is not None and vidx is not None:
            f, vn = verneed_map.get(vidx, (None, None))
            vfile = f
            if vn is not None and vn != version:
                raise RuntimeError(f"verneed mapping mismatch for {name}: {version} != {vn}")
        symbols.append({
            "name": name, "version": version, "version_hidden": hidden,
            "version_file": vfile, "version_definition_symbol": vdefsym,
            "binding": bind, "type": typ, "visibility": vis,
            "defined": defined, "size": size,
        })
    return meta, symbols


def check_elves(ex: Path, elfs: list[dict], symbols: list[dict], files_by_key: dict, packages: list[dict]) -> dict:
    print("== ELF metadata, readelf symbol cross-check, loader paths, nm samples ==")
    sym_by = collections.defaultdict(list)
    for s in symbols:
        sym_by[(s["inventory_id"], s["path"])].append(s)

    actual_elf = set()
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe_name(iid)
        for dp, dns, fns in os.walk(base):
            for fn in fns:
                ap = Path(dp) / fn
                if os.path.islink(ap) or not ap.is_file():
                    continue
                rp = "/" + ap.relative_to(base).as_posix()
                with ap.open("rb") as fh:
                    magic = fh.read(4)
                if magic == b"\x7fELF":
                    actual_elf.add((iid, rp))
    elf_keys = {(e["inventory_id"], e["path"]) for e in elfs}
    # hardlinks in rust-coreutils repeat the multicall ELF bytes; they are recorded as hardlinks, not ELF records
    hardlink_elfs = {
        (f["inventory_id"], f["path"])
        for f in files_by_key.values()
        if f["type"] == "hardlink" and Path(f["link_target"]).name == "coreutils"
    }
    check(elf_keys <= actual_elf, "some ELF records have no ELF payload")
    check(actual_elf - elf_keys <= hardlink_elfs, f"unrecorded ELF magic files: {sorted((actual_elf - elf_keys) - hardlink_elfs)[:5]}")

    meta_mismatches = []
    missing_flags = collections.Counter()
    missing_flag_examples = {}
    sym_other_diffs = []
    copy_reloc_diffs = []
    copy_reloc_elfs = set()
    copy_reloc_packages = collections.Counter()
    symbol_totals = {"readelf": 0, "custom": 0}
    sym_count_mismatch = []

    for e in elfs:
        iid, path = e["inventory_id"], e["path"]
        p = ex / safe_name(iid) / path.lstrip("/")
        r = run(["readelf", "-h", "-l", "-d", "-V", "--dyn-syms", "-W", str(p)])
        meta, rsyms = parse_readelf_output(r.stdout.decode("utf-8", errors="replace"))
        for k in ("elf_class", "endianness", "elf_type", "machine", "entry_point",
                  "section_count", "interpreter", "needed", "soname", "rpath", "runpath"):
            if meta[k] != e.get(k):
                meta_mismatches.append((iid, path, k, e.get(k), meta[k]))
        cd, rd = set(e.get("dynamic_flags", [])), set(meta["dynamic_flags"])
        cd1, rd1 = set(e.get("dynamic_flags_1", [])), set(meta["dynamic_flags_1"])
        for flag in sorted(rd - cd):
            missing_flags["FLAGS:" + flag] += 1
            missing_flag_examples.setdefault("FLAGS:" + flag, (iid, path))
        for flag in sorted(rd1 - cd1):
            missing_flags["FLAGS_1:" + flag] += 1
            missing_flag_examples.setdefault("FLAGS_1:" + flag, (iid, path))
        for flag in sorted(cd - rd):
            meta_mismatches.append((iid, path, "extra dynamic flag", flag, None))
        for flag in sorted(cd1 - rd1):
            meta_mismatches.append((iid, path, "extra dynamic flags_1", flag, None))

        def key(s):
            return (
                s["name"], s["version"], bool(s["version_hidden"]), s["version_file"],
                bool(s["version_definition_symbol"]), s["binding"], s["type"],
                s["visibility"], bool(s["defined"]), s["size"],
            )

        cs = collections.Counter(key(s) for s in sym_by[(iid, path)])
        rs = collections.Counter(key(s) for s in rsyms)
        symbol_totals["custom"] += sum(cs.values())
        symbol_totals["readelf"] += sum(rs.values())
        if e["symbol_count"] != sum(cs.values()):
            sym_count_mismatch.append((iid, path, e["symbol_count"], sum(cs.values())))
        if cs != rs:
            only_c = list((cs - rs).elements())
            only_r = list((rs - cs).elements())
            matched_r = set()
            for t in only_c:
                cand = [
                    u for u in only_r
                    if id(u) not in matched_r and u[0] == t[0] and u[8] == t[8] and u[9] == t[9]
                    and u[5:8] == t[5:8] and u[4] == t[4]
                    and t[1] is None and u[1] is not None and t[2] is False and u[2] is False
                    and t[3] is None and u[3] is not None
                ]
                if cand:
                    matched_r.add(id(cand[0]))
                    copy_reloc_diffs.append((iid, path, t, cand[0]))
                    copy_reloc_elfs.add((iid, path))
                    copy_reloc_packages[e["package"]] += 1
                else:
                    sym_other_diffs.append(("only_record", iid, path, t))
            for u in only_r:
                if id(u) not in matched_r:
                    sym_other_diffs.append(("only_readelf", iid, path, u))

    check(not meta_mismatches, f"ELF metadata mismatches vs readelf: {meta_mismatches[:3]}")
    check(not sym_count_mismatch, f"symbol_count mismatches: {sym_count_mismatch[:3]}")
    check(not sym_other_diffs, f"unexpected symbol mismatches outside defined-copy-relocation class: {sym_other_diffs[:3]}")
    check(symbol_totals["custom"] == symbol_totals["readelf"] == len(symbols), "symbol total mismatch vs readelf")
    note(f"readelf checked all {len(elfs)} ELFs; metadata fields match: class/type/machine/entry/sections/interpreter/needed/soname/rpath/runpath")
    note(f"dynamic symbols: {symbol_totals['readelf']} non-local readelf symbols vs {symbol_totals['custom']} records; all fields match except {len(copy_reloc_diffs)} defined VERNEED copy-relocation symbols in {len(copy_reloc_elfs)} ELFs/{len(copy_reloc_packages)} packages")
    note(f"FINDING dynamic_flags_1 omissions vs readelf: {dict(missing_flags)} examples={missing_flag_examples}")
    if copy_reloc_diffs:
        ex0 = copy_reloc_diffs[0]
        note(f"FINDING defined copy-reloc symbols lose VERNEED version/file: e.g. {ex0[0]} {ex0[1]} custom={ex0[2][:4]} readelf={ex0[3][:4]}")

    # independently recompute ELF classification used by summary labels
    pie = 0
    shared = 0
    pie_no_interp = []
    shared_with_interp = []
    for e in elfs:
        p = ex / safe_name(e["inventory_id"]) / e["path"].lstrip("/")
        r = run(["readelf", "-hW", "-dW", str(p)])
        out = r.stdout.decode("utf-8", errors="replace")
        type_line = re.search(r"^\s*Type:\s+(.*)$", out, re.M).group(1).strip()
        flags_line = re.search(r"\(FLAGS_1\)\s+Flags:\s*(.*)$", out, re.M)
        flags = flags_line.group(1).split() if flags_line else []
        if "PIE" in flags:
            pie += 1
            if not e["interpreter"]:
                pie_no_interp.append((e["inventory_id"], e["path"]))
        elif type_line.startswith("DYN") and "Shared object" in type_line:
            shared += 1
            if e["interpreter"]:
                shared_with_interp.append((e["inventory_id"], e["path"]))
    note(f"readelf PIE/shared classification: PIE(DF_1_PIE)={pie}, shared-object DYN={shared}; "
         f"PIE without PT_INTERP={pie_no_interp}; shared object with PT_INTERP={shared_with_interp}")

    # loader path resolution using actual symlinks across extracted payloads
    by_path = {}
    for f in files_by_key.values():
        by_path.setdefault(f["path"], []).append(f)
    resolve = make_resolver(by_path)

    expected_loader = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    for path in ("/lib64/ld-linux-x86-64.so.2", "/usr/lib64/ld-linux-x86-64.so.2"):
        check(resolve(path) == expected_loader, f"loader path resolution failed: {path} -> {resolve(path)}")
        check(resolve(path) in by_path, f"loader target missing: {resolve(path)}")
    check(resolve("/sbin/init") == "/usr/lib/systemd/systemd", f"/sbin/init resolution: {resolve('/sbin/init')}")
    check(resolve("/bin/sh") == "/usr/bin/dash", f"/bin/sh resolution: {resolve('/bin/sh')}")
    check(resolve("/lib/x86_64-linux-gnu/libc.so.6") == expected_loader.replace("ld-linux-x86-64.so.2", "libc.so.6"),
          "/lib/x86_64-linux-gnu/libc.so.6 resolution")
    interps = {e["interpreter"] for e in elfs if e["interpreter"]}
    check(interps == {"/lib64/ld-linux-x86-64.so.2"}, f"unexpected interpreter set {interps}")
    for interp in interps:
        check(resolve(interp) == expected_loader, f"interpreter does not resolve: {interp}")
    dash = next(e for e in elfs if e["inventory_id"].startswith("dash|") and e["path"] == "/usr/bin/dash")
    check(dash["interpreter"] == "/lib64/ld-linux-x86-64.so.2", "dash interpreter mismatch")
    note(f"loader resolution: /lib64/ld-linux-x86-64.so.2 -> {resolve('/lib64/ld-linux-x86-64.so.2')}; "
         "all 291 ELF PT_INTERP references use /lib64/ld-linux-x86-64.so.2; /sbin/init -> /usr/lib/systemd/systemd")

    # representative symbol evidence via readelf + nm
    samples = [
        ("libc6", "/usr/lib/x86_64-linux-gnu/libc.so.6", "__libc_start_main", "GLIBC_2.34", "FUNC"),
        ("libc6", "/usr/lib/x86_64-linux-gnu/libc.so.6", "printf", "GLIBC_2.2.5", "FUNC"),
        ("libc6", "/usr/lib/x86_64-linux-gnu/libc.so.6", "memcpy", "GLIBC_2.14", "IFUNC"),
        ("libssl3t64", "/usr/lib/x86_64-linux-gnu/libssl.so.3", "SSL_connect", "OPENSSL_3.0.0", "FUNC"),
        ("libstdc++6", "/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.35", "_ZSt4cout", "GLIBCXX_3.4", "OBJECT"),
        ("zlib1g", "/usr/lib/x86_64-linux-gnu/libz.so.1.3.1", "deflate", None, "FUNC"),
        ("libsystemd0", "/usr/lib/x86_64-linux-gnu/libsystemd.so.0.42.0", "sd_notify", "LIBSYSTEMD_209", "FUNC"),
        ("libdbus-1-3", "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3.38.3", "dbus_bus_get", "LIBDBUS_1_3", "FUNC"),
        ("libcrypt1", "/usr/lib/x86_64-linux-gnu/libcrypt.so.1.1.0", "crypt", "XCRYPT_2.0", "FUNC"),
        ("libselinux1", "/usr/lib/x86_64-linux-gnu/libselinux.so.1", "selinux_check_access", "LIBSELINUX_1.0", "FUNC"),
        ("libudev1", "/usr/lib/x86_64-linux-gnu/libudev.so.1.7.12", "udev_new", "LIBUDEV_183", "FUNC"),
    ]
    for pkg, path, name, version, typ in samples:
        iid_prefix = pkg + "|"
        recs = [s for s in symbols if s["inventory_id"].startswith(iid_prefix) and s["path"] == path
                and s["name"] == name and s["version"] == version and s["defined"]]
        check(len(recs) == 1 and recs[0]["type"] == typ and recs[0]["binding"] == "GLOBAL"
              and not recs[0]["version_hidden"] and recs[0]["visibility"] == "DEFAULT",
              f"representative symbol record check failed: {pkg} {name} {version}")
    libc_path = ex / safe_name("libc6|2.43-2ubuntu2.9|amd64") / "usr/lib/x86_64-linux-gnu/libc.so.6"
    nm_out = run(["nm", "-D", "--defined-only", str(libc_path)]).stdout.decode()
    for sym in ("__libc_start_main@@GLIBC_2.34", "printf@@GLIBC_2.2.5", "memcpy@@GLIBC_2.14"):
        check(sym in nm_out, f"nm did not report {sym} in libc.so.6")
    re_out = run(["readelf", "--dyn-syms", "-W", str(libc_path)]).stdout.decode()
    for sym in ("__libc_start_main@@GLIBC_2.34", "printf@@GLIBC_2.2.5", "memcpy@@GLIBC_2.14"):
        check(sym in re_out, f"readelf did not report {sym} in libc.so.6")
    note("representative readelf/nm symbol checks passed for libc, libssl, libstdc++, zlib, libsystemd, libdbus, libcrypt, libselinux, libudev")
    exact_symbols = {"__libc_start_main@@GLIBC_2.34", "printf@@GLIBC_2.2.5", "memcpy@@GLIBC_2.14"}
    nm_lines = [ln.strip() for ln in nm_out.splitlines() if ln.split() and ln.split()[-1] in exact_symbols]
    re_lines = [ln.strip() for ln in re_out.splitlines() if ln.split() and ln.split()[-1] in exact_symbols]
    note("sample nm -D libc.so.6 lines: " + " | ".join(nm_lines))
    note("sample readelf --dyn-syms libc.so.6 lines: " + " | ".join(re_lines))
    dash_path = ex / safe_name("dash|0.5.12-12ubuntu3|amd64") / "usr/bin/dash"
    dash_l = run(["readelf", "-lW", str(dash_path)]).stdout.decode()
    dash_d = run(["readelf", "-dW", str(dash_path)]).stdout.decode()
    interp_line = next((ln.strip() for ln in dash_l.splitlines() if "Requesting program interpreter" in ln), "")
    needed_line = next((ln.strip() for ln in dash_d.splitlines() if "(NEEDED)" in ln), "")
    note(f"sample dash loader: {interp_line} | {needed_line} | /lib64/ld-linux-x86-64.so.2 -> {resolve('/lib64/ld-linux-x86-64.so.2')}")
    return {"pie": pie, "shared": shared, "pie_no_interp": pie_no_interp,
            "shared_with_interp": shared_with_interp}


# ---------------------------------------------------------------------------
# 4. License attribution
# ---------------------------------------------------------------------------
def indep_license_parse(raw: bytes) -> dict:
    text = raw.decode("utf-8", "replace")
    lines = text.splitlines()
    dep5 = any(line.strip().startswith("Format:") for line in lines[:8])
    exprs = set()
    copy_lines = set()
    if dep5:
        paragraphs = []
        cur = []
        for line in lines:
            if line.strip() == "":
                if cur:
                    paragraphs.append(cur)
                    cur = []
            else:
                cur.append(line)
        if cur:
            paragraphs.append(cur)
        for para in paragraphs:
            fields = {}
            key = None
            for line in para:
                if line[:1] in (" ", "\t") and key:
                    fields[key] += "\n" + line[1:]
                elif ":" in line:
                    k, v = line.split(":", 1)
                    key = k.strip()
                    fields[key] = v.strip()
            if "License" in fields:
                first = fields["License"].splitlines()[0].strip() if fields["License"] else ""
                if first and first not in ("TIME", "NONE"):
                    exprs.add(first)
            if "Copyright" in fields:
                val = " ".join(part.strip() for part in fields["Copyright"].splitlines() if part.strip())
                if val:
                    copy_lines.add(val)
    else:
        for line in lines:
            m = re.match(r"\s*License\s*:\s*(.+)$", line, re.I)
            if m and m.group(1).strip():
                exprs.add(m.group(1).strip())
    return {"format": "dep5" if dep5 else "freeform",
            "license_expressions": sorted(exprs), "copyright_lines": sorted(copy_lines)}


def check_licenses(ex: Path, packages: list[dict], licenses: list[dict], files_by_key: dict) -> None:
    print("== license attribution ==")
    lic_by = {(l["inventory_id"], l["path"]): l for l in licenses}
    actual = []
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe_name(iid)
        for dp, dns, fns in os.walk(base):
            for fn in fns:
                ap = Path(dp) / fn
                rp = "/" + ap.relative_to(base).as_posix()
                if re.fullmatch(r"/usr/share/doc/[^/]+/copyright", rp):
                    actual.append((iid, rp, ap))
    check(len(actual) == len(licenses) == 42, f"copyright file count mismatch actual={len(actual)} records={len(licenses)}")
    check({(i, rp) for i, rp, _ in actual} == set(lic_by), "copyright file path set mismatch")
    for iid, rp, ap in actual:
        rec = lic_by[(iid, rp)]
        data = ap.read_bytes()
        check(len(data) == rec["bytes"] and sha256_bytes(data) == rec["sha256"], f"copyright hash mismatch {iid} {rp}")
        stored = DIST / rec["stored_path"]
        check(stored.is_file() and stored.read_bytes() == data, f"stored copyright differs {rec['stored_path']}")
        parsed = indep_license_parse(data)
        check(parsed["format"] == rec["format"], f"license format mismatch {iid} {rp}")
        check(parsed["license_expressions"] == rec["license_expressions"], f"license expressions mismatch {iid} {rp}")
        check(parsed["copyright_lines"] == rec["copyright_lines"], f"DEP5 copyright_lines mismatch {iid} {rp}")

    # doc-dir symlinks and resolved cross-package attribution
    doc_links = []
    for p in packages:
        iid = p["inventory_id"]
        base = ex / safe_name(iid)
        for dp, dns, fns in os.walk(base):
            for n in dns + fns:
                ap = Path(dp) / n
                if os.path.islink(ap):
                    rp = "/" + ap.relative_to(base).as_posix()
                    if rp.startswith("/usr/share/doc/"):
                        doc_links.append((iid, rp, os.readlink(ap)))
    resolved = {}
    for p in packages:
        iid = p["inventory_id"]
        for rec in p.get("resolved_license_attribution", []):
            resolved[(iid, rec["doc_path"])] = rec
    expected_resolved = {}
    for iid, rp, target in doc_links:
        if rp.count("/") == 4:  # /usr/share/doc/<pkg>
            cand = os.path.normpath(os.path.join(os.path.dirname(rp), target)) + "/copyright"
            # resolution uses actual file target package; locate by copyright path in selected copyright records
            matches = [(ii, lic) for (ii, path), lic in lic_by.items() if path == cand]
            if matches:
                ii, lic = matches[0]
                expected_resolved[(iid, rp)] = (cand, ii, lic["sha256"])
        elif rp.count("/") == 5 and rp.endswith("/copyright"):
            cand = os.path.normpath(os.path.join(os.path.dirname(rp), target))
            matches = [(ii, lic) for (ii, path), lic in lic_by.items() if path == cand]
            if matches:
                ii, lic = matches[0]
                expected_resolved[(iid, rp)] = (cand, ii, lic["sha256"])
    check(set(expected_resolved) == set(resolved), f"resolved attribution entries mismatch expected={sorted(expected_resolved)} actual={sorted(resolved)}")
    for key, (cand, ii, sha) in expected_resolved.items():
        r = resolved[key]
        check(r["copyright_path"] == cand and r["source_inventory_id"] == ii and r["sha256"] == sha,
              f"resolved attribution content mismatch {key}")
    check(all(p["license_files"] or p.get("resolved_license_attribution") for p in packages),
          "some selected package has no direct or resolved copyright attribution")
    # common-licenses referenced by copyrights are shipped
    common = {f["path"] for f in files_by_key.values() if f["path"].startswith("/usr/share/common-licenses/")}
    refs = set()
    for l in licenses:
        txt = (DIST / l["stored_path"]).read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"/usr/share/common-licenses/[A-Za-z0-9._+-]+", txt):
            refs.add(m.group(0).rstrip(".,;:)]"))
    check(refs <= common, f"unresolved common-license references: {sorted(refs - common)}")
    freeform = [l for l in licenses if l["format"] == "freeform"]
    freeform_empty_copyright = sum(1 for l in freeform if not l["copyright_lines"])
    note(f"licenses: {len(actual)} copyright payload files/stored copies hash-verified; "
         f"{len(doc_links)} doc symlinks checked; {len(resolved)} cross-package attributions resolved; "
         f"all {len(packages)} packages attributed; {len(refs)} common-license references present")
    note(f"FINDING freeform copyright_lines empty for {freeform_empty_copyright}/{len(freeform)} freeform copyright files "
         f"(text has notices, e.g. xserver-common/xwayland)")


# ---------------------------------------------------------------------------
# 5. Services and config attribution
# ---------------------------------------------------------------------------
def check_services(ex: Path, packages: list[dict], services: list[dict], files_by_key: dict) -> None:
    print("== services/config attribution and static content checks ==")
    svc_by = {}
    for s in services:
        key = (s["inventory_id"], s["path"], s["kind"])
        check(key not in svc_by, f"duplicate service record {key}")
        svc_by[key] = s
        f = files_by_key.get((s["inventory_id"], s["path"]))
        check(f is not None, f"service refers to missing file {key}")
        if f and f["type"] == "regular":
            check(s["sha256"] == f["sha256"] and s["bytes"] == f["size"], f"service hash/size mismatch {key}")
        elif f:
            check(s["sha256"] is None and s["bytes"] == 0, f"nonregular service has bytes/hash {key}")
            if f["type"] == "symlink":
                check(s.get("link_target") == f["link_target"], f"service link target mismatch {key}")
    # verify representative fields directly from extracted raw bytes
    def raw_file(iid, path):
        return (ex / safe_name(iid) / path.lstrip("/")).read_text(encoding="utf-8", errors="replace")

    def get(iid, path, kind):
        return svc_by[(iid, path, kind)]

    dbus_socket = raw_file("dbus-system-bus-common|1.16.2-2ubuntu4.1|all", "/usr/lib/systemd/system/dbus.socket")
    check("ListenStream=/run/dbus/system_bus_socket" in dbus_socket, "dbus.socket raw content check")
    ds_rec = get("dbus-system-bus-common|1.16.2-2ubuntu4.1|all", "/usr/lib/systemd/system/dbus.socket", "systemd-unit")
    check(ds_rec["sections"]["Socket"]["ListenStream"] == ["/run/dbus/system_bus_socket"], "dbus.socket parsed field")
    gdm_raw = raw_file("gdm3|50.3-0ubuntu0.2|amd64", "/usr/lib/systemd/system/gdm.service")
    for token in ("Alias=display-manager.service", "ExecStart=/usr/sbin/gdm3", "BusName=org.gnome.DisplayManager"):
        check(token in gdm_raw, f"gdm.service raw token missing: {token}")
    gdm = get("gdm3|50.3-0ubuntu0.2|amd64", "/usr/lib/systemd/system/gdm.service", "systemd-unit")
    check("display-manager.service" in gdm["alias"] and gdm["exec_start"] == ["/usr/sbin/gdm3"]
          and gdm["bus_name"] == "org.gnome.DisplayManager", "gdm.service parsed fields")
    portal_raw = raw_file("xdg-desktop-portal-gnome|50.0-0ubuntu1|amd64", "/usr/share/xdg-desktop-portal/portals/gnome.portal")
    check("ScreenCast" in portal_raw, "gnome.portal raw ScreenCast missing")
    portal = get("xdg-desktop-portal-gnome|50.0-0ubuntu1|amd64", "/usr/share/xdg-desktop-portal/portals/gnome.portal", "xdg-portal")
    check("org.freedesktop.impl.portal.ScreenCast" in portal["interfaces"], "gnome.portal parsed ScreenCast missing")
    # payload census and omissions for each documented service family
    in_svc = {(s["inventory_id"], s["path"]) for s in services}
    fam = {
        "systemd-unit regular": [f for f in files_by_key.values() if f["type"] == "regular" and any(
            f["path"].startswith(b) and "/" not in f["path"][len(b):]
            and f["path"].endswith((".service", ".socket", ".target", ".timer", ".path", ".mount", ".automount", ".slice", ".scope", ".device", ".swap"))
            for b in ("/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/systemd/system/",
                      "/usr/lib/systemd/user/", "/etc/systemd/user/"))],
        "systemd unit alias/mask symlinks": [f for f in files_by_key.values() if f["type"] == "symlink" and any(
            f["path"].startswith(b) and "/" not in f["path"][len(b):]
            and f["path"].endswith((".service", ".socket", ".target", ".timer", ".path", ".mount", ".automount", ".slice", ".scope", ".device", ".swap"))
            for b in ("/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/systemd/system/",
                      "/usr/lib/systemd/user/", "/etc/systemd/user/"))],
        "polkit rules.d": [f for f in files_by_key.values() if f["path"].startswith("/usr/share/polkit-1/rules.d/")],
        "dbus main config": [f for f in files_by_key.values() if f["path"] in ("/usr/share/dbus-1/system.conf", "/usr/share/dbus-1/session.conf")],
        "gschema overrides": [f for f in files_by_key.values() if f["path"].startswith("/usr/share/glib-2.0/schemas/") and f["path"].endswith(".gschema.override")],
        "config-fragment symlinks": [f for f in files_by_key.values() if f["type"] == "symlink" and re.match(r"^/(usr/lib|etc)/(modules-load|sysctl|tmpfiles|sysusers|binfmt)\.d/", f["path"])],
    }
    counts = {
        "systemd-unit": sum(1 for s in services if s["kind"] == "systemd-unit"),
        "systemd-drop-in": sum(1 for s in services if s["kind"] == "systemd-drop-in"),
        "systemd-enablement-link": sum(1 for s in services if s["kind"] == "systemd-enablement-link"),
        "dbus-service": sum(1 for s in services if s["kind"] == "dbus-service"),
        "dbus-service-link": sum(1 for s in services if s["kind"] == "dbus-service-link"),
        "dbus-policy": sum(1 for s in services if s["kind"] == "dbus-policy"),
        "dbus-interface": sum(1 for s in services if s["kind"] == "dbus-interface"),
        "desktop-entry": sum(1 for s in services if s["kind"] == "desktop-entry"),
        "gnome-session": sum(1 for s in services if s["kind"] == "gnome-session"),
        "xdg-portal": sum(1 for s in services if s["kind"] == "xdg-portal"),
        "sysv-init-script": sum(1 for s in services if s["kind"] == "sysv-init-script"),
        "udev-rules": sum(1 for s in services if s["kind"] == "udev-rules"),
        "udev-hwdb": sum(1 for s in services if s["kind"] == "udev-hwdb"),
        "config-fragment": sum(1 for s in services if s["kind"] == "config-fragment"),
        "polkit-policy": sum(1 for s in services if s["kind"] == "polkit-policy"),
        "gsettings-schema": sum(1 for s in services if s["kind"] == "gsettings-schema"),
    }
    check(counts["systemd-unit"] == 268 and len(fam["systemd-unit regular"]) == 268,
          f"systemd-unit regular census mismatch {counts['systemd-unit']} vs {len(fam['systemd-unit regular'])}")
    check(counts["systemd-enablement-link"] == 67 and counts["systemd-drop-in"] == 14, "systemd link/drop-in counts unexpected")
    check(counts["dbus-policy"] == 9 and len(fam["dbus main config"]) == 2, "dbus config census unexpected")
    check(counts["polkit-policy"] == 12 and len(fam["polkit rules.d"]) == 5, "polkit census unexpected")
    check(counts["gsettings-schema"] == 9 and len(fam["gschema overrides"]) == 3, "gsettings census unexpected")
    check(len(fam["systemd unit alias/mask symlinks"]) == 14, "unit alias symlink census unexpected")
    # udev continuation overcount
    affected = 0
    record_total = logical_total = 0
    examples = []
    for s in services:
        if s["kind"] != "udev-rules":
            continue
        txt = raw_file(s["inventory_id"], s["path"])
        logical = 0
        cont = False
        for line in txt.splitlines():
            st = line.strip()
            if cont:
                cont = st.endswith("\\")
                continue
            if not st or st.startswith("#"):
                continue
            logical += 1
            cont = st.endswith("\\")
        record_total += s["rule_count"]
        logical_total += logical
        if logical != s["rule_count"]:
            affected += 1
            if len(examples) < 3:
                examples.append((s["path"], s["rule_count"], logical))
    note(f"services: {len(services)} records verified; kinds={dict(sorted(counts.items()))}")
    note(f"FINDING udev rule_count overcounts logical rules in {affected}/50 files: recorded sum={record_total}, logical={logical_total}; examples={examples}")
    note("FINDING service omissions from selected payloads: "
         f"systemd direct alias/mask symlinks={len(fam['systemd unit alias/mask symlinks'])} "
         f"(e.g. gdm3.service -> gdm.service, default.target); "
         f"polkit rules.d={len(fam['polkit rules.d'])} (e.g. gdm3 20-gdm.rules); "
         f"dbus main configs={len(fam['dbus main config'])} (both contain <policy> blocks); "
         f"gschema overrides={len(fam['gschema overrides'])}; config-fragment symlinks={len(fam['config-fragment symlinks'])}")


# ---------------------------------------------------------------------------
# 6. Behavior criteria and summary/coverage consistency
# ---------------------------------------------------------------------------
def check_criteria(selection: dict, packages: list[dict], files_by_key: dict, elfs: list[dict],
                   symbols: list[dict], services: list[dict], ex: Path) -> None:
    print("== behavioral criteria references and static preconditions ==")
    crit_src = read_json(CRITERIA)
    crit_dist = read_json(DIST / "behavior_criteria.json")
    check(crit_src == crit_dist, "dist/behavior_criteria.json is not semantically equal to criteria/behavior.json")
    check(crit_dist["executed"] is False, "behavior criteria executed flag must be false")
    cov = read_json(DIST / "coverage.json")
    check(cov["metrics"]["behavioral_tests_executed"] is False and cov["metrics"]["abi_verdicts_computed"] is False
          and cov["metrics"]["transitive_dependency_closure"] is False, "coverage claims uncomputed behavior/ABI/closure")
    package_ids = {p["inventory_id"] for p in packages}
    package_names = {p["package"] for p in packages}
    elf_keys = {(e["inventory_id"], e["path"]) for e in elfs}
    sym_keys = {(s["inventory_id"], s["path"], s["name"], s["version"]) for s in symbols if s["defined"]}
    svc_keys = {(s["inventory_id"], s["path"], s["kind"]) for s in services}
    covered = set()
    ref_count = 0
    for c in crit_dist["criteria"]:
        covered.add(c["category"])
        check(c.get("id") and c.get("title") and c.get("acceptance"), f"criteria missing fields {c.get('id')}")
        for pkg in c.get("packages", []):
            check(pkg in package_names, f"criteria {c['id']} package not in selection: {pkg}")
        ref_pkgs = set()
        for ref in c["interface_refs"]:
            ref_count += 1
            iid = ref.get("inventory_id")
            check(iid in package_ids, f"criteria {c['id']} unknown inventory_id {iid}")
            ref_pkgs.add(iid.split("|")[0])
            kind = ref["kind"]
            if kind == "path":
                check((iid, ref["path"]) in files_by_key, f"criteria {c['id']} missing path {ref}")
            elif kind == "elf":
                check((iid, ref["path"]) in elf_keys, f"criteria {c['id']} missing elf {ref}")
            elif kind == "symbol":
                key = (iid, ref["path"], ref["symbol"], ref["version"])
                check(key in sym_keys, f"criteria {c['id']} missing symbol {ref}")
                matches = [s for s in symbols if s["inventory_id"] == iid and s["path"] == ref["path"]
                           and s["name"] == ref["symbol"] and s["version"] == ref["version"] and s["defined"]]
                check(any(not m["version_hidden"] and m["visibility"] == "DEFAULT" and m["binding"] in ("GLOBAL", "WEAK", "UNIQUE")
                          for m in matches), f"criteria {c['id']} symbol ref not default/exported {ref}")
            elif kind == "service":
                check((iid, ref["path"], ref["service_kind"]) in svc_keys, f"criteria {c['id']} missing service {ref}")
            else:
                err(f"criteria {c['id']} unknown kind {kind}")
        check(ref_pkgs <= set(c.get("packages", [])), f"criteria {c['id']} refs package not in packages list: {ref_pkgs - set(c.get('packages', []))}")
    check(covered >= {cat for e in selection["packages"] for cat in e["categories"]}
          and "license-attribution" in covered, "criteria categories do not cover selection categories")
    check(len(crit_dist["criteria"]) == 9 and ref_count == 79, f"criteria count/refs unexpected {len(crit_dist['criteria'])}/{ref_count}")

    by_path = {}
    for f in files_by_key.values():
        by_path.setdefault(f["path"], []).append(f)
    resolve_path = make_resolver(by_path)

    # static preconditions used by behavioral test steps
    check(resolve_path("/usr/include/stdio.h") in by_path, "criteria libc probe header missing")
    libc_script = ex / safe_name("libc6-dev|2.43-2ubuntu2.9|amd64") / "usr/lib/x86_64-linux-gnu/libc.so"
    check(libc_script.is_file() and "GROUP (" in libc_script.read_text(errors="replace"),
          "libc6-dev linker script /usr/lib/x86_64-linux-gnu/libc.so missing/not GROUP script")
    check(resolve_path("/usr/sbin/ldconfig") in by_path and resolve_path("/usr/bin/ldd") in by_path,
          "ldconfig/ldd paths missing")
    for path in ("/usr/bin/ls", "/usr/bin/cat", "/usr/bin/sort", "/usr/bin/head", "/usr/bin/wc",
                 "/usr/bin/echo", "/usr/bin/printf", "/usr/bin/gnucat", "/usr/bin/gnutrue",
                 "/usr/bin/gnuprintf", "/usr/bin/gnufalse"):
        check(resolve_path(path) in by_path, f"criteria shell/coreutils path missing: {path}")
    check(resolve_path("/usr/bin/ls") == "/usr/lib/cargo/bin/coreutils/ls", "coreutils-from-uutils symlink resolution")
    check(resolve_path("/usr/share/common-licenses/GPL-2") in by_path, "base-files GPL-2 missing")
    check(resolve_path("/usr/share/doc/libstdc++6/copyright") == "/usr/share/doc/gcc-16-base/copyright",
          "libstdc++6 copyright symlink resolution")
    # portal activation Exec paths all present in selected payload
    portal_services = [s for s in services if s["kind"] == "dbus-service" and "portal" in s["path"]]
    for s in portal_services:
        tok = (s.get("exec") or "").split()[0] if s.get("exec") else ""
        check(bool(tok) and resolve_path(tok) in by_path, f"portal activation Exec missing: {s['path']} -> {tok}")
    # broader selected service Exec references missing from initial slice (scope limitation)
    missing_exec = []
    for s in services:
        if s["kind"] == "dbus-service" and s.get("exec"):
            tok = s["exec"].split()[0]
            if tok.startswith("/") and resolve_path(tok) not in by_path:
                missing_exec.append((s["package"], s["path"], tok, resolve_path(tok)))
        if s["kind"] == "systemd-unit":
            for tok in s.get("exec_paths", []):
                if resolve_path(tok) not in by_path:
                    missing_exec.append((s["package"], s["path"], tok, resolve_path(tok)))
    note(f"behavior criteria: {len(crit_dist['criteria'])} criteria / {ref_count} refs validated; no execution "
         f"(executed=false); dist copy semantically equal to source criteria")
    note(f"static behavior preconditions verified: merged-/usr loader/shims, libc linker script, coreutils link targets, "
         f"license paths, {len(portal_services)} portal activation Exec paths")
    note(f"LIMITATION initial selected slice leaves {len(missing_exec)} service Exec references unresolved "
         f"(examples: {missing_exec[:4]})")


def check_summary(selection: dict, packages: list[dict], files: list[dict], elfs: list[dict],
                  symbols: list[dict], headers: list[dict], services: list[dict], licenses: list[dict]) -> None:
    print("== summary/coverage counts ==")
    summ = read_json(DIST / "summary.json")
    cov = read_json(DIST / "coverage.json")
    def eq(name, a, b):
        if a != b:
            err(f"summary/coverage mismatch {name}: {a!r} != {b!r}")
    eq("packages", summ["counts"]["packages"], len(packages))
    eq("files", summ["counts"]["files"], len(files))
    eq("elf_objects", summ["counts"]["elf"]["elf_objects"], len(elfs))
    eq("symbols.total", summ["counts"]["symbols"]["total"], len(symbols))
    eq("headers", summ["counts"]["headers"], len(headers))
    eq("services", summ["counts"]["services"], len(services))
    eq("licenses.copyright_files", summ["counts"]["licenses"]["copyright_files"], len(licenses))
    eq("deb_total_bytes", summ["counts"]["deb_total_bytes"], sum(p["deb_bytes"] for p in packages))
    eq("categories", summ["counts"]["categories"], dict(sorted(collections.Counter(
        c for p in packages for c in p["categories"]).items())))
    eq("file_types", summ["counts"]["file_types"], dict(sorted(collections.Counter(f["type"] for f in files).items())))
    eq("directories", summ["counts"]["directories"], sum(p["counts"]["directories"] for p in packages))
    eq("elf.with_soname", summ["counts"]["elf"]["with_soname"], sum(1 for e in elfs if e["soname"]))
    eq("elf.with_interpreter", summ["counts"]["elf"]["with_interpreter"], sum(1 for e in elfs if e["interpreter"]))
    eq("elf.dynamic_type", summ["counts"]["elf"]["dynamic_type"], sum(1 for e in elfs if e["elf_type"] == "DYN"))
    eq("elf.executable_type", summ["counts"]["elf"]["executable_type"], sum(1 for e in elfs if e["elf_type"] == "EXEC"))
    eq("elf.unique_sonames", summ["counts"]["elf"]["unique_sonames"], len({e["soname"] for e in elfs if e["soname"]}))
    eq("symbols.exported", summ["counts"]["symbols"]["exported"], sum(1 for s in symbols if s["defined"]))
    eq("symbols.imported", summ["counts"]["symbols"]["imported"], sum(1 for s in symbols if not s["defined"]))
    eq("symbols.exported_versioned", summ["counts"]["symbols"]["exported_versioned"],
       sum(1 for s in symbols if s["defined"] and s["version"]))
    eq("symbols.exported_unversioned", summ["counts"]["symbols"]["exported_unversioned"],
       sum(1 for s in symbols if s["defined"] and not s["version"]))
    eq("symbols.exported_hidden_version", summ["counts"]["symbols"]["exported_hidden_version"],
       sum(1 for s in symbols if s["defined"] and s["version_hidden"]))
    eq("service_kinds", summ["counts"]["service_kinds"],
       dict(sorted(collections.Counter(s["kind"] for s in services).items())))
    eq("licenses.byte_total", summ["counts"]["licenses"]["byte_total"], sum(l["bytes"] for l in licenses))
    eq("licenses.formats", summ["counts"]["licenses"]["formats"],
       dict(sorted(collections.Counter(l["format"] for l in licenses).items())))
    eq("licenses.packages_with_direct_copyright", summ["counts"]["licenses"]["packages_with_direct_copyright"],
       sum(1 for p in packages if p["license_files"]))
    eq("licenses.packages_with_resolved_copyright", summ["counts"]["licenses"]["packages_with_resolved_copyright"],
       sum(1 for p in packages if p["license_files"] or p.get("resolved_license_attribution")))
    eq("licenses.resolved_attributions", summ["counts"]["licenses"]["resolved_attributions"],
       sum(len(p.get("resolved_license_attribution", [])) for p in packages))
    eq("licenses.with_parsed_license_expression", summ["counts"]["licenses"]["with_parsed_license_expression"],
       sum(1 for l in licenses if l["license_expressions"]))
    eq("coverage.packages", cov["metrics"]["packages"], len(packages))
    eq("coverage.files", cov["metrics"]["files"], len(files))
    eq("coverage.elf_objects", cov["metrics"]["elf_objects"], len(elfs))
    eq("coverage.headers", cov["metrics"]["headers"], len(headers))
    eq("coverage.services", cov["metrics"]["services"], len(services))
    eq("coverage.symbols", cov["metrics"]["symbols"], summ["counts"]["symbols"])
    eq("coverage.licenses", cov["metrics"]["licenses"], summ["counts"]["licenses"])
    eq("coverage.categories", cov["metrics"]["categories"], summ["counts"]["categories"])
    eq("coverage.behavior_criteria", cov["metrics"]["behavior_criteria"], summ["counts"]["behavior_criteria"])
    # package summary table consistency
    for ps in summ["packages"]:
        p = next((x for x in packages if x["inventory_id"] == ps["inventory_id"]), None)
        check(p is not None and ps["counts"] == p["counts"] and ps["categories"] == p["categories"]
              and ps["selected_origin"] == p["selected_origin"] and ps["source"] == p["source"],
              f"summary package entry mismatch {ps['inventory_id']}")
    # coverage gap ids/pointers documented in GAPS.md
    gap_ids = [g["id"] for g in cov["gaps"]]
    check(gap_ids == ["C-GAP-SCOPE-01", "C-GAP-FILES-01", "C-GAP-ABI-01", "C-GAP-SERVICES-01",
                      "C-GAP-LICENSE-01", "C-GAP-METADATA-01", "C-GAP-AUTH-01", "C-GAP-TOOLING-01"],
          f"coverage gap id/order unexpected: {gap_ids}")
    gaps_md = (COMPAT / "GAPS.md").read_text()
    for gid in gap_ids:
        check(gid in gaps_md, f"GAPS.md missing gap id {gid}")
    note("summary/coverage counts recomputed from records and matched; coverage gap ids/order matched to GAPS.md")


def check_static_no_execution() -> None:
    print("== no package-code execution / temporary artifacts ==")
    forbidden_modules = {"subprocess", "pty", "multiprocessing"}
    forbidden_attrs = {"system", "popen", "execv", "execvp", "execve", "execl", "execlp", "spawnl", "spawnv"}
    for path in sorted((COMPAT / "scripts").glob("*.py")) + sorted((COMPAT / "tests").glob("*.py")):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    check(alias.name.split(".")[0] not in forbidden_modules, f"{path.name} imports {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                check((node.module or "").split(".")[0] not in forbidden_modules, f"{path.name} imports {node.module}")
            elif isinstance(node, ast.Attribute) and node.attr == "extractall":
                err(f"{path.name} calls extractall")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                f = node.func
                if isinstance(f.value, ast.Name) and f.value.id in ("os", "shutil") and f.attr in forbidden_attrs:
                    err(f"{path.name} calls {f.value.id}.{f.attr}")
        if (COMPAT / "scripts") in path.parents:
            check("dpkg-deb" not in src, f"{path.name} references dpkg-deb")
    pycache = [p for p in COMPAT.rglob("__pycache__")]
    check(not pycache, f"__pycache__ found in compatibility: {pycache}")
    note("AST/source scan: compatibility scripts/tests execute no subprocess/package code and contain no dpkg-deb/extractall; no __pycache__")


def main() -> int:
    base = _private_tmp_base()
    selection = read_json(SELECTION)
    lock = read_json(DEBS_LOCK)
    # load selected inventory records from regenerated inventory index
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
    lock_info = check_locks(selection, records, lock)
    packages = read_jsonl_gz(DIST / "packages.jsonl.gz")
    files = read_jsonl_gz(DIST / "files.jsonl.gz")
    elfs = read_jsonl_gz(DIST / "elf.jsonl.gz")
    symbols = read_jsonl_gz(DIST / "symbols.jsonl.gz")
    headers = read_jsonl_gz(DIST / "headers.jsonl.gz")
    services = read_jsonl_gz(DIST / "services.jsonl.gz")
    licenses = read_jsonl_gz(DIST / "licenses.jsonl.gz")
    files_by_key = {(f["inventory_id"], f["path"]): f for f in files}
    check(len(packages) == len(selection["packages"]) == 44, "package record count")
    check({p["inventory_id"] for p in packages} == wanted, "package ids mismatch selection")

    scratch = Path(tempfile.mkdtemp(prefix="compat-verify-", dir=str(base)))
    os.chmod(scratch, 0o700)
    tempfile.tempdir = str(scratch)
    for _key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[_key] = str(scratch)
    try:
        ex = extract_debs(scratch, lock_info["lock_by"])
        check_packages_and_files(ex, packages, files, records, lock_info["lock_by"])
        check_headers(ex, packages, headers, files_by_key)
        check_elves(ex, elfs, symbols, files_by_key, packages)
        check_licenses(ex, packages, licenses, files_by_key)
        check_services(ex, packages, services, files_by_key)
        check_criteria(selection, packages, files_by_key, elfs, symbols, services, ex)
        check_summary(selection, packages, files, elfs, symbols, headers, services, licenses)
        check_static_no_execution()
    finally:
        import shutil
        shutil.rmtree(scratch, ignore_errors=True)
        note(f"private scratch removed: {scratch}")

    print("\nRESULT:", "PASS (core integrity checks)" if not ERRORS else f"FAIL ({len(ERRORS)} errors)")
    return 1 if ERRORS else 0


if __name__ == "__main__":
    raise SystemExit(main())
