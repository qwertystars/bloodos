#!/usr/bin/env python3
"""Independent static verification of compatibility/service-providers/.

Reads provider debs and selected baseline debs with host dpkg-deb extraction/control
streaming and readelf on extracted bytes; never executes package code. Scratch is a
private temp dir under repo-local .bloodos/tmp and is removed on exit.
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
SP = COMPAT / "service-providers"
SP_DIST = SP / "dist"
INVENTORY = ROOT / "inventory"
BASELINE = COMPAT
ERRORS: list[str] = []
FINDINGS: list[str] = []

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


def finding(msg: str) -> None:
    FINDINGS.append(msg)
    print("FINDING:", msg)


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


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
        raise RuntimeError(f"command failed ({r.returncode}): {' '.join(cmd)}: {r.stderr.decode(errors='replace')[:500]}")
    return r


def safe(iid: str) -> str:
    return iid.replace("|", "__").replace(":", "_")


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


def parse_control(raw: bytes) -> dict[str, str]:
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


def parse_ini(text: str) -> dict[str, dict[str, list[str]]]:
    sections = {}
    cur = None
    buf = ""
    for raw in text.splitlines():
        line = (buf + raw) if buf else raw
        trailing = len(line) - len(line.rstrip("\\"))
        if trailing % 2 == 1:
            buf = line[:-1] + " "
            continue
        buf = ""
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            sections.setdefault(cur, {})
            continue
        if "=" in line and cur is not None:
            k, v = line.split("=", 1)
            sections[cur].setdefault(k.strip(), []).append(v.strip())
    if buf:
        s = buf.strip()
        if cur is not None and "=" in s:
            k, v = s.split("=", 1)
            sections[cur].setdefault(k.strip(), []).append(v.strip())
    return sections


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
                non = [r for r in recs if r["type"] in ("regular", "hardlink")]
                if non:
                    cur.append(part)
                    continue
                sym = next((r for r in recs if r["type"] == "symlink"), None)
            if sym:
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


def check_locks_and_inputs():
    print("== inputs, provider lock, inventory ties, raw Packages ==")
    bl = rjson(SP_DIST / "build.lock.json")
    lock = rjson(SP / "debs.lock.json")
    selection = rjson(SP / "selection.json")
    targets = rjson(SP / "targets.json")
    inventory_locks = rjson(INVENTORY / "dist" / "build.lock.json")
    sources = rjson(INVENTORY / "sources.lock.json")
    base_bl = rjson(BASELINE / "dist" / "build.lock.json")

    expected_inputs = {
        "baseline_build_lock_sha256": sha_file(BASELINE / "dist" / "build.lock.json"),
        "baseline_debs_lock_sha256": sha_file(BASELINE / "debs.lock.json"),
        "baseline_files_sha256": sha_file(BASELINE / "dist" / "files.jsonl.gz"),
        "baseline_inventory_index_sha256": sha_file(INVENTORY / "dist" / "inventory.jsonl.gz"),
        "baseline_inventory_sources_lock_sha256": sha_file(INVENTORY / "sources.lock.json"),
        "baseline_selection_sha256": sha_file(BASELINE / "selection.json"),
        "baseline_services_sha256": sha_file(BASELINE / "dist" / "services.jsonl.gz"),
        "baseline_summary_sha256": sha_file(BASELINE / "dist" / "summary.json"),
        "inventory_index_sha256": sha_file(INVENTORY / "dist" / "inventory.jsonl.gz"),
        "inventory_sources_lock_sha256": sha_file(INVENTORY / "sources.lock.json"),
        "provider_debs_lock_sha256": sha_file(SP / "debs.lock.json"),
        "provider_selection_sha256": sha_file(SP / "selection.json"),
        "provider_targets_sha256": sha_file(SP / "targets.json"),
    }
    check(bl["inputs"] == expected_inputs, "provider build.lock inputs differ from current files")
    check(bl["type"] == "compatibility_service_provider_build_lock" and bl["schema"] == 1, "provider build lock type/schema")
    check(bl["package_code_executed"] is False, "provider build lock package_code_executed")
    check(bl["host_parser"]["stdlib_only"] is True and bl["host_parser"]["subprocess_used"] is False,
          "provider host_parser flags")
    check(bl["target"] == inventory_locks["target"] == lock["target"], "target mismatch")
    # inventory lock & baseline lock outputs still intact
    for ent in inventory_locks["outputs"].values():
        p = INVENTORY / "dist" / ent["path"]
        check(p.is_file() and p.stat().st_size == ent["bytes"] and sha_file(p) == ent["sha256"],
              f"inventory output mismatch {ent['path']}")
    for ent in base_bl["outputs"].values():
        p = BASELINE / "dist" / ent["path"]
        check(p.is_file() and p.stat().st_size == ent["bytes"] and sha_file(p) == ent["sha256"],
              f"baseline output mismatch {ent['path']}")
    # provider outputs and no extra files
    for rel, ent in bl["outputs"].items():
        p = SP_DIST / rel
        check(p.is_file() and p.stat().st_size == ent["bytes"] and sha_file(p) == ent["sha256"],
              f"provider output mismatch {rel}")
        if "records" in ent:
            check(sum(1 for _ in gzip.open(p, "rt", encoding="utf-8")) == ent["records"], f"provider record count {rel}")
    dist_files = {str(p.relative_to(SP_DIST)) for p in SP_DIST.rglob("*") if p.is_file()}
    check(dist_files == set(bl["outputs"]) | {"build.lock.json"},
          f"provider dist file set mismatch extra={sorted(dist_files-set(bl['outputs'])-{'build.lock.json'})}")
    # selection / lock / actual deb / inventory / raw Packages
    check(selection["type"] == "compatibility_service_provider_selection" and len(selection["packages"]) == 7,
          "provider selection 7 packages")
    sel_ids = {e["inventory_id"] for e in selection["packages"]}
    check(len(sel_ids) == 7 and sel_ids == {e["inventory_id"] for e in lock["packages"]}, "lock/selection ids")
    check(lock["type"] == "compatibility_service_provider_deb_lock" and lock["package_count"] == 7
          and lock["total_bytes"] == sum(e["inventory_size_bytes"] for e in lock["packages"]), "provider lock counts")
    check(lock["inputs"]["selection"]["sha256"] == expected_inputs["provider_selection_sha256"], "lock selection hash")
    check(lock["inputs"]["inventory_index"]["sha256"] == expected_inputs["inventory_index_sha256"], "lock inventory hash")
    base_sel = {e["inventory_id"] for e in rjson(BASELINE / "selection.json")["packages"]}
    check(sel_ids.isdisjoint(base_sel), "provider selection overlaps baseline")
    # selected records + raw Packages metadata
    records = {}
    with gzip.open(INVENTORY / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("id") in sel_ids:
                records[r["id"]] = r
    check(set(records) == sel_ids, "provider inventory records missing")
    # baseline records relevant for relations
    base_ids = {e["inventory_id"] for e in rjson(BASELINE / "selection.json")["packages"]}
    with gzip.open(INVENTORY / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("id") in base_ids:
                records[r["id"]] = r
    # raw Packages scan for provider ids
    found = collections.defaultdict(list)
    for f in sources["files"]:
        if f["kind"] != "archive-binary-index":
            continue
        data = lzma.open(INVENTORY / f["path"], "rt", encoding="utf-8").read()
        for fields in parse_deb822(data):
            iid = f"{fields.get('Package')}|{fields.get('Version')}|{fields.get('Architecture')}"
            if iid in sel_ids:
                found[iid].append(({"suite": f["suite"], "component": f["component"],
                                    "filename": fields.get("Filename"), "sha256": fields.get("SHA256"),
                                    "section": fields.get("Section")}, fields))
    check(set(found) == sel_ids, "provider ids missing from raw Packages.xz")
    lock_by = {e["inventory_id"]: e for e in lock["packages"]}
    for iid, e in lock_by.items():
        rec = records[iid]
        canon = sha_bytes(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
        check(e["inventory_record_sha256"] == canon, f"canonical record hash mismatch {iid}")
        check(e["source"] == rec.get("source") and e["inventory_sha256"] == rec["sha256"]
              and e["inventory_size_bytes"] == rec["size_bytes"] and e["inventory_filename"] == rec["filename"],
              f"inventory tie mismatch {iid}")
        check(e["inventory_id"] == f"{rec['package']}|{rec['version']}|{rec['architecture']}", f"id mismatch {iid}")
        check(e["selected_origin"] in rec["origins"], f"origin mismatch {iid}")
        check(e["url"] == f"https://snapshot.ubuntu.com/ubuntu/20261226T071500Z/{rec['filename'].lstrip('/')}",
              f"pinned URL mismatch {iid}")
        check(e["deb_path"] == f"primary/debs/{Path(rec['filename']).name}", f"deb_path mismatch {iid}")
        p = SP / e["deb_path"]
        check(p.is_file() and p.stat().st_size == e["inventory_size_bytes"] and sha_file(p) == e["inventory_sha256"],
              f"actual provider deb hash/size mismatch {iid}")
        raw = found[iid]
        raw_origins = sorted((o for o, _ in raw), key=lambda o: (o["suite"], o["component"]))
        check(raw_origins == sorted(e["origins"], key=lambda o: (o["suite"], o["component"])), f"raw origins mismatch {iid}")
        for o, fields in raw:
            check(fields.get("SHA256") == e["inventory_sha256"]
                  and int(fields.get("Size", "-1")) == e["inventory_size_bytes"]
                  and fields.get("Filename") == e["inventory_filename"], f"raw metadata mismatch {iid}")
        sf = next(fields for o, fields in raw if o == e["selected_origin"])
        m = re.match(r"^([^ (]+)(?:\s*\(([^)]+)\))?$", sf.get("Source", "").strip())
        sname = m.group(1) if m else sf["Package"]
        sver = (m.group(2) if m else None) or sf["Version"]
        check(e["source"]["name"] == sname and e["source"]["version"] == sver, f"source mismatch {iid}")
    note("provider build.lock 12 outputs + 13th build.lock, 7 debs/2,277,108 B, 7 canonical record/raw Packages ties, "
         "baseline pins and inventory locks verified")
    return bl, lock, selection, targets, records, lock_by


def extract_scratch(scratch: Path, lock_by):
    prov = scratch / "providers"
    base = scratch / "baseline"
    prov.mkdir(mode=0o700)
    base.mkdir(mode=0o700)
    for iid, e in lock_by.items():
        d = prov / safe(iid)
        d.mkdir(mode=0o700)
        run(["dpkg-deb", "-x", str(SP / e["deb_path"]), str(d)])
    # extract baseline packages needed for raw unit/DBus/symlink checks
    base_lock = rjson(BASELINE / "debs.lock.json")
    needed = {"systemd", "base-files", "gdm3", "gnome-shell"}
    for e in base_lock["packages"]:
        if e["package"] in needed:
            d = base / safe(e["inventory_id"])
            d.mkdir(mode=0o700)
            run(["dpkg-deb", "-x", str(BASELINE / e["deb_path"]), str(d)])
    return prov, base


def check_baseline_absence_and_reconciliation(prov: Path, base: Path, lock_by, targets, resolutions):
    print("== /etc/modules vs /etc/missing_modules reconciliation ==")
    # actual raw symlink bytes in extracted baseline systemd package
    sys_iid = "systemd|259.9-0ubuntu0.1|amd64"
    sym = base / safe(sys_iid) / "etc/modules-load.d/modules.conf"
    check(sym.is_symlink(), "baseline /etc/modules-load.d/modules.conf is not a symlink in raw extraction")
    raw_target = os.readlink(sym)
    check(raw_target == "../modules", f"symlink target bytes unexpected: {raw_target!r}")
    check(raw_target.encode() == bytes.fromhex("2e2e2f6d6f64756c6573"), "symlink raw target hex mismatch")
    resolved = posixpath.normpath(posixpath.join("/etc/modules-load.d", raw_target))
    check(resolved == "/etc/modules", f"resolved symlink target {resolved} != /etc/modules")
    # baseline files record agrees
    base_files = rjsonl_gz(BASELINE / "dist" / "files.jsonl.gz")
    base_by_key = {(f["inventory_id"], f["path"]): f for f in base_files}
    sym_rec = base_by_key.get((sys_iid, "/etc/modules-load.d/modules.conf"))
    check(sym_rec is not None and sym_rec["type"] == "symlink" and sym_rec["link_target"] == "../modules",
          "baseline files record symlink mismatch")
    # raw base-files /bin -> usr/bin
    base_iid = "base-files|14ubuntu6.3|amd64"
    bin_link = base / safe(base_iid) / "bin"
    check(bin_link.is_symlink() and os.readlink(bin_link) == "usr/bin", "baseline /bin symlink raw bytes mismatch")
    check(base_by_key[(base_iid, "/bin")]["link_target"] == "usr/bin", "baseline /bin record mismatch")
    # actual contents of all 44 baseline and 7 provider debs: no /etc/modules or /etc/missing_modules
    found_targets = []
    base_lock = rjson(BASELINE / "debs.lock.json")
    for e in base_lock["packages"]:
        out = run(["dpkg-deb", "--contents", str(BASELINE / e["deb_path"])]).stdout.decode("utf-8", "replace")
        for line in out.splitlines():
            if " -> " in line:
                path = line.rsplit(" -> ", 1)[0].split(None, 5)[-1]
            else:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    continue
                path = parts[5]
            if path.startswith("./"):
                path = path[2:]
            if path in ("etc/modules", "etc/missing_modules"):
                found_targets.append((e["inventory_id"], "/" + path))
    for iid in lock_by:
        d = prov / safe(iid)
        for dp, dns, fns in os.walk(d):
            for n in fns:
                rp = "/" + Path(dp, n).relative_to(d).as_posix()
                if rp in ("/etc/modules", "/etc/missing_modules"):
                    found_targets.append((iid, rp))
    check(not found_targets, f"unexpected target path found: {found_targets}")
    note(f"raw symlink bytes ../modules (hex 2e2e2f6d6f64756c6573) from /etc/modules-load.d resolve to {resolved}; "
         "/etc/modules and /etc/missing_modules absent from extracted providers and dpkg-deb --contents of all 44 baseline debs")
    # targets/resolutions align on /etc/modules
    t = next(t for t in targets["targets"] if t["target_path"] == "/etc/modules")
    check(t["kind"] == "config_link" and t["source_service_path"] == "/etc/modules-load.d/modules.conf"
          and t["source_link_target"] == "../modules", "targets.json /etc/modules fields")
    r = next(x for x in resolutions["targets"] if x["target_path"] == "/etc/modules")
    check(r["kind"] == "config_link" and r["status"] == "conditional_site_local_unresolved"
          and r["activation_context"] == "conditional_site_local_unresolved", "resolution /etc/modules status")
    check(len(r["referencing_services"]) == 1, "/etc/modules referencing service count")
    ref = r["referencing_services"][0]
    check(ref["service_path"] == "/etc/modules-load.d/modules.conf" and ref["link_target"] == "../modules"
          and ref["resolved_target"] == "/etc/modules", "/etc/modules resolution reference fields")
    check(r["candidate_providers"][0]["candidate_package"] == "kmod" and not r["candidate_providers"][0]["matched"],
          "/etc/modules kmod candidate false match")
    check(r["absence_evidence"]["candidate_payloads_checked"][0]["has_target_path"] is False
          and r["absence_evidence"]["selected_payload_has_path"] is False
          and r["absence_evidence"]["path_proven_absent_from_archive"] is False
          and r["proven_absent_from_archive"] is False, "/etc/modules absence evidence flags")
    # unit conditions: systemd-modules-load.service and alias kmod.service
    mod_unit = base / safe(sys_iid) / "usr/lib/systemd/system/systemd-modules-load.service"
    check(mod_unit.is_file(), "raw systemd-modules-load.service missing")
    txt = mod_unit.read_text(encoding="utf-8")
    sec = parse_ini(txt)
    unit = sec.get("Unit", {})
    check(unit.get("ConditionCapability") == ["CAP_SYS_MODULE"], "modules-load ConditionCapability")
    conds = unit.get("ConditionDirectoryNotEmpty", [])
    for expected in ("|/lib/modules-load.d", "|/usr/lib/modules-load.d", "|/usr/local/lib/modules-load.d",
                     "|/etc/modules-load.d", "|/run/modules-load.d"):
        check(expected in conds, f"modules-load missing condition {expected}")
    cmdline = unit.get("ConditionKernelCommandLine", [])
    for expected in ("|modules-load", "|modules_load", "|rd.modules-load", "|rd.modules_load"):
        check(expected in cmdline, f"modules-load missing cmdline condition {expected}")
    check(not re.search(r"/etc/modules(?![A-Za-z0-9._-])", txt) and "/etc/missing_modules" not in txt,
          "unit text references /etc/modules or /etc/missing_modules directly")
    check(sec.get("Service", {}).get("ExecStart") == ["/usr/lib/systemd/systemd-modules-load"],
          "modules-load ExecStart unexpected")
    # kmod alias symlink raw bytes
    alias = base / safe(sys_iid) / "usr/lib/systemd/system/kmod.service"
    check(alias.is_symlink() and os.readlink(alias) == "systemd-modules-load.service",
          "kmod.service alias symlink mismatch")
    # host dpkg-query read-only corroboration optional
    if shutil.which("dpkg-query"):
        rq = subprocess.run(["dpkg-query", "-S", "/etc/modules"], capture_output=True, text=True)
        owner = rq.stdout.strip() if rq.returncode == 0 else "no owner"
        note(f"host dpkg-query -S /etc/modules -> {owner or 'no owner'}")
    note("unit conditions verified: systemd-modules-load.service conditions gate CAP_SYS_MODULE, "
         "ConditionDirectoryNotEmpty on /etc/modules-load.d (among other dirs), and kernel cmdline; "
         "no unit condition references /etc/modules or /etc/missing_modules; kmod.service is alias")
    return resolved


def check_provider_payloads(prov: Path, providers, payload, licenses, lock_by, selection):
    print("== provider payload index, controls, licenses ==")
    payload_by = {(p["inventory_id"], p["path"]): p for p in payload}
    check(len(payload) == len(payload_by) == 542, f"payload index count {len(payload)}")
    prov_by = {p["inventory_id"]: p for p in providers}
    check(len(providers) == 7 and set(prov_by) == set(lock_by), "provider records set")
    actual_all = {}
    for iid, e in lock_by.items():
        base = prov / safe(iid)
        actual = {}
        dirs = 0
        for dp, dns, fns in os.walk(base):
            rel = Path(dp).relative_to(base)
            for name in dns + fns:
                ap = Path(dp) / name
                rp = "/" + (rel / name).as_posix()
                st = os.lstat(ap)
                if stat.S_ISDIR(st.st_mode):
                    dirs += 1
                    continue
                if stat.S_ISLNK(st.st_mode):
                    rec = {"type": "symlink", "mode": f"{st.st_mode & 0o7777:04o}",
                           "link_target": os.readlink(ap), "size": 0, "sha256": None}
                elif stat.S_ISREG(st.st_mode):
                    data = ap.read_bytes()
                    rec = {"type": "regular", "mode": f"{st.st_mode & 0o7777:04o}",
                           "size": len(data), "sha256": sha_bytes(data), "link_target": None}
                else:
                    rec = {"type": "special", "mode": f"{st.st_mode & 0o7777:04o}", "size": 0,
                           "sha256": None, "link_target": None}
                actual[rp] = rec
                actual_all[(iid, rp)] = rec
        check(len(actual) == prov_by[iid]["counts"]["files"], f"provider file count {iid}")
        check(dirs == prov_by[iid]["counts"]["directories"], f"provider directory count {iid}")
        check(sorted(actual) == prov_by[iid]["payload_paths"], f"provider payload_paths {iid}")
        check(prov_by[iid]["counts"]["file_types"] == dict(sorted(collections.Counter(x["type"] for x in actual.values()).items())),
              f"provider file types {iid}")
        # control tar static via dpkg-deb
        ctrl_bytes = run(["dpkg-deb", "--ctrl-tarfile", str(SP / e["deb_path"])]).stdout
        with tarfile.open(fileobj=io.BytesIO(ctrl_bytes), mode="r:*") as tf:
            names = sorted(m.name for m in tf.getmembers())
            control_raw = tf.extractfile("./control").read()
            conf_raw = tf.extractfile("./conffiles").read() if "./conffiles" in names else b""
        fields = parse_control(control_raw)
        conffiles = sorted({l.strip() for l in conf_raw.decode().splitlines() if l.strip()})
        pr = prov_by[iid]
        check(pr["control_fields"] == fields, f"provider control fields {iid}")
        check(pr["control_sha256"] == sha_bytes(control_raw) and pr["control_bytes"] == len(control_raw),
              f"provider control hash {iid}")
        check(sorted(pr["control_members"]) == names, f"provider control members {iid}")
        check(pr["conffiles"] == conffiles, f"provider conffiles {iid}")
        check(pr["maintainer_scripts_not_executed"] is True, f"maintainer flag {iid}")
        check(pr["deb_sha256"] == e["inventory_sha256"], f"provider deb hash {iid}")
        check(pr["inventory_id"] == iid and pr["package"] == e["package"] and pr["version"] == e["version"]
              and pr["architecture"] == e["architecture"], f"provider identity {iid}")
        check(pr["roles"] == e["roles"], f"provider roles {iid}")
    # compare payload index all fields
    check(set(actual_all) == set(payload_by), f"payload index keys differ actual={len(actual_all)} index={len(payload_by)}")
    for key, actual in actual_all.items():
        rec = payload_by.get(key)
        if not rec:
            continue
        for field in ("type", "mode", "size", "sha256", "link_target"):
            if field == "size":
                exp = 0 if actual["type"] == "symlink" else actual["size"]
            else:
                exp = actual[field]
            if rec.get(field) != exp:
                err(f"payload index mismatch {key} {field}: {rec.get(field)!r} != {exp!r}")
        if "/DEBIAN/" in key[1] or "/DEBIAN" == key[1]:
            err(f"DEBIAN path in payload index {key}")
    check(not [k for k in actual_all if k[1] in ("/etc/modules", "/etc/missing_modules")], "forbidden path in provider payload")
    # licenses
    lic_by = {(l["inventory_id"], l["path"]): l for l in licenses}
    actual_copy = {}
    for iid in lock_by:
        base = prov / safe(iid)
        for dp, dns, fns in os.walk(base):
            for n in fns:
                ap = Path(dp) / n
                rp = "/" + ap.relative_to(base).as_posix()
                if re.fullmatch(r"/usr/share/doc/[^/]+/copyright", rp):
                    actual_copy[(iid, rp)] = ap
    check(len(actual_copy) == len(licenses) == 6 and set(actual_copy) == set(lic_by), "provider copyright file set")
    for key, ap in actual_copy.items():
        rec = lic_by[key]
        data = ap.read_bytes()
        check(rec["sha256"] == sha_bytes(data) and rec["bytes"] == len(data), f"license payload hash {key}")
        stored = SP_DIST / rec["stored_path"]
        check(stored.is_file() and stored.read_bytes() == data, f"stored license {rec['stored_path']}")
    # doc symlink kmod -> libkmod2 and resolved attribution
    kmod_doc = prov / safe("kmod|34.2-2ubuntu2|amd64") / "usr/share/doc/kmod"
    check(kmod_doc.is_symlink() and os.readlink(kmod_doc) == "libkmod2", "kmod doc symlink raw bytes")
    kmod_rec = prov_by["kmod|34.2-2ubuntu2|amd64"]
    check(kmod_rec["counts"]["license_files"] == 0 and kmod_rec["counts"]["resolved_license_files"] == 1,
          "kmod resolved license counts")
    check(kmod_rec["license_files"][0]["via_doc_symlink"] == "/usr/share/doc/kmod"
          and kmod_rec["license_files"][0]["source_package"] == "libkmod2", "kmod resolved license attribution")
    for p in providers:
        check(p["license_files"] and p["counts"]["resolved_license_files"] >= p["counts"]["license_files"],
              f"provider unattributed {p['inventory_id']}")
    # common license references in baseline files
    base_paths = {f["path"] for f in rjsonl_gz(BASELINE / "dist" / "files.jsonl.gz")}
    refs = set()
    for l in licenses:
        txt = (SP_DIST / l["stored_path"]).read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"/usr/share/common-licenses/[A-Za-z0-9._+-]+", txt):
            refs.add(m.group(0).rstrip(".,;:)]"))
    missing_refs = refs - base_paths
    check(not missing_refs, f"unresolved common licenses {sorted(missing_refs)}")
    note(f"provider payload {len(actual_all)} files vs index 542 exact; 7 control records/hashes/members/conffiles verified; "
         f"6 license payloads/stored copies + kmod->libkmod2 doc resolution verified; {len(refs)} common-license refs resolve")
    return actual_all, payload_by


def verify_exec_provider(prov, base, target_path, cand, resolution):
    iid = cand["candidate_inventory_id"]
    check(cand["matched"], f"provider not matched {target_path}")
    resolved_path = cand["resolved_payload_path"]
    check(cand["resolved_payload_type"] == "regular", f"resolved type not regular {target_path}")
    p = prov / safe(iid) / resolved_path.lstrip("/")
    check(p.is_file(), f"resolved provider payload missing {target_path} -> {p}")
    st = os.lstat(p)
    check(stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111), f"provider payload not executable {resolved_path}")
    data = p.read_bytes()
    check(sha_bytes(data) == cand["resolved_payload_sha256"], f"provider resolved sha mismatch {target_path}")
    m = cand["matched_payload"]
    check(m["sha256"] == sha_bytes(data) and m["size"] == len(data)
          and m["mode"] == f"{st.st_mode & 0o7777:04o}" and m["type"] == "regular"
          and m["path"] == resolved_path and m["inventory_id"] == iid, f"matched payload metadata {target_path}")
    # direct target entry (gjs is symlink; /bin/kill no direct provider entry)
    if target_path.startswith("/bin/"):
        check(cand["direct_target_payload_entry"] is None, f"direct entry for mirrored /bin path {target_path}")
    else:
        de = cand["direct_target_payload_entry"]
        check(de is not None and de["path"] == target_path, f"direct payload entry {target_path}")
    # resolution steps match actual baseline/provider symlink bytes
    steps = cand["resolution_steps"]
    if target_path == "/bin/kill":
        check(len(steps) == 1 and steps[0]["path"] == "/bin" and steps[0]["source"] == "baseline"
              and steps[0]["link_target"] == "usr/bin" and steps[0]["inventory_id"] == "base-files|14ubuntu6.3|amd64",
              "kill resolution step")
    elif target_path == "/usr/bin/gjs":
        g = prov / safe(iid) / "usr/bin/gjs"
        check(g.is_symlink() and os.readlink(g) == "gjs-console", "gjs symlink raw bytes")
        check(len(steps) == 1 and steps[0]["path"] == "/usr/bin/gjs" and steps[0]["action"] == "symlink"
              and steps[0]["link_target"] == "gjs-console" and steps[0]["source"] == "provider", "gjs resolution step")
    else:
        check(not steps, f"unexpected resolution steps {target_path}")
    kind = "script" if data[:2] == b"#!" else "elf" if data[:4] == b"\x7fELF" else "other"
    if kind == "elf":
        out = run(["readelf", "-h", "-l", "-W", str(p)]).stdout.decode()
        check("ELF64" in out and "Advanced Micro Devices X86-64" in out and "little endian" in out,
              f"ELF header unexpected {target_path}")
        check("[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in out,
              f"ELF interpreter unexpected {target_path}")
    elif kind == "script":
        first = data.splitlines()[0] if data.splitlines() else b""
        check(target_path == "/usr/bin/gnome-extensions-app" and first == b"#!/bin/sh",
              f"unexpected script provider {target_path} shebang {first!r}")
        check(b"/usr/bin/gjs -m /usr/share/gnome-shell/org.gnome.Extensions" in data,
              "gnome-extensions-app script command unexpected")
    else:
        err(f"provider executable not ELF/script {target_path}")
    note(f"exec provider {target_path} -> {iid} {resolved_path} ({kind}, mode {m['mode']}, size {len(data)}, sha {sha_bytes(data)[:12]}…) verified")
    return kind


def check_resolutions_and_references(prov, base, resolutions, summary, targets_doc, records, bl):
    print("== six executable providers, 14 references, conditions, classifications ==")
    base_summary = rjson(BASELINE / "dist" / "summary.json")
    base_unresolved = base_summary["counts"]["service_exec_references"]["unresolved_references"]
    check(len(base_unresolved) == 14, "baseline unresolved references count")
    target_by = {t["target_path"]: t for t in resolutions["targets"]}
    check(len(resolutions["targets"]) == 8, "resolution target count")
    # exact coverage of all 14 refs from baseline
    base_set = {(r["service_inventory_id"], r["service_path"], r["exec_path"], r["service_kind"]) for r in base_unresolved}
    res_refs = []
    target_counts = {}
    for t in resolutions["targets"]:
        if t["kind"] == "exec":
            target_counts[t["target_path"]] = len(t["referencing_services"])
            for r in t["referencing_services"]:
                res_refs.append((r["service_inventory_id"], r["service_path"], r["exec_path"], r["service_kind"]))
                br = r["baseline_reference"]
                check(br["exec_path"] == r["exec_path"] and br["service_inventory_id"] == r["service_inventory_id"]
                      and br["service_path"] == r["service_path"] and br["service_kind"] == r["service_kind"],
                      f"baseline_reference mismatch {r['service_path']}")
    check(len(res_refs) == 14 and set(res_refs) == base_set and len(set(res_refs)) == len(res_refs),
          f"14 reference coverage mismatch res={len(res_refs)} missing={base_set-set(res_refs)} extra={set(res_refs)-base_set}")
    expected_counts = {"/bin/kill": 1, "/usr/bin/gjs": 4, "/usr/bin/gnome-extensions-app": 1,
                       "/usr/sbin/agetty": 4, "/usr/bin/kmod": 1, "/usr/sbin/quotaon": 2,
                       "/etc/rc.local": 1}
    check(target_counts == expected_counts, f"per-target reference counts {target_counts}")
    check(sum(target_counts.values()) == 14, "sum references")
    check("/etc/modules" not in target_counts, "/etc/modules wrongly counted as Exec reference")
    # extract baseline packages paths
    base_map = {}
    for d in base.iterdir():
        # derive safe iid folder; extract inventory id via matching key
        for iid in records:
            if safe(iid) == d.name:
                base_map[iid] = d
                break
    # provider mapped from lock; map safe to iid
    prov_map = {}
    for d in prov.iterdir():
        for iid in records:
            if safe(iid) == d.name:
                prov_map[iid] = d
                break

    def raw_unit(iid, path):
        return (base_map[iid] / path.lstrip("/")).read_text(encoding="utf-8")

    # validate each resolved provider and each reference raw service
    kinds = {}
    for t in resolutions["targets"]:
        tp = t["target_path"]
        if t["kind"] == "exec":
            if t["status"] == "resolved_provider_payload":
                check(len(t["candidate_providers"]) == 1 and len(t["provider_inventory_ids"]) == 1,
                      f"provider candidate count {tp}")
                cand = t["candidate_providers"][0]
                check(t["provider_inventory_ids"] == [cand["candidate_inventory_id"]], f"provider ids {tp}")
                kinds[tp] = verify_exec_provider(prov, base, tp, cand, t)
                # relation evidence direct/source chain fields not empty? allow none (quota)
                if tp in ("/bin/kill", "/usr/bin/gjs", "/usr/bin/gnome-extensions-app"):
                    check(cand["relation_evidence"]["direct_package_relations"], f"direct relation missing {tp}")
                if tp in ("/usr/sbin/agetty", "/usr/bin/kmod", "/usr/sbin/quotaon"):
                    # source chain for util/kmod exists; quota has none
                    if tp != "/usr/sbin/quotaon":
                        check(cand["relation_evidence"]["source_chain_relations"], f"source chain missing {tp}")
            else:
                check(t["provider_inventory_ids"] == [], f"provider ids not empty for {tp}")
        # validate referencing service records against raw baseline file bytes
        for ref in t["referencing_services"]:
            iid = ref["service_inventory_id"]
            path = ref["service_path"]
            rawp = base_map[iid] / path.lstrip("/")
            check(os.path.lexists(rawp), f"raw service file missing {path}")
            if t["kind"] == "config_link":
                check(rawp.is_symlink(), f"raw config link not symlink {path}")
                check(os.readlink(rawp) == ref["link_target"], f"raw config link target {path}")
                check(ref["resolved_target"] == posixpath.normpath(posixpath.join(posixpath.dirname(path), ref["link_target"])),
                      f"config link resolved target {path}")
                check(ref["fragment_type"] == "modules-load", "config fragment type")
                continue
            if ref["service_kind"] == "systemd-unit":
                txt = rawp.read_text(encoding="utf-8")
                sec = parse_ini(txt)
                conds = {}
                for sk, keys in sec.items():
                    for k, vals in keys.items():
                        if k.startswith("Condition"):
                            conds[k] = list(vals)
                check(ref["conditions"] == conds, f"conditions mismatch raw unit {path}: {ref['conditions']} != {conds}")
                # all Exec* lines; check exec_path appears as first token after prefix stripping
                exec_vals = []
                for sk, keys in sec.items():
                    for k, vals in keys.items():
                        if k.startswith("Exec"):
                            exec_vals.extend(vals)
                tokens = []
                fail_flag = False
                for v in exec_vals:
                    tok = v.strip().split(None, 1)[0] if v.strip() else ""
                    is_ignored = tok.startswith("-")
                    tok = tok.lstrip("-@:+!")
                    if tok.startswith("/"):
                        tokens.append(tok)
                        if tok == ref["exec_path"] and is_ignored:
                            fail_flag = True
                # resolution flag is defined as any ExecStart line starting with -
                resolution_flag = any(v.strip().startswith("-") for v in sec.get("Service", {}).get("ExecStart", []))
                check(state := (bool(ref["exec_path"] in tokens)), f"raw unit lacks exec path {path} {ref['exec_path']}")
                check(ref["failure_ignored_exec_prefix"] == resolution_flag,
                      f"failure ignored mismatch raw unit {path}")
                if ref["exec_path"] in tokens:
                    # check good
                    pass
                check(ref["sha256"] == sha_file(rawp), f"raw service sha mismatch {path}")
            elif ref["service_kind"] == "dbus-service":
                txt = rawp.read_text(encoding="utf-8")
                sec = parse_ini(txt)
                ex = (sec.get("D-BUS Service", {}).get("Exec") or [None])[0]
                check(ex is not None and ex.split()[0] == ref["exec_path"], f"raw dbus exec mismatch {path}")
                check(ref["exec"] == ex, f"raw dbus exec field mismatch {path}")
                check(ref.get("conditions") is None and ref.get("failure_ignored_exec_prefix") is None,
                      f"dbus reference conditions unexpected {path}")
                check(ref["sha256"] == sha_file(rawp), f"raw dbus sha mismatch {path}")
            else:
                err(f"unexpected service kind {ref['service_kind']}")
        # target-level conditions/activation computed
        expected_conds = [{
            "service_inventory_id": r["service_inventory_id"],
            "service_path": r["service_path"],
            "conditions": r["conditions"],
            "failure_ignored_exec_prefix": r.get("failure_ignored_exec_prefix", False),
        } for r in t["referencing_services"] if r.get("conditions")]
        check(t["conditions"] == expected_conds, f"target conditions mismatch {tp}")
        conditional = bool(expected_conds)
        check(t["conditional_activation"] == conditional, f"conditional_activation mismatch {tp}")
        if t["status"] == "resolved_provider_payload":
            expected_ctx = "conditional_provider_payload" if conditional else "unconditional_provider_payload"
            check(t["activation_context"] == expected_ctx, f"activation context mismatch {tp}")
        check(t["proven_absent_from_archive"] is False, f"proven absent unexpectedly true {tp}")
        check(t["absence_evidence"]["contents_index_available"] is False, f"contents index flag {tp}")
    # special targets /etc/rc.local and /etc/modules
    rc = target_by["/etc/rc.local"]
    check(rc["status"] == "conditional_admin_created" and rc["activation_context"] == "conditional_admin_created",
          "rc.local classification")
    check(rc["provider_inventory_ids"] == [] and len(rc["candidate_providers"]) == 0, "rc.local provider fields")
    check(rc["referencing_services"][0]["conditions"] == {"ConditionFileIsExecutable": ["/etc/rc.local"]},
          "rc.local condition raw")
    check(rc["absence_evidence"]["selected_payload_has_path"] is False, "rc.local selected present flag")
    check(rc["absence_evidence"]["inventory_binary_package_records_for_initscripts"] == [],
          "initscripts binary records unexpectedly present")
    decls = rc["absence_evidence"]["source_declarations"]
    check(any(v["declares_initscripts"] and "initscripts" in v["binary_field"] for v in decls.values()),
          "sysvinit source declaration missing initscripts")
    # verify inventory has no binary initscripts and source sysvinit declares it
    with gzip.open(INVENTORY / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        bin_initscripts = [json.loads(l)["id"] for l in f if '"package":"initscripts"' in l or '"package": "initscripts"' in l]
    check(not bin_initscripts, f"binary initscripts found in inventory {bin_initscripts}")
    with gzip.open(INVENTORY / "dist" / "source_inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        src_hits = []
        for line in f:
            if '"package":"sysvinit"' in line or '"package": "sysvinit"' in line:
                r = json.loads(line)
                b = r.get("fields", {}).get("Binary", "")
                if "initscripts" in [x.strip() for x in b.split(",")]:
                    src_hits.append(r["id"])
    check(src_hits, "sysvinit source declaration evidence missing")
    check("no binary package" in rc["evidence_notes"][0] or "initscripts" in rc["evidence_notes"][0],
          "rc.local evidence note")
    # summary/coverage consistency + gaps
    summ = rjson(SP_DIST / "summary.json")
    cov = rjson(SP_DIST / "coverage.json")
    counts = summ["counts"]
    status_counts = collections.Counter(t["status"] for t in resolutions["targets"])
    ctx_counts = collections.Counter(t["activation_context"] for t in resolutions["targets"])
    kind_counts = collections.Counter(t["kind"] for t in resolutions["targets"])
    check(counts["targets"] == 8 and counts["target_kinds"] == dict(sorted(kind_counts.items())), "summary target kinds")
    check(counts["target_statuses"] == dict(sorted(status_counts.items())), "summary target statuses")
    check(counts["target_activation_contexts"] == dict(sorted(ctx_counts.items())), "summary activation contexts")
    check(counts["resolved_provider_payload"] == 6 and counts["conditional_admin_created"] == 1
          and counts["conditional_site_local_unresolved"] == 1, "summary status counts")
    check(counts["proven_absent_unresolved"] == 0 and counts["unresolved_not_proven_absent"] == 1
          and counts["paths_proven_absent_from_archive"] == 0, "absence flags counts")
    check(counts["provider_packages"] == 7 and counts["provider_payload_files"] == 542
          and counts["provider_deb_bytes"] == 2277108, "provider totals")
    check(counts["provider_payload_file_types"] == {"regular": 508, "symlink": 34}, "provider file type counts")
    check(summ["inputs"] == bl["inputs"], "summary inputs differ from build.lock inputs")
    check(counts["licenses"]["copyright_files"] == 6 and counts["licenses"]["packages_with_direct_copyright"] == 6
          and counts["licenses"]["packages_with_resolved_copyright"] == 7
          and counts["licenses"]["common_license_references_unresolved_in_baseline"] == [], "summary license counts")
    gap_ids = [g["id"] for g in cov["gaps"]]
    check(gap_ids == ["E-GAP-CONTENTS-01", "E-GAP-ABSENCE-01", "E-GAP-PROVIDER-CLOSURE-01",
                      "E-GAP-BEHAVIOR-01", "E-GAP-LICENSE-01"], f"gap ids {gap_ids}")
    check(cov["metrics"]["provider_packages"] == 7 and cov["metrics"]["targets"] == 8
          and cov["metrics"]["provider_payload_files"] == 542 and cov["metrics"]["behavioral_tests_executed"] is False,
          "coverage metrics")
    check(cov["package_code_executed"] is False and cov["metrics"]["licenses"] == counts["licenses"], "coverage flags")
    for gid in gap_ids:
        check(gid in (SP / "GAPS.md").read_text(), f"GAPS.md missing {gid}")
    note(f"14/14 baseline unresolved Exec refs covered exactly {expected_counts}; six executable providers: "
         f"{kinds}; /etc/rc.local=1 conditional_admin; /etc/modules=config_link not an Exec ref")
    return kinds


def check_dependency_closure_limitations(prov, base, records):
    print("== static executable dependency limitations ==")
    by_path = {}
    for d in list(prov.iterdir()) + list(base.iterdir()):
        # skip files; map dirname to iid
        if not d.is_dir():
            continue
        # build minimal path index from actual extracted files (regular/symlink)
        pass
    # use published payload indexes to compute union path resolution
    files = rjsonl_gz(BASELINE / "dist" / "files.jsonl.gz")
    payload = rjsonl_gz(SP_DIST / "payload_index.jsonl.gz")
    union = {}
    for f in files:
        union.setdefault(f["path"], []).append(f)
    for f in payload:
        union.setdefault(f["path"], []).append(f)
    resolve = make_resolver(union)
    def present(path):
        rp = resolve(path)
        return bool(rp and any(x["type"] in ("regular", "hardlink") for x in union.get(rp, []))), rp
    exe_map = [
        ("/bin/kill", "/usr/bin/kill"),
        ("/usr/bin/gjs", "/usr/bin/gjs-console"),
        ("/usr/bin/gnome-extensions-app", "/usr/bin/gnome-extensions-app"),
        ("/usr/sbin/agetty", "/usr/sbin/agetty"),
        ("/usr/bin/kmod", "/usr/bin/kmod"),
        ("/usr/sbin/quotaon", "/usr/sbin/quotaon"),
    ]
    missing_by_exe = {}
    for target, resolved in exe_map:
        p = (prov / next(d.name for d in prov.iterdir() if d.name.endswith("__amd64") and (d / resolved.lstrip("/")).exists())) / resolved.lstrip("/")
        data = p.read_bytes()
        if data[:4] != b"\x7fELF":
            # shell script deps
            missing = []
            for dep in ("/bin/sh", "/usr/bin/gjs", "/usr/share/gnome-shell/org.gnome.Extensions"):
                ok, rp = present(dep)
                if not ok:
                    missing.append((dep, rp))
            missing_by_exe[target] = missing
            continue
        out = run(["readelf", "-d", "-W", str(p)]).stdout.decode()
        needed = re.findall(r"\(NEEDED\)\s+Shared library: \[(.*?)\]", out)
        missing = []
        for lib in needed:
            ok, rp = present(lib if lib.startswith("/") else "/usr/lib/x86_64-linux-gnu/" + lib)
            if not ok:
                missing.append((lib, rp))
        missing_by_exe[target] = missing
    for target, missing in missing_by_exe.items():
        note(f"static dependency check {target}: missing NEEDED/script deps in combined baseline+providers = {missing}")
    all_missing = sorted({m[0] for v in missing_by_exe.values() for m in v})
    check(all_missing == ["libgjs.so.0"], f"unexpected provider dependency gaps {all_missing}")
    finding(f"provider closure limitation confirmed: /usr/bin/gjs -> gjs-console NEEDED libgjs.so.0 is absent from combined baseline+provider payloads; shell provider gnome-extensions-app dependencies (/bin/sh, /usr/bin/gjs, /usr/share/gnome-shell/org.gnome.Extensions) are present")


def check_no_package_execution():
    print("== no package code execution scan ==")
    forbidden_mod = {"subprocess", "pty", "multiprocessing"}
    forbidden_attr = {"system", "popen", "execv", "execvp", "execve", "execl", "execlp"}
    for p in sorted((SP / "scripts").glob("*.py")) + sorted((SP / "tests").glob("*.py")):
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
            check("dpkg-deb" not in src and "dpkg-query" not in src, f"{p.name} mentions dpkg tool")
    check(not list(SP.rglob("__pycache__")) and not list(SP.rglob("*.pyc")), "__pycache__/pyc in service-providers")
    note("service-providers scripts/tests AST scan: no subprocess/pty/exec/extractall/dpkg tools; no pycache")


def main() -> int:
    base = _private_tmp_base()
    bl, lock, selection, targets, records, lock_by = check_locks_and_inputs()
    resolutions = rjson(SP_DIST / "resolutions.json")
    providers = rjsonl_gz(SP_DIST / "providers.jsonl.gz")
    payload = rjsonl_gz(SP_DIST / "payload_index.jsonl.gz")
    licenses = rjsonl_gz(SP_DIST / "licenses.jsonl.gz")
    summary = rjson(SP_DIST / "summary.json")
    scratch = Path(tempfile.mkdtemp(prefix="verify-services-", dir=str(base)))
    os.chmod(scratch, 0o700)
    tempfile.tempdir = str(scratch)
    for _key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[_key] = str(scratch)
    try:
        prov, base_ex = extract_scratch(scratch, lock_by)
        resolved_modules = check_baseline_absence_and_reconciliation(prov, base_ex, lock_by, targets, resolutions)
        actual_all, payload_by = check_provider_payloads(prov, providers, payload, licenses, lock_by, selection)
        kinds = check_resolutions_and_references(prov, base_ex, resolutions, summary, targets, records, bl)
        check_dependency_closure_limitations(prov, base_ex, records)
        check_no_package_execution()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        note(f"private scratch removed: {scratch}")
    print("\nSERVICE-PROVIDERS VERIFY:", "PASS" if not ERRORS else f"FAIL ({len(ERRORS)} errors)")
    if FINDINGS:
        print("RESIDUALS:")
        for f in FINDINGS:
            print("-", f)
    return 1 if ERRORS else 0


if __name__ == "__main__":
    raise SystemExit(main())
