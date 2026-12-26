#!/usr/bin/env python3
"""Fetch/verify pinned Ubuntu .debs selected by compatibility/selection.json.

Every downloaded .deb is authenticated against the SHA-256 and byte size in an
exact record of inventory/dist/inventory.jsonl.gz. The inventory's own signed
archive input is pinned by inventory/sources.lock.json and inventory/dist/build.lock.json.

No package code is executed. --download only downloads missing or mismatched debs
from the pinned snapshot URL into compatibility/primary/debs/.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import shutil
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INVENTORY = ROOT.parent / "inventory"
SELECTION_PATH = ROOT / "selection.json"
LOCK_PATH = ROOT / "debs.lock.json"
DEBS_DIR = ROOT / "primary" / "debs"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_record_sha256(record: dict) -> str:
    payload = json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return sha256_bytes(payload)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: dict) -> None:
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_bytes(data)


def verify_inventory(inventory_dir: Path) -> dict:
    """Verify the inventory build lock identity and the exact binary index hash."""
    sources_lock_path = inventory_dir / "sources.lock.json"
    build_lock_path = inventory_dir / "dist" / "build.lock.json"
    index_path = inventory_dir / "dist" / "inventory.jsonl.gz"
    for p in (sources_lock_path, build_lock_path, index_path):
        if not p.is_file():
            raise RuntimeError(f"missing inventory input {p}")
    sources_lock = read_json(sources_lock_path)
    build_lock = read_json(build_lock_path)
    sources_sha = sha256_file(sources_lock_path)
    if build_lock.get("input_lock_sha256") != sources_sha:
        raise RuntimeError("inventory build.lock input_lock_sha256 does not match sources.lock.json")
    expected = build_lock.get("outputs", {}).get("inventory")
    if not expected:
        raise RuntimeError("inventory build.lock has no inventory output entry")
    actual_sha = sha256_file(index_path)
    actual_bytes = index_path.stat().st_size
    if actual_sha != expected["sha256"] or actual_bytes != expected["bytes"]:
        raise RuntimeError("inventory.jsonl.gz does not match inventory build.lock")
    target = build_lock["target"]
    if sources_lock.get("target") != target:
        raise RuntimeError("inventory build.lock target differs from sources.lock.json")
    return {
        "sources_lock": sources_lock,
        "sources_lock_sha256": sources_sha,
        "build_lock": build_lock,
        "build_lock_sha256": sha256_file(build_lock_path),
        "index_sha256": actual_sha,
        "index_bytes": actual_bytes,
        "target": target,
    }


def load_selection(path: Path = SELECTION_PATH) -> dict:
    selection = read_json(path)
    if selection.get("schema") != 1 or selection.get("type") != "compatibility_selection":
        raise RuntimeError("unexpected selection schema/type")
    seen_ids = set()
    seen_packages = set()
    allowed = set(selection.get("categories", []))
    for entry in selection.get("packages", []):
        iid = entry.get("inventory_id", "")
        pkg = entry.get("package", "")
        if not pkg or iid.split("|", 1)[0] != pkg:
            raise RuntimeError(f"selection entry package/id mismatch: {entry!r}")
        if iid in seen_ids or pkg in seen_packages:
            raise RuntimeError(f"duplicate selection entry: {iid}")
        if not entry.get("categories") or not set(entry["categories"]) <= allowed:
            raise RuntimeError(f"bad categories for {iid}")
        seen_ids.add(iid)
        seen_packages.add(pkg)
    if not selection.get("packages"):
        raise RuntimeError("empty selection")
    return selection


def load_selected_records(inventory_dir: Path, selection: dict) -> dict[str, dict]:
    wanted = {e["inventory_id"] for e in selection["packages"]}
    records: dict[str, dict] = {}
    index_path = inventory_dir / "dist" / "inventory.jsonl.gz"
    with gzip.open(index_path, "rt", encoding="utf-8") as f:
        for line in f:
            # Cheap prefilter before JSON parsing.
            if "|" not in line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"malformed inventory JSONL line: {exc}") from exc
            if rec.get("id") in wanted:
                records[rec["id"]] = rec
                if len(records) == len(wanted):
                    break
    missing = sorted(wanted - set(records))
    if missing:
        raise RuntimeError(f"selected inventory records missing: {missing}")
    return records


def build_entries(inventory_dir: Path) -> tuple[dict, list[dict], dict]:
    info = verify_inventory(inventory_dir)
    selection = load_selection()
    records = load_selected_records(inventory_dir, selection)
    snapshot_url = info["target"]["snapshot_url"].rstrip("/")
    used_basenames: dict[str, str] = {}
    entries = []
    for sel in sorted(selection["packages"], key=lambda e: e["inventory_id"]):
        iid = sel["inventory_id"]
        rec = records[iid]
        pkg, version, arch = rec["package"], rec["version"], rec["architecture"]
        if iid != f"{pkg}|{version}|{arch}":
            raise RuntimeError(f"inventory id mismatch for {iid}")
        if sel["package"] != pkg:
            raise RuntimeError(f"selection package mismatch for {iid}")
        filename = rec.get("filename")
        sha = rec.get("sha256")
        size = rec.get("size_bytes")
        if not filename or not sha or not isinstance(size, int):
            raise RuntimeError(f"inventory record {iid} lacks filename/sha256/size")
        origins = rec.get("origins") or []
        matching = [
            o for o in origins
            if o.get("filename") == filename and o.get("sha256") == sha
        ]
        if not matching:
            raise RuntimeError(f"inventory record {iid} origins do not bind canonical filename/sha256")
        origin = matching[0]
        basename = Path(filename).name
        if basename in used_basenames:
            raise RuntimeError(
                f"deb basename collision {basename!r}: {used_basenames[basename]} and {iid}"
            )
        used_basenames[basename] = iid
        entries.append({
            "inventory_id": iid,
            "inventory_record_sha256": canonical_record_sha256(rec),
            "package": pkg,
            "version": version,
            "architecture": arch,
            "categories": sorted(sel["categories"]),
            "source": rec.get("source"),
            "inventory_filename": filename,
            "inventory_sha256": sha,
            "inventory_size_bytes": size,
            "section": rec.get("section"),
            "priority": rec.get("priority"),
            "origins": sorted(origins, key=lambda o: (o["suite"], o["component"])),
            "selected_origin": origin,
            "url": f"{snapshot_url}/{filename.lstrip('/')}",
            "deb_path": f"primary/debs/{basename}",
        })
    inputs = {
        "inventory_sources_lock": {
            "path": "inventory/sources.lock.json",
            "sha256": info["sources_lock_sha256"],
        },
        "inventory_index": {
            "path": "inventory/dist/inventory.jsonl.gz",
            "sha256": info["index_sha256"],
            "bytes": info["index_bytes"],
        },
        "selection": {
            "path": "selection.json",
            "sha256": sha256_file(SELECTION_PATH),
        },
    }
    return info, entries, inputs


def verify_deb_file(path: Path, entry: dict, root: Path = ROOT) -> None:
    # `root` is retained for API symmetry; callers may verify a temp copy as well.
    if not path.is_file():
        raise RuntimeError(f"missing deb {entry['deb_path']} for {entry['inventory_id']}")
    actual_size = path.stat().st_size
    if actual_size != entry["inventory_size_bytes"]:
        raise RuntimeError(
            f"size mismatch for {entry['deb_path']}: {actual_size} != {entry['inventory_size_bytes']}"
        )
    actual_sha = sha256_file(path)
    if actual_sha != entry["inventory_sha256"] or actual_sha != entry["selected_origin"]["sha256"]:
        raise RuntimeError(
            f"sha256 mismatch for {entry['deb_path']}: {actual_sha} != {entry['inventory_sha256']}"
        )


def download_deb(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "bloodos-compatibility-fetch/1"})
    try:
        with urllib.request.urlopen(req, timeout=180) as response, tmp.open("wb") as out:
            shutil.copyfileobj(response, out)
        tmp.replace(dest)
    finally:
        if tmp.exists():
            tmp.unlink()


def verify_or_fetch(inventory_dir: Path = DEFAULT_INVENTORY, download: bool = False,
                    write_lock: bool = True) -> dict:
    info, entries, inputs = build_entries(inventory_dir)
    # Ensure all base files are hash-verified; download missing/mismatched only on --download.
    for entry in entries:
        path = ROOT / entry["deb_path"]
        ok = path.is_file()
        if ok:
            ok = (path.stat().st_size == entry["inventory_size_bytes"]
                  and sha256_file(path) == entry["inventory_sha256"])
        if not ok:
            if not download:
                raise RuntimeError(
                    f"deb missing or hash-mismatched: {entry['deb_path']} (run with --download)"
                )
            download_deb(entry["url"], path)
        verify_deb_file(path, entry)

    lock = {
        "schema": 1,
        "type": "compatibility_deb_lock",
        "target": info["target"],
        "inputs": inputs,
        "package_count": len(entries),
        "total_bytes": sum(e["inventory_size_bytes"] for e in entries),
        "packages": entries,
    }
    if write_lock:
        if LOCK_PATH.exists() and not download:
            existing = read_json(LOCK_PATH)
            if existing != lock:
                raise RuntimeError("debs.lock.json differs from verified selection/inventory")
        else:
            write_json(LOCK_PATH, lock)
    return lock


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true",
                        help="download missing/mismatched selected debs from pinned URLs")
    parser.add_argument("--inventory-dir", type=Path, default=DEFAULT_INVENTORY)
    args = parser.parse_args()
    try:
        lock = verify_or_fetch(args.inventory_dir, download=args.download)
    except Exception as exc:
        print(f"compatibility fetch verification failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"verified {lock['package_count']} debs ({lock['total_bytes']} bytes); "
        f"lock={'debs.lock.json'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
