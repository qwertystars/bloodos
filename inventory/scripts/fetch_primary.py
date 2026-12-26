#!/usr/bin/env python3
"""Fetch and verify the pinned primary inputs for the BloodOS Ubuntu inventory.

Trust boundary: archive metadata is cryptographically authenticated (gpgv InRelease ->
signed Release checksums -> Packages/Sources; gpgv detached SHA256SUMS over CD images).
The five manifest/list side files are NOT individually signed; they are HTTPS-retrieved
and frozen only by the repo-local unsigned lock SHA-256 (see PROVENANCE.md).

The authoritative record is inventory/sources.lock.json. In strict/default mode this
script verifies every raw file already present against that lock and the signature/
checksum chain above. With --download it fetches missing files from the pinned snapshot/
URLs first. --bootstrap writes a new lock after verifying the signature/checksum chain;
it is only for deliberately moving the pinned snapshot.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import lzma
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

INVENTORY = Path(__file__).resolve().parent.parent
LOCK_PATH = INVENTORY / "sources.lock.json"
KEYRING_REL = "primary/keys/ubuntu-archive-keyring.gpg"
KEYRING_HOST = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
EXPECTED_ARCHIVE_KEY = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
EXPECTED_CD_KEY = "843938DF228D22F7B3742BC0D94AA3F0EFE21092"

ARCHITECTURE = "amd64"
EXPECTED_TARGET = {
    "distribution": "Ubuntu",
    "release_name": "26.04.1 LTS (Resolute Raccoon)",
    "point_release": "26.04.1",
    "version_id": "26.04",
    "codename": "resolute",
    "architecture": ARCHITECTURE,
    "kernel_architecture": "x86_64",
    "snapshot": "2026-12-26T07:15:00Z",
    "snapshot_key": "20261226T071500Z",
    "snapshot_url": "https://snapshot.ubuntu.com/ubuntu/20261226T071500Z",
    "cdimage_url": "https://releases.ubuntu.com/26.04",
    "source_host_note": "Ubuntu 26.04.1 LTS amd64 host; repository snapshot pinned at 07:15Z after the 2026-12-26 05:38Z updates/security publication.",
}
SUITES = ["resolute", "resolute-updates", "resolute-security", "resolute-backports"]
COMPONENTS = ["main", "restricted", "universe", "multiverse"]
INDEXES = {
    "binary": "binary-amd64/Packages.xz",
    "source": "source/Sources.xz",
}
CD_FILES = [
    "SHA256SUMS",
    "SHA256SUMS.gpg",
    "ubuntu-26.04.1-desktop-amd64.manifest",
    "ubuntu-26.04.1-desktop-amd64.list",
    "ubuntu-26.04.1-live-server-amd64.manifest",
    "ubuntu-26.04.1-live-server-amd64.list",
    "ubuntu-26.04.1-wsl-amd64.manifest",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def make_spec() -> dict:
    return {
        "schema": 1,
        "target": dict(EXPECTED_TARGET),
        "signing": {
            "archive_keyring": KEYRING_REL,
            "archive_key_fingerprint": EXPECTED_ARCHIVE_KEY,
            "cd_key_fingerprint": EXPECTED_CD_KEY,
            "keyring_host_source": str(KEYRING_HOST),
            "keyring_deb_package": "ubuntu-keyring 2023.11.28.1build1",
        },
        "suites": SUITES,
        "components": COMPONENTS,
        "indexes": INDEXES,
        "cd_files": CD_FILES,
        # Bootstrap seed declares the fixed expected entry bindings (without
        # hashes yet); planned_entries() supplies a fresh list each call.
        "files": planned_entries(),
    }


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeError(f"duplicate JSON key {key!r} in sources lock")
        result[key] = value
    return result


def load_lock_file(path: Path = LOCK_PATH) -> dict:
    require_path = Path(path)
    if not require_path.is_file():
        raise RuntimeError(f"missing sources lock: {require_path}")
    try:
        return json.loads(require_path.read_text(), object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"malformed sources lock {require_path}: {exc}") from exc


def validate_baseline_scope(lock: dict) -> None:
    """Enforce the exact pinned baseline scope independently of lock-supplied lists.

    Expected suites, components, amd64 index paths, target metadata, and media paths
    come from the module constants/planned_entries(), not from the supplied lock.
    """
    if not isinstance(lock, dict):
        raise RuntimeError("sources lock is not a JSON object")
    target = lock.get("target")
    if not isinstance(target, dict):
        raise RuntimeError("lock target scope missing or malformed")
    for field, expected in EXPECTED_TARGET.items():
        actual = target.get(field)
        if actual != expected:
            raise RuntimeError(
                f"lock target {field} mismatch with expected baseline: {actual!r} != {expected!r}"
            )
    scope_fields = (
        ("suites", "suite", SUITES),
        ("components", "component", COMPONENTS),
        ("indexes", "index", INDEXES),
        ("cd_files", "media cd_files side-file", CD_FILES),
    )
    for field, label, expected in scope_fields:
        actual = lock.get(field)
        if actual != expected:
            raise RuntimeError(
                f"lock {label} scope mismatch with expected baseline: expected {expected!r}, got {actual!r}"
            )
    files = lock.get("files")
    if not isinstance(files, list):
        raise RuntimeError("lock file entries scope missing or not a list")
    expected_entries = planned_entries()
    expected_by_path = {entry["path"]: entry for entry in expected_entries}
    seen_paths: set[str] = set()
    for index, entry in enumerate(files):
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise RuntimeError(f"lock file entry {index} malformed in scope")
        path = entry["path"]
        if path in seen_paths:
            raise RuntimeError(f"lock duplicate file entry path in scope: {path}")
        seen_paths.add(path)
        expected = expected_by_path.get(path)
        if expected is None:
            raise RuntimeError(f"lock unexpected file path in scope: {path}")
        if entry.get("kind") != expected["kind"]:
            raise RuntimeError(
                f"lock file binding mismatch for {path}: expected kind {expected['kind']!r}, "
                f"got {entry.get('kind')!r}"
            )
        for binding_key in ("suite", "component", "name", "architecture"):
            expected_value = expected.get(binding_key)
            actual_value = entry.get(binding_key)
            if expected_value is not None:
                if actual_value != expected_value:
                    raise RuntimeError(
                        f"lock file binding mismatch for {path}: expected {binding_key} "
                        f"{expected_value!r}, got {actual_value!r}"
                    )
            elif binding_key in entry and actual_value not in (None, ""):
                raise RuntimeError(
                    f"lock file binding mismatch for {path}: unexpected {binding_key} "
                    f"{actual_value!r} for expected baseline"
                )
    missing_paths = sorted(set(expected_by_path) - seen_paths)
    if missing_paths:
        raise RuntimeError(
            f"lock missing expected file path(s) in scope ({len(missing_paths)}): {missing_paths!r}"
        )
    if len(files) != len(expected_entries):
        raise RuntimeError(
            f"lock file entry count mismatch with expected baseline: "
            f"{len(files)} != {len(expected_entries)}"
        )


def url_for(entry: dict, target: dict) -> str:
    snap = target["snapshot_url"]
    if entry["kind"] in {"archive-inrelease", "archive-release", "archive-binary-index", "archive-source-index"}:
        suite = entry["suite"]
        if entry["kind"] == "archive-inrelease":
            return f"{snap}/dists/{suite}/InRelease"
        if entry["kind"] == "archive-release":
            return f"{snap}/dists/{suite}/Release"
        if entry["kind"] == "archive-binary-index":
            return f"{snap}/dists/{suite}/{entry['component']}/binary-amd64/Packages.xz"
        return f"{snap}/dists/{suite}/{entry['component']}/source/Sources.xz"
    if entry["kind"] == "cd-file":
        return f"{target['cdimage_url']}/{entry['name']}"
    if entry["kind"] == "keyring":
        return ""
    raise ValueError(f"unknown kind {entry['kind']}")


def planned_entries() -> list[dict]:
    entries = [{"path": KEYRING_REL, "kind": "keyring", "name": "ubuntu-archive-keyring.gpg"}]
    for suite in SUITES:
        entries.append({"path": f"primary/archive/{suite}/InRelease", "kind": "archive-inrelease", "suite": suite})
        entries.append({"path": f"primary/archive/{suite}/Release", "kind": "archive-release", "suite": suite})
        for component in COMPONENTS:
            entries.append({
                "path": f"primary/archive/{suite}/{component}/binary-amd64/Packages.xz",
                "kind": "archive-binary-index", "suite": suite, "component": component,
            })
            entries.append({
                "path": f"primary/archive/{suite}/{component}/source/Sources.xz",
                "kind": "archive-source-index", "suite": suite, "component": component,
            })
    for name in CD_FILES:
        entries.append({"path": f"primary/cdimage/{name}", "kind": "cd-file", "name": name})
    return entries


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "bloodos-inventory-fetch/1"})
    with urllib.request.urlopen(req, timeout=180) as response, tmp.open("wb") as out:
        shutil.copyfileobj(response, out)
    tmp.replace(dest)


def gpg_verify(keyring: Path, data: Path, sig: Path | None = None) -> str:
    """Verify a clearsigned or detached signature, returning the signing key fingerprint."""
    cmd = ["gpgv", "--keyring", str(keyring)]
    if sig is not None:
        cmd.append(str(sig))
    cmd.append(str(data))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    output = proc.stdout + proc.stderr
    if proc.returncode != 0 or "Good signature" not in output:
        raise RuntimeError(f"gpgv verification failed for {data}: {output.strip()}")
    match = re.search(r"using RSA key ([0-9A-F]{40})", output)
    if not match:
        raise RuntimeError(f"could not identify signing key for {data}: {output.strip()}")
    return match.group(1)


def clearsigned_body(inrelease: Path) -> bytes:
    data = inrelease.read_bytes()
    start = data.find(b"\n\n")
    marker = b"\n-----BEGIN PGP SIGNATURE-----"
    end = data.find(marker)
    if start < 0 or end < 0 or end <= start:
        raise RuntimeError(f"malformed InRelease {inrelease}")
    return data[start + 2:end].rstrip(b"\n")


def parse_release_checksums(release_text: str) -> dict[str, dict[str, dict]]:
    sections: dict[str, dict[str, dict]] = {}
    current = None
    for line in release_text.splitlines():
        if not line.strip():
            current = None
            continue
        if line and not line[0].isspace() and line.endswith(":"):
            label = line[:-1]
            if label in {"MD5Sum", "SHA1", "SHA256", "SHA512"}:
                current = label
                sections.setdefault(current, {})
            else:
                current = None
            continue
        if current:
            parts = line.split()
            if len(parts) >= 3:
                digest, size, name = parts[0], parts[1], parts[-1]
                sections[current][name] = {"hash": digest.lower(), "bytes": int(size)}
    return sections


def verify_release_chain(lock: dict, verify_files: bool = True, inv: Path = INVENTORY) -> dict:
    """Verify all local primary files against lock and the signed archive chain."""
    validate_baseline_scope(lock)
    target = lock["target"]
    entries = lock["files"]
    by_path = {e["path"]: e for e in entries}
    keyring = inv / KEYRING_REL
    if not keyring.exists():
        raise RuntimeError(f"missing keyring {keyring}")
    keyring_sha = sha256_file(keyring)
    expected_keyring = by_path[KEYRING_REL]["sha256"]
    if keyring_sha != expected_keyring:
        raise RuntimeError("keyring sha256 does not match lock")

    checked_hashes = 0
    if verify_files:
        for e in entries:
            p = inv / e["path"]
            if not p.exists():
                raise RuntimeError(f"missing primary file {e['path']}; run with --download")
            if e["sha256"] and sha256_file(p) != e["sha256"]:
                raise RuntimeError(f"sha256 mismatch for {e['path']}")
            if e["bytes"] and p.stat().st_size != e["bytes"]:
                raise RuntimeError(f"size mismatch for {e['path']}")
            checked_hashes += 1

    verified = {"archive_suites": {}, "cdimage": {}}
    for suite in SUITES:
        inrelease = inv / f"primary/archive/{suite}/InRelease"
        release = inv / f"primary/archive/{suite}/Release"
        fingerprint = gpg_verify(keyring, inrelease)
        if fingerprint != lock["signing"]["archive_key_fingerprint"]:
            raise RuntimeError(f"unexpected archive key for {suite}: {fingerprint}")
        signed_body = clearsigned_body(inrelease)
        release_bytes = release.read_bytes()
        if signed_body != release_bytes.rstrip(b"\n"):
            raise RuntimeError(f"Release does not match signed InRelease body for {suite}")
        checksums = parse_release_checksums(signed_body.decode("utf-8"))
        if "SHA256" not in checksums:
            raise RuntimeError(f"InRelease for {suite} has no SHA256 section")
        verified_indexes = []
        for component in COMPONENTS:
            for kind, idx_rel in INDEXES.items():
                rel = f"{component}/{idx_rel}"
                expected = checksums["SHA256"].get(rel)
                if expected is None:
                    raise RuntimeError(f"InRelease for {suite} lacks {rel}")
                p = inv / f"primary/{'archive'}/{suite}/{rel}"
                actual = sha256_file(p)
                if actual != expected["hash"] or p.stat().st_size != expected["bytes"]:
                    raise RuntimeError(f"signed checksum mismatch for {suite}/{rel}")
                verified_indexes.append({"path": f"primary/archive/{suite}/{rel}", "sha256": actual, "bytes": expected["bytes"]})
        verified["archive_suites"][suite] = {
            "key_fingerprint": fingerprint,
            "release_sha256": hashlib.sha256(release_bytes).hexdigest(),
            "indexes": len(verified_indexes),
        }

    sha_file = inv / "primary/cdimage/SHA256SUMS"
    sig_file = inv / "primary/cdimage/SHA256SUMS.gpg"
    fp = gpg_verify(keyring, sha_file, sig_file)
    if fp != lock["signing"]["cd_key_fingerprint"]:
        raise RuntimeError(f"unexpected CD signing key: {fp}")
    iso_hashes = {}
    for line in sha_file.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        iso_hashes[name.strip().lstrip("*")] = digest
    cd_checks = {}
    for name in CD_FILES:
        p = inv / "primary/cdimage" / name
        if name in iso_hashes:
            actual = sha256_file(p)
            if actual != iso_hashes[name]:
                raise RuntimeError(f"signed SHA256SUMS mismatch for {name}")
            method = "ubuntu-cdimage-signed-sha256sums"
        elif name in {"SHA256SUMS", "SHA256SUMS.gpg"}:
            method = "ubuntu-cdimage-detached-signature"
        else:
            # Manifests/lists are published beside the signed images but are not
            # individually listed in SHA256SUMS. Their lock hash is the only
            # cryptographic freeze; verify against archive indexes after build.
            method = "https-and-lock-sha256-only"
        cd_checks[name] = {"sha256": sha256_file(p), "authentication": method}
    verified["cdimage"] = {"key_fingerprint": fp, "files": cd_checks}
    verified["hashes_checked"] = checked_hashes
    return verified


def bootstrap(lock: dict) -> dict:
    # Preflight the fixed baseline scope before any keyring copy, directory
    # creation, network download, or lock file write.
    validate_baseline_scope(lock)
    target = lock["target"]
    inv = INVENTORY
    keyring = inv / KEYRING_REL
    keyring.parent.mkdir(parents=True, exist_ok=True)
    if not keyring.exists():
        if not KEYRING_HOST.exists():
            raise RuntimeError(f"missing host keyring {KEYRING_HOST}")
        shutil.copy2(KEYRING_HOST, keyring)

    planned = planned_entries()
    for e in planned:
        e["url"] = url_for(e, target)
        dest = inv / e["path"]
        if not dest.exists():
            print(f"fetch {e['url']}")
            download(e["url"], dest)

    # Authenticate archive chain before freezing hashes in the lock.
    temp_lock = {"target": target, "signing": lock["signing"], "suites": lock["suites"], "components": lock["components"], "indexes": lock["indexes"], "files": []}
    for e in planned:
        p = inv / e["path"]
        e["sha256"] = sha256_file(p)
        e["bytes"] = p.stat().st_size
        temp_lock["files"].append({**e})
    # First signature pass uses only actual keyring and files, before lock sha list.
    keyring = inv / KEYRING_REL
    for suite in SUITES:
        inrelease = inv / f"primary/archive/{suite}/InRelease"
        fp = gpg_verify(keyring, inrelease)
        if fp != lock["signing"]["archive_key_fingerprint"]:
            raise RuntimeError(f"unexpected archive key {fp}")
        body = clearsigned_body(inrelease)
        release = inv / f"primary/archive/{suite}/Release"
        if body != release.read_bytes().rstrip(b"\n"):
            raise RuntimeError(f"Release body mismatch {suite}")
        checks = parse_release_checksums(body.decode())["SHA256"]
        for component in COMPONENTS:
            for idx in INDEXES.values():
                rel = f"{component}/{idx}"
                p = inv / f"primary/archive/{suite}/{rel}"
                if sha256_file(p) != checks[rel]["hash"] or p.stat().st_size != checks[rel]["bytes"]:
                    raise RuntimeError(f"index checksum mismatch {suite}/{rel}")
    cd_fp = gpg_verify(keyring, inv / "primary/cdimage/SHA256SUMS", inv / "primary/cdimage/SHA256SUMS.gpg")
    if cd_fp != lock["signing"]["cd_key_fingerprint"]:
        raise RuntimeError(f"unexpected CD key {cd_fp}")

    lock["files"] = temp_lock["files"]
    validate_baseline_scope(lock)
    return lock


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true", help="download missing locked files from pinned URLs")
    ap.add_argument("--bootstrap", action="store_true", help="bootstrap/refresh lock after verifying signatures/checksums (side files are lock-only)")
    ap.add_argument("--no-hash-check", action="store_true", help="skip verifying raw files against lock before chain verification")
    args = ap.parse_args()
    inv = INVENTORY
    if args.bootstrap:
        lock = make_spec()
        lock = bootstrap(lock)
        LOCK_PATH.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
        print(f"wrote {LOCK_PATH.relative_to(inv)} with {len(lock['files'])} files")
        return 0

    lock = load_lock_file(LOCK_PATH)
    validate_baseline_scope(lock)
    if args.download:
        entries_by_path = {e["path"]: e for e in lock["files"]}
        for expected in planned_entries():
            e = entries_by_path[expected["path"]]
            dest = inv / expected["path"]
            if not dest.exists() or sha256_file(dest) != e["sha256"]:
                if not e.get("url"):
                    raise RuntimeError(f"no URL for {e['path']}")
                print(f"fetch {e['url']}")
                download(e["url"], dest)
    verified = verify_release_chain(lock, verify_files=not args.no_hash_check)
    print(json.dumps({
        "status": "verified",
        "target": f"{lock['target']['release_name']} {lock['target']['architecture']}",
        "snapshot": lock["target"]["snapshot"],
        "files_checked": verified["hashes_checked"],
        "suites": {k: {"key": v["key_fingerprint"], "indexes": v["indexes"]} for k, v in verified["archive_suites"].items()},
        "cd_key": verified["cdimage"]["key_fingerprint"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
