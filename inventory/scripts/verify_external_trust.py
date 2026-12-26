#!/usr/bin/env python3
"""Verify repository signatures against an independently OS-provisioned Ubuntu keyring.

This is a separate, offline command that complements fetch_primary.py's repo-local
verification boundary. It fails closed if the external keyring, removed-key file,
provenance manifest, or dpkg package provenance is missing or mismatched. It never
falls back to the repository keyring/lock as the source of trust.

Trust root for this check: the Ubuntu OS package `ubuntu-keyring` installed in the
host package database (`/var/lib/dpkg/status`, package-owned `.list`/`.md5sums`, and
`/usr/share/keyrings/ubuntu-{archive,archive-removed-keys}.gpg`), with explicit pinned
provenance in inventory/trust/external-anchor.json. A lock hash is not a signature;
unsigned manifest/list side files remain lock-only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
INVENTORY = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS_DIR))
import fetch_primary  # noqa: E402

PROVENANCE_PATH = INVENTORY / "trust" / "external-anchor.json"
PROVENANCE_TYPE = "external_trust_anchor_provenance"


def file_hashes(path: Path) -> tuple[bytes, str, str]:
    data = path.read_bytes()
    return data, hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()


def sha256_file(path: Path) -> str:
    return file_hashes(path)[1]


def require_file(path: Path, label: str) -> None:
    if not path.exists():
        raise RuntimeError(f"missing {label}: {path}")
    if not path.is_file():
        raise RuntimeError(f"{label} is not a regular file: {path}")


def load_provenance(path: Path) -> dict:
    require_file(path, "external anchor provenance")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"malformed external anchor provenance {path}: {exc}") from exc
    if data.get("schema") != 1 or data.get("type") != PROVENANCE_TYPE:
        raise RuntimeError(f"unexpected external anchor provenance schema/type in {path}")
    return data


def parse_md5sums(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise RuntimeError(f"malformed dpkg md5sums line in {path}: {line!r}")
        result[parts[1].strip().lstrip("/")] = parts[0].lower()
    return result


def parse_file_list(path: Path) -> set[str]:
    return {line.strip().lstrip("/") for line in path.read_text().splitlines() if line.strip()}


def parse_dpkg_status_package(path: Path, package: str) -> dict:
    current: dict[str, str] = {}
    key: str | None = None

    def finish() -> dict | None:
        return current if current.get("Package") == package else None

    for raw in path.read_text().splitlines():
        if not raw.strip():
            found = finish()
            if found:
                return found
            current = {}
            key = None
            continue
        if raw[0] in (" ", "\t"):
            if key is None:
                raise RuntimeError(f"malformed dpkg status continuation in {path}")
            current[key] += "\n" + raw[1:]
        else:
            name, sep, value = raw.partition(":")
            if not sep:
                raise RuntimeError(f"malformed dpkg status line in {path}: {raw!r}")
            key = name
            current[key] = value.strip()
    found = finish()
    if found:
        return found
    raise RuntimeError(f"dpkg status missing package {package!r} in {path}")


def read_key_identities(keyring: Path) -> dict[str, str]:
    """Return primary-key fingerprint -> primary UID using host gpg (fail closed)."""
    proc = subprocess.run(
        ["gpg", "--batch", "--show-keys", "--with-colons", "--with-fingerprint", str(keyring)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gpg key inspection failed for {keyring}: {proc.stderr.strip()}")
    identities: dict[str, str] = {}
    current: str | None = None
    awaiting_primary_fpr = False
    for line in proc.stdout.splitlines():
        parts = line.split(":")
        if not parts:
            continue
        tag = parts[0]
        if tag == "pub":
            awaiting_primary_fpr = True
            current = None
        elif tag == "sub":
            awaiting_primary_fpr = False
        elif tag == "fpr" and awaiting_primary_fpr and len(parts) > 9:
            awaiting_primary_fpr = False
            current = parts[9]
            identities[current] = ""
        elif tag == "uid" and current is not None and len(parts) > 9 and identities[current] == "":
            identities[current] = parts[9]
    if not identities:
        raise RuntimeError(f"no primary keys found in external keyring {keyring}")
    return identities


def assert_signer_not_removed(fingerprint: str, removed_fingerprints: set[str], label: str = "signer") -> None:
    if fingerprint in removed_fingerprints:
        raise RuntimeError(f"{label} fingerprint {fingerprint} appears in external removed-keyring")


def verify_external_trust(
    *,
    inventory_root: Path = INVENTORY,
    provenance_path: Path = PROVENANCE_PATH,
    keyring_path: Path | None = None,
    removed_keyring_path: Path | None = None,
    dpkg_status_path: Path | None = None,
    dpkg_md5sums_path: Path | None = None,
    dpkg_file_list_path: Path | None = None,
) -> dict:
    """Verify stored keyring/signatures against the independently provisioned OS keyring."""
    provenance_path = Path(provenance_path)
    prov = load_provenance(provenance_path)
    provisioning = prov["provisioning"]
    key_spec = prov["keyring"]
    removed_spec = prov["removed_keyring"]

    # Load and enforce the exact fixed baseline input scope before doing any
    # external-anchor work or reporting success; lock-supplied scope is not trusted.
    inv_root = Path(inventory_root)
    lock_path = inv_root / "sources.lock.json"
    require_file(lock_path, "inventory sources lock")
    lock = fetch_primary.load_lock_file(lock_path)
    fetch_primary.validate_baseline_scope(lock)

    ext_keyring = Path(keyring_path) if keyring_path is not None else Path(key_spec["path"])
    ext_removed = Path(removed_keyring_path) if removed_keyring_path is not None else Path(removed_spec["path"])
    status_path = Path(dpkg_status_path) if dpkg_status_path is not None else Path(provisioning["dpkg_status_path"])
    md5sums_path = Path(dpkg_md5sums_path) if dpkg_md5sums_path is not None else Path(provisioning["dpkg_md5sums_path"])
    file_list_path = Path(dpkg_file_list_path) if dpkg_file_list_path is not None else Path(provisioning["dpkg_file_list_path"])

    # 1. External keyring files must exist and match explicit provenance hashes.
    require_file(ext_keyring, "external trusted keyring")
    ext_data, ext_sha, ext_md5 = file_hashes(ext_keyring)
    if len(ext_data) != key_spec["bytes"]:
        raise RuntimeError(f"external trusted keyring size mismatch: {len(ext_data)} != {key_spec['bytes']}")
    if ext_sha != key_spec["sha256"]:
        raise RuntimeError(f"external trusted keyring sha256 mismatch: {ext_sha} != {key_spec['sha256']}")
    if ext_md5 != key_spec["md5"]:
        raise RuntimeError(f"external trusted keyring md5 mismatch: {ext_md5} != {key_spec['md5']}")

    require_file(ext_removed, "external removed-keyring")
    rem_data, rem_sha, rem_md5 = file_hashes(ext_removed)
    if len(rem_data) != removed_spec["bytes"]:
        raise RuntimeError(f"external removed-keyring size mismatch: {len(rem_data)} != {removed_spec['bytes']}")
    if rem_sha != removed_spec["sha256"]:
        raise RuntimeError(f"external removed-keyring sha256 mismatch: {rem_sha} != {removed_spec['sha256']}")
    if rem_md5 != removed_spec["md5"]:
        raise RuntimeError(f"external removed-keyring md5 mismatch: {rem_md5} != {removed_spec['md5']}")

    # 2. OS package provenance: pinned dpkg metadata, status, package file list and md5sums.
    require_file(status_path, "dpkg status database")
    require_file(md5sums_path, "dpkg package md5sums")
    require_file(file_list_path, "dpkg package file list")
    if sha256_file(md5sums_path) != provisioning["dpkg_md5sums_sha256"]:
        raise RuntimeError("dpkg package md5sums sha256 mismatch with external anchor provenance")
    if sha256_file(file_list_path) != provisioning["dpkg_file_list_sha256"]:
        raise RuntimeError("dpkg package file list sha256 mismatch with external anchor provenance")

    pkg = parse_dpkg_status_package(status_path, provisioning["package"])
    for field, expected_key in (("Status", "status"), ("Version", "version"), ("Architecture", "architecture")):
        if pkg.get(field) != provisioning[expected_key]:
            raise RuntimeError(
                f"dpkg package {field} mismatch: {pkg.get(field)!r} != {provisioning[expected_key]!r}"
            )
    md5sums = parse_md5sums(md5sums_path)
    listed_files = parse_file_list(file_list_path)
    keyring_package_path = key_spec["package_path"]
    removed_package_path = removed_spec["package_path"]
    if keyring_package_path not in listed_files:
        raise RuntimeError(f"external trusted keyring path not listed in dpkg package file list: {keyring_package_path}")
    if removed_package_path not in listed_files:
        raise RuntimeError(f"external removed-keyring path not listed in dpkg package file list: {removed_package_path}")
    if md5sums.get(keyring_package_path) != ext_md5:
        raise RuntimeError("external trusted keyring md5 does not match dpkg package md5sums")
    if md5sums.get(removed_package_path) != rem_md5:
        raise RuntimeError("external removed-keyring md5 does not match dpkg package md5sums")

    # 3. Derive trusted signer identities from the externally provisioned keyring files.
    active_identities = read_key_identities(ext_keyring)
    removed_identities = read_key_identities(ext_removed)
    expected_active = {item["fingerprint"]: item["uid"] for item in key_spec["primary_fingerprints"]}
    expected_removed = {item["fingerprint"]: item["uid"] for item in removed_spec["primary_fingerprints"]}
    if active_identities != expected_active:
        raise RuntimeError("external trusted keyring key identities do not match provenance")
    if removed_identities != expected_removed:
        raise RuntimeError("external removed-keyring key identities do not match provenance")

    archive_fp = key_spec["archive_signer_fingerprint"]
    cd_fp = key_spec["cd_signer_fingerprint"]
    if archive_fp not in active_identities or cd_fp not in active_identities:
        raise RuntimeError("expected signer fingerprint missing from external trusted keyring")
    if "Ubuntu Archive Automatic Signing Key" not in active_identities[archive_fp]:
        raise RuntimeError("external archive signer key UID is not an Ubuntu Archive Automatic Signing Key")
    if "Ubuntu CD Image Automatic Signing Key" not in active_identities[cd_fp]:
        raise RuntimeError("external CD signer key UID is not an Ubuntu CD Image Automatic Signing Key")
    removed_fps = set(removed_identities)
    assert_signer_not_removed(archive_fp, removed_fps, "external archive signer")
    assert_signer_not_removed(cd_fp, removed_fps, "external CD signer")

    # 4. Repository keyring must be byte-identical to the external trusted keyring,
    #    and the repo lock must agree with external signer fingerprints.
    if lock.get("signing", {}).get("archive_key_fingerprint") != archive_fp:
        raise RuntimeError("lock archive signing fingerprint does not match external anchor")
    if lock.get("signing", {}).get("cd_key_fingerprint") != cd_fp:
        raise RuntimeError("lock CD signing fingerprint does not match external anchor")
    repo_keyring = inv_root / fetch_primary.KEYRING_REL
    require_file(repo_keyring, "repository keyring")
    repo_data, repo_sha, _ = file_hashes(repo_keyring)
    if repo_sha != ext_sha or repo_data != ext_data:
        raise RuntimeError(
            "repository keyring substitution rejected: repository keyring does not match external trusted keyring"
        )
    key_entry = next((e for e in lock.get("files", []) if e.get("kind") == "keyring"), None)
    if key_entry is None:
        raise RuntimeError("inventory sources lock has no keyring entry")
    if key_entry.get("sha256") != ext_sha or key_entry.get("bytes") != len(ext_data):
        raise RuntimeError("lock keyring entry does not match external trusted keyring")

    # 5. Verify all archive/CD signatures directly with the external keyring,
    #    then verify the full stored hash/checksum chain using the now-proven copy.
    signed_suites = []
    for suite in fetch_primary.SUITES:
        inrelease = inv_root / f"primary/archive/{suite}/InRelease"
        require_file(inrelease, f"InRelease for {suite}")
        signer = fetch_primary.gpg_verify(ext_keyring, inrelease)
        if signer != archive_fp:
            raise RuntimeError(
                f"archive signature signer mismatch for {suite}: {signer} != external {archive_fp}"
            )
        assert_signer_not_removed(signer, removed_fps, f"archive signature signer for {suite}")
        signed_suites.append(suite)

    sums = inv_root / "primary/cdimage/SHA256SUMS"
    sums_sig = inv_root / "primary/cdimage/SHA256SUMS.gpg"
    require_file(sums, "CD SHA256SUMS")
    require_file(sums_sig, "CD SHA256SUMS.gpg")
    cd_signer = fetch_primary.gpg_verify(ext_keyring, sums, sums_sig)
    if cd_signer != cd_fp:
        raise RuntimeError(f"CD signature signer mismatch: {cd_signer} != external {cd_fp}")
    assert_signer_not_removed(cd_signer, removed_fps, "CD signature signer")

    chain = fetch_primary.verify_release_chain(lock, verify_files=True, inv=inv_root)

    unsigned_side_files = sorted(
        name for name in fetch_primary.CD_FILES if name.endswith((".manifest", ".list"))
    )
    return {
        "schema": 1,
        "type": "external_trust_verification",
        "status": "verified",
        "provenance_path": str(provenance_path),
        "provenance_sha256": sha256_file(provenance_path),
        "provisioning": {
            "method": provisioning["method"],
            "package": provisioning["package"],
            "version": pkg["Version"],
            "architecture": pkg["Architecture"],
            "status": pkg["Status"],
            "dpkg_status_path": str(status_path),
            "dpkg_md5sums_path": str(md5sums_path),
            "dpkg_file_list_path": str(file_list_path),
            "dpkg_package_provenance_matched": True,
        },
        "external_keyring": {
            "path": str(ext_keyring),
            "sha256": ext_sha,
            "md5": ext_md5,
            "bytes": len(ext_data),
            "package_path": keyring_package_path,
            "in_dpkg_list": True,
            "md5_matches_dpkg": True,
            "primary_fingerprints": active_identities,
        },
        "external_removed_keyring": {
            "path": str(ext_removed),
            "sha256": rem_sha,
            "md5": rem_md5,
            "bytes": len(rem_data),
            "package_path": removed_package_path,
            "primary_fingerprints": removed_identities,
        },
        "repository_keyring": {
            "path": str(repo_keyring),
            "sha256": repo_sha,
            "bytes": len(repo_data),
            "matches_external_trusted_keyring": True,
            "lock_keyring_entry_matches_external": True,
        },
        "signers": {
            "archive": {
                "fingerprint": archive_fp,
                "uid": active_identities[archive_fp],
                "present_in_external_keyring": True,
                "absent_from_external_removed_keyring": True,
                "lock_expected_fingerprint_matches_external": True,
                "suites_signed": signed_suites,
            },
            "cd": {
                "fingerprint": cd_fp,
                "uid": active_identities[cd_fp],
                "present_in_external_keyring": True,
                "absent_from_external_removed_keyring": True,
                "lock_expected_fingerprint_matches_external": True,
            },
        },
        "signatures_verified_against_external_keyring": {
            "archive_inrelease_count": len(signed_suites),
            "cd_sha256sums_detached": True,
            "full_repo_chain_files_checked": chain["hashes_checked"],
            "full_repo_chain_indexes_checked": sum(
                info["indexes"] for info in chain["archive_suites"].values()
            ),
        },
        "locks_vs_signatures": {
            "repo_lock_is_cryptographic_signature": False,
            "repo_lock_path": str(lock_path),
            "repo_lock_sha256": sha256_file(lock_path),
            "repo_lock_role": "SHA-256 byte lock; a lock hash is not a signature",
            "signed_archive_metadata": "gpgv InRelease -> signed Release checksums -> Packages/Sources",
            "signed_cd_checksum_file": "gpgv SHA256SUMS.gpg over SHA256SUMS",
            "unsigned_lock_only_side_files": unsigned_side_files,
        },
        "offline_boundary": {
            "network_required": False,
            "uses_os_provisioned_ubuntu_keyring_package": True,
            "default_fetch_primary_uses_repo_keyring_and_lock": True,
            "external_anchor_required_for_this_command": True,
        },
        "trust_assumptions": prov.get("trust_assumptions", []),
        "remaining_limits": prov.get("remaining_limits", []),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inventory-root", default=str(INVENTORY))
    ap.add_argument("--provenance", default=str(PROVENANCE_PATH))
    ap.add_argument("--keyring", default=None)
    ap.add_argument("--removed-keyring", default=None)
    ap.add_argument("--dpkg-status", default=None)
    ap.add_argument("--dpkg-md5sums", default=None)
    ap.add_argument("--dpkg-file-list", default=None)
    args = ap.parse_args()
    try:
        result = verify_external_trust(
            inventory_root=Path(args.inventory_root),
            provenance_path=Path(args.provenance),
            keyring_path=Path(args.keyring) if args.keyring else None,
            removed_keyring_path=Path(args.removed_keyring) if args.removed_keyring else None,
            dpkg_status_path=Path(args.dpkg_status) if args.dpkg_status else None,
            dpkg_md5sums_path=Path(args.dpkg_md5sums) if args.dpkg_md5sums else None,
            dpkg_file_list_path=Path(args.dpkg_file_list) if args.dpkg_file_list else None,
        )
    except RuntimeError as exc:
        print(f"external trust verification failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
