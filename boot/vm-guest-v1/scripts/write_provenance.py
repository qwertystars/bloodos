#!/usr/bin/env python3
"""Generate the public-safe provenance manifest for boot/vm-guest-v1.

Reads only tracked overlay files and pinned owner/v3 hashes; writes
`PROVENANCE.json` in this overlay. No compiler, build, QEMU, Git write, network,
or external scratch is used. Run after changing any pinned overlay file.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_paths import (  # noqa: E402
    OVERLAY_PINNED_FILES,
    OVERLAY_REL,
    UPSTREAM_PINS,
    V3_PINS,
    base_from_script,
    find_repo_root,
    sha256_file,
)

BASE = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(BASE)

EXPECTED_INTEGRATED_GUEST = {
    "package.blood": "f1b133ebed172d969fd8ce339215f1003f5a79738702bb02c42868132253b8f1",
    "main.blood": "57fba90e261fb96e51bc6e0fdda356908e7ebd63dcee0cb1edf7ac38e32865fb",
    "vm_guest.blood": "667404a7e44740a5a9c279f0a4feee240ae7008729676dcab0d1cd896454fba6",
    "vm_guest_tests.blood": "92669c03313d3e5dba8ff1f71f3f9ccce8ca352a9f16cd88529e993145ee1702",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if BASE != REPO / OVERLAY_REL:
        raise SystemExit(f"write_provenance: unexpected overlay base {BASE}")
    overlay_files: dict[str, str] = {}
    for rel in sorted(OVERLAY_PINNED_FILES):
        p = BASE / rel
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"write_provenance: missing/symlink overlay file {rel}")
        overlay_files[rel] = sha256_file(p)

    integrated = {}
    for name, want in EXPECTED_INTEGRATED_GUEST.items():
        actual = sha256_file(BASE / "source" / "guest" / name)
        if actual != want:
            raise SystemExit(
                f"write_provenance: integrated guest hash drift for {name}: {actual} != {want}")
        integrated[name] = actual

    for rel, want in {**UPSTREAM_PINS, **V3_PINS}.items():
        p = REPO / rel
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"write_provenance: missing/symlink pinned owner {rel}")
        actual = sha256_file(p)
        if actual != want:
            raise SystemExit(f"write_provenance: pinned owner drift {rel}: {actual} != {want}")

    provenance = {
        "schema": 1,
        "namespace": "vm-guest-v1",
        "status": "planning-only-runtime-pending",
        "overlay_root": OVERLAY_REL.as_posix(),
        "runtime": {
            "state": "pending",
            "artifacts_published": False,
            "artifact_namespace": None,
            "independent_review": "pending",
        },
        "source_origin": {
            "frozen_lane_inputs": {
                "original_guest_sha256": {
                    "package.blood": "f1b133ebed172d969fd8ce339215f1003f5a79738702bb02c42868132253b8f1",
                    "main.blood": "57fba90e261fb96e51bc6e0fdda356908e7ebd63dcee0cb1edf7ac38e32865fb",
                    "vm_guest.blood": "03c78125878d719f6b1fd3025b61d154eb968b49216fa7edd789cf1429cd062e",
                    "vm_guest_tests.blood": "62931a7d3d7516cdf940d6649d642ff891ad9cc68062127fc3cd6b44422750cc",
                },
                "integrated_patch_sha256": "fbac54cf53052dced5ee7cc2c8930384fc536b185c0fc8f446bee9c361bda78b",
                "review_patch_sha256": "bde9357969ce9ede3cda7b66c077e9da229627587e6765e31f2f09a58956d164",
                "independent_fixtures_sha256": "36f06df926a467c69f6b3ce37f5831591a63b8701f8584dcbe8b92c3c16333fe",
                "independent_oracle_sha256": "f8bb30d8af8ee3f7c4e12f360f321fa69bead16c637270b156e295e0995735b8",
                "reference_model_prepatch_sha256": "ab62a58f295143c183b9081700c03a73d7a246610c71321a16a92d5955c02925",
                "static_review_prepatch_sha256": "80c2dee31883261c0af6536723b0432b9a5858cbf16a0f891a3f36429ef289e0",
            },
            "integrated_guest_sha256": integrated,
            "corrections_preserved": [
                "valid ET_DYN positive alignment bias and forged bias/map/entry/kind refusals",
                "cross-word packed-bitmap partial-allocation rollback full poststate",
                "page/guard sentinel non-mutation and exact guard boundary/underflow checks",
                "unaligned/cross-page zero-fill and mixed RX/RW permission poststate",
                "checked arithmetic overflow refusals with atomic outputs",
                "fixtures, independent oracle, and mutation rejection checks",
            ],
        },
        "overlay_files": overlay_files,
        "upstream_pins": UPSTREAM_PINS,
        "v3_pins": V3_PINS,
        "non_claims": [
            "pure mapping-plan model; not a mapper, loader, or boot implementation",
            "own gated self-run passed in private scratch; independent review and publication pending; artifacts are not published",
            "Python fixtures and static/fixture tests are host-side only, not Blood semantics or guest evidence",
            "no page-table installation, payload copy, zero-fill writes, relocation, execution, isolation, loader conformance, Ubuntu compatibility, security, or performance claim",
            "v3 pins/artifacts and preserved v2 files are unchanged; no vm-guest-v1 artifact namespace/pin is published yet",
        ],
    }
    out = BASE / "PROVENANCE.json"
    rendered = json.dumps(provenance, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not out.is_file() or out.read_text(encoding="utf-8") != rendered:
            raise SystemExit("write_provenance: PROVENANCE.json is stale; run write_provenance.py")
        print(f"provenance_check=PASS path={out.relative_to(REPO).as_posix()} "
              f"files={len(overlay_files)}")
        return 0
    out.write_text(rendered, encoding="utf-8")
    print(f"wrote={out.relative_to(REPO).as_posix()} files={len(overlay_files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
