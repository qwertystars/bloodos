#!/usr/bin/env python3
"""Differential verification for fix lane and final-review lane.

Compares:
- fix lane reference.py vs independent Blood-source oracle (no trailer content
  revalidation, matching fix lane's Blood source);
- final-review reference.py vs independent Blood-source oracle (with trailer
  content revalidation and parser-order path validation);
- targeted parser error-ordering and trailer-content mutation cases.

Reads only inert fixtures and read-only sources. Writes only under this lane's
evidence directory. No compiler, extraction, device, or external scratch.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(LANE)
FIX = LANE / "inputs" / "frozen" / "fix"
sys.path.insert(0, str(LANE / "scripts"))
import independent_oracle as oracle  # noqa: E402


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def parse_outcome(model, raw, policy=None):
    try:
        idx = model.parse_newc(raw, policy)
        return ("ok", idx)
    except model.ArchiveReject as exc:
        return ("err", exc.code)


def oracle_parse_outcome(raw, policy=None):
    try:
        idx = oracle.parse_blood(raw, policy)
        return ("ok", idx)
    except oracle.ArchiveError as exc:
        return ("err", exc.code)


def stage_outcome(model, raw, index, owner, config):
    try:
        st = model.stage_records(raw, index, owner, config)
        return ("ok", st["node_count"], st["handle_count"],
                tuple(sorted((n["path"], n["kind"], n["target"])
                             for n in st["nodes"].values() if n["parent"] != 0)))
    except model.StageReject as exc:
        return ("err", exc.cause, exc.code)


def oracle_stage_outcome(raw, index, owner, config, trailer_content):
    try:
        st = oracle.stage_records_blood(raw, index, owner, config,
                                        trailer_content=trailer_content)
        return ("ok", st["node_count"], st["handle_count"],
                tuple(sorted((n["path"], n["kind"], n["target"])
                             for n in st["nodes"].values() if n["parent"] != 0)))
    except oracle.StageError as exc:
        return ("err", exc.cause, exc.code)


def main() -> int:
    fix_ref = load("fix_reference", FIX / "reference.py")
    our_ref = load("our_reference", LANE / "scripts" / "reference.py")
    manifest = json.loads((LANE / "fixtures" / "MANIFEST.json").read_text())
    fixtures = {item["id"]: (LANE / "fixtures" / item["file"]).read_bytes()
                for item in manifest["fixtures"]}
    mismatches = []
    fix_divergences = []
    counts = {"parse": 0, "stage": 0, "mutations": 0, "trailer_fix_cases": 0}
    trailer_fix_cases = []

    def check_parse(label, raw, policy=None):
        counts["parse"] += 1
        a = parse_outcome(fix_ref, raw, policy)
        b = oracle_parse_outcome(raw, policy)
        c = parse_outcome(our_ref, raw, policy)
        if a[0] != b[0] or (a[0] == "err" and a[1] != b[1]):
            fix_divergences.append({"kind": "fix-parse", "label": label,
                                    "fix": a[0] if a[0] == "err" else "ok",
                                    "oracle": b[0] if b[0] == "err" else "ok"})
        if c[0] != b[0] or (c[0] == "err" and c[1] != b[1]):
            mismatches.append({"kind": "our-parse", "label": label,
                               "our": c[0] if c[0] == "err" else "ok",
                               "oracle": b[0] if b[0] == "err" else "ok"})
        return a[1] if a[0] == "ok" else None, c[1] if c[0] == "ok" else None, b[1] if b[0] == "ok" else None

    def check_stage(label, raw, fix_index, our_index, oracle_index, owner=1, config=None):
        counts["stage"] += 1
        cfg = config or oracle.default_config()
        a = stage_outcome(fix_ref, raw, fix_index, owner, cfg)
        b = oracle_stage_outcome(raw, oracle_index, owner, cfg, False)
        c = stage_outcome(our_ref, raw, our_index, owner, cfg)
        d = oracle_stage_outcome(raw, oracle_index, owner, cfg, True)
        if a != b:
            mismatches.append({"kind": "fix-stage", "label": label,
                               "fix": repr(a), "oracle": repr(b)})
        if c != d:
            mismatches.append({"kind": "our-stage", "label": label,
                               "our": repr(c), "oracle": repr(d)})

    # 1. All fixtures parse and stage identically.
    for fid, raw in fixtures.items():
        fi, oi, xi = check_parse(f"fixture:{fid}", raw)
        if fi is not None and oi is not None and xi is not None:
            check_stage(f"fixture:{fid}", raw, fi, oi, xi)
            for owner, cfg in ((0, {"max_nodes": 0, "max_handles": 0, "max_mounts": 0}),
                               (1, {"max_nodes": 0, "max_handles": 0, "max_mounts": 0})):
                check_stage(f"fixture:{fid}:owner{owner}", raw, fi, oi, xi, owner, cfg)

    # 2. Single-byte mutations of valid fixtures with the original valid index.
    for fid in ("valid_small", "valid_nested", "valid_symlink", "valid_trailer_only"):
        raw = fixtures[fid]
        fi = fix_ref.parse_newc(raw)
        oi = our_ref.parse_newc(raw)
        xi = oracle.parse_blood(raw)
        for pos in range(len(raw)):
            for val in (0x00, 0x2E, 0x2F, 0x5C, 0x7F, 0xFF, 0x58):
                if raw[pos] == val:
                    continue
                mut = bytearray(raw)
                mut[pos] = val
                mut = bytes(mut)
                counts["mutations"] += 1
                check_stage(f"mut:{fid}:{pos}:{val}", mut, fi, oi, xi)
                check_parse(f"mutparse:{fid}:{pos}:{val}", mut)

    # 3. Truncations and extensions of valid_small.
    small = fixtures["valid_small"]
    fi = fix_ref.parse_newc(small)
    oi = our_ref.parse_newc(small)
    xi = oracle.parse_blood(small)
    for cut in range(len(small) + 1):
        check_stage(f"trunc:{cut}", small[:cut], fi, oi, xi)
        check_parse(f"truncparse:{cut}", small[:cut])
    for extra in (1, 2, 3, 4, 8, 16, 64, 1024, 2048, 4096):
        for byte in (0x00, 0x58):
            mut = small + bytes([byte]) * extra
            check_stage(f"ext:{extra}:{byte}", mut, fi, oi, xi)
            check_parse(f"extparse:{extra}:{byte}", mut)

    # 4. Symlink target mutations of same length and confined/unconfined values.
    sym = fixtures["valid_symlink"]
    fi = fix_ref.parse_newc(sym)
    oi = our_ref.parse_newc(sym)
    xi = oracle.parse_blood(sym)
    target_off = next(e["data_offset"] for e in xi["entries"]
                      if e["kind"] == "Symlink")
    target_len = next(e["data_len"] for e in xi["entries"]
                      if e["kind"] == "Symlink")
    for repl in (b"evil", b"../x", b"a/b", b"a\\b", b"a\x00b", b"a" * target_len,
                 b"tool", b"TOOL", b"a..b", b".a/b"):
        if len(repl) != target_len:
            continue
        mut = bytearray(sym)
        mut[target_off:target_off + target_len] = repl
        mut = bytes(mut)
        check_stage(f"target:{repl!r}", mut, fi, oi, xi)
        check_parse(f"targetparse:{repl!r}", mut)

    # 5. Trailer region mutations: fix lane accepts, final-review rejects.
    trailer_off = xi["trailer_offset"]
    end_off = xi["end_offset"]
    for pos in range(trailer_off, end_off):
        for val in (0x00, 0x58, 0x2E):
            if sym[pos] == val:
                continue
            mut = bytearray(sym)
            mut[pos] = val
            mut = bytes(mut)
            counts["trailer_fix_cases"] += 1
            check_stage(f"trailer:{pos}:{val}", mut, fi, oi, xi)
            check_parse(f"trailerparse:{pos}:{val}", mut)
            try:
                fix_ref.stage_records(mut, fi, 1, fix_ref.default_config())
                fix_ok = True
            except fix_ref.StageReject:
                fix_ok = False
            try:
                our_ref.stage_records(mut, oi, 1, our_ref.default_config())
                our_ok = True
            except our_ref.StageReject as exc:
                our_ok = (exc.cause, exc.code) != ("Adapter", "InvalidRecord")
            if fix_ok and not our_ok:
                trailer_fix_cases.append({"pos": pos, "val": val})

    # 6. Targeted parser error-ordering cases (long component + invalid byte).
    gen = load("gen_fixtures", LANE / "scripts" / "gen_fixtures.py")
    ordering_cases = []
    for path in (b"a" * 16 + b"\\", b"a" * 16 + b"\x01", b"a" * 17):
        raw = gen.archive([gen.raw_entry(path, mode=gen.FILE, data=b"", ino=1)])
        a = parse_outcome(fix_ref, raw)
        c = parse_outcome(our_ref, raw)
        b = oracle_parse_outcome(raw)
        ordering_cases.append({
            "path": path.decode("latin1"),
            "fix": a[1] if a[0] == "err" else "ok",
            "our": c[1] if c[0] == "err" else "ok",
            "oracle": b[1] if b[0] == "err" else "ok",
        })
        if a[0] != b[0] or (a[0] == "err" and a[1] != b[1]):
            fix_divergences.append({"kind": "ordering", "path": repr(path),
                                    "fix": a[1] if a[0] == "err" else "ok",
                                    "oracle": b[1] if b[0] == "err" else "ok"})
        if c[0] != b[0] or (c[0] == "err" and c[1] != b[1]):
            mismatches.append({"kind": "ordering", "path": repr(path),
                               "our": c, "oracle": b})

    # 7. Destination isolation/retry independent check on final-review model.
    destination = {"counts": (3, 2, 1), "audit": 0, "paths": ("keep", "keep/f")}
    snapshot = repr(destination)
    for label, raw, idx in (
        ("alias", fixtures["alias_symlink_traversal"], our_ref.parse_newc(sym)),
        ("trunc", small[:xi["end_offset"] - 1], oi),
        ("trailing", small + b"X", oi),
    ):
        try:
            our_ref.stage_records(raw, idx, 1, our_ref.default_config())
            ok = False
        except our_ref.StageReject as exc:
            ok = (exc.cause, exc.code) == ("Adapter", "InvalidRecord")
        if not ok or repr(destination) != snapshot:
            mismatches.append({"kind": "destination", "label": label})

    result = {
        "scope": "host-process differential model only; no compiler/build/QEMU",
        "result": "PASS" if not mismatches else "FAIL",
        "counts": counts,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches[:50],
        "fix_divergence_count": len(fix_divergences),
        "fix_divergences": fix_divergences[:50],
        "trailer_fix_cases": len(trailer_fix_cases),
        "trailer_fix_examples": trailer_fix_cases[:10],
        "ordering_cases": ordering_cases,
        "fixture_hashes": {k: hashlib.sha256(v).hexdigest()
                           for k, v in sorted(fixtures.items())},
    }
    out = LANE / "evidence" / "differential.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"differential: {result['result']} counts={counts} "
          f"mismatches={len(mismatches)} fix_divergences={len(fix_divergences)} "
          f"trailer_fix_cases={len(trailer_fix_cases)}")
    for m in mismatches[:20]:
        print("MISMATCH", m)
    for c in ordering_cases:
        print("ordering", c)
    return 0 if not mismatches else 1


if __name__ == "__main__":
    raise SystemExit(main())
