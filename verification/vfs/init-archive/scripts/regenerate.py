#!/usr/bin/env python3
"""Clean deterministic regeneration check within this portable package only.

Snapshots generated fixture/Blood-constant/stage bytes, runs the owning
generators (gen_fixtures.py write mode and stage.py --replace) to rebuild from
scratch, verifies byte-identical output and generator --check results, and
writes evidence/regeneration.{json,txt}. No temp paths outside this lane.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

LANE = Path(__file__).resolve().parent.parent
EVIDENCE = LANE / "evidence"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot() -> dict[str, str]:
    out: dict[str, str] = {}
    for root in (LANE / "fixtures", LANE / "stage"):
        if not root.is_dir():
            continue
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            out[path.relative_to(LANE).as_posix()] = sha(path)
    gen = LANE / "source" / "init_vfs_fixtures.blood"
    if gen.is_file():
        out[gen.relative_to(LANE).as_posix()] = sha(gen)
    return out


def run(cmd: list[str]) -> dict:
    proc = subprocess.run(cmd, cwd=LANE, capture_output=True, text=True,
                          timeout=60)
    return {"command": " ".join(cmd), "returncode": proc.returncode,
            "stdout": proc.stdout, "stderr": proc.stderr}


def main() -> int:
    stage = LANE / "stage"
    if not (stage / ".team-init-vfs-public-stage").is_file():
        print("regenerate: public stage missing; run scripts/stage.py --replace first")
        return 1
    before = snapshot()
    runs = [
        run([sys.executable, "-B", "scripts/gen_fixtures.py"]),
        run([sys.executable, "-B", "scripts/stage.py", "--replace"]),
        run([sys.executable, "-B", "scripts/gen_fixtures.py", "--check"]),
        run([sys.executable, "-B", "scripts/stage.py", "--check"]),
    ]
    after = snapshot()
    changed = sorted(
        key for key in set(before) | set(after)
        if before.get(key) != after.get(key)
    )
    pycache = [str(p.relative_to(LANE)) for p in LANE.rglob("__pycache__")]
    pyc = [str(p.relative_to(LANE)) for p in LANE.rglob("*.pyc")]
    ok = (
        all(r["returncode"] == 0 for r in runs)
        and before == after
        and not changed
        and not pycache and not pyc
        and not (LANE / "tmp").exists()
    )
    result = {
        "scope": "host static determinism/regeneration only; no compiler/build/QEMU",
        "result": "PASS" if ok else "FAIL",
        "generated_file_count": len(before),
        "changed_paths": changed,
        "runs": runs,
        "pycache": pycache,
        "pyc": pyc,
        "before_sha256": before,
        "after_sha256": after,
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "regeneration.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        f"Clean regeneration: {result['result']} "
        f"({len(before)} generated files byte-identical)",
        f"changed_paths={changed}",
    ]
    for r in runs:
        lines.append(
            f"rc={r['returncode']} {r['command']}: "
            f"{(r['stdout'] + r['stderr']).strip()}"
        )
    lines.append(f"pycache={pycache} pyc={pyc}")
    (EVIDENCE / "regeneration.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
