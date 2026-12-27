#!/usr/bin/env python3
"""Permanent complete-binding mutation regressions for bounded-storage.

Runs only in disposable checkout-local scratch trees and never touches tracked
files, executes the pinned Blood binary, builds, uses QEMU/scopes, writes Git,
or delegates. The pinned compiler is only read/hardlinked for hash checks; all
gated controls use a Python fake compiler. Synthetic controls only, not runtime
evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

SOURCE_WORK = Path(__file__).resolve().parents[1]
ROOT = SOURCE_WORK.parents[2]
if ROOT / "verification" / "sessions" / "bounded-storage" != SOURCE_WORK:
    raise SystemExit("cannot locate checkout root")
SOURCE_COMPONENTS = ROOT / "components" / "sessions"
TEST_ROOT = Path(
    os.environ.get(
        "BOUNDED_STORAGE_COMPLETE_BINDING_TEST_ROOT",
        str(ROOT / ".bloodos" / "work" / "bounded-storage-complete-binding-regression"),
    )
).resolve()
_allowed_test_root = (ROOT / ".bloodos").resolve()
try:
    _rel_test_root = TEST_ROOT.relative_to(_allowed_test_root)
except ValueError as exc:  # pragma: no cover - defensive guard
    raise SystemExit(f"test scratch must stay inside checkout .bloodos: {exc}") from exc
if _rel_test_root.parts[:1] == ("private",):
    raise SystemExit("test scratch may not use the private tree")
PACKAGE_REL = Path("verification/sessions/bounded-storage")
COMPONENTS_REL = Path("components/sessions")
CHECKS: list[str] = []
FAILURES: list[str] = []

FAKE_BLOOD = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
sys.dont_write_bytecode = True
cwd = Path(os.getcwd())
variant = cwd.name[4:] if cwd.name.startswith("run-") else cwd.name
argv = sys.argv[1:]
rest = argv[2:] if len(argv) >= 2 and argv[0] == "--db" else argv
if rest[:1] == ["check"]:
    command = "check"
elif rest[:1] == ["lint"]:
    command = "lint"
elif rest[:4] == ["test", "--engine", "vm", "."]:
    command = "vm"
elif rest[:4] == ["test", "--engine", "native", "."]:
    command = "native"
else:
    command = "unknown"
if variant == "published_host" and command == "check":
    root = Path(os.environ["BLOODOS_WORKSPACE_ROOT"])
    lane = root / "verification/sessions/bounded-storage"
    if os.environ.get("MOCK_PINS_MUTATE") == "1":
        pins_path = lane / "pins.json"
        doc = json.loads(pins_path.read_text(encoding="utf-8"))
        doc["test_identities_sha256"] = "0" * 64
        pins_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if os.environ.get("MOCK_COMPARISON_MUTATE") == "1":
        manifest_path = lane / "fixtures/comparison.json"
        manifest_path.write_text(manifest_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
expected = {"published_host": 30, "ready": 37, "quota_release": 44}
if command == "check":
    sys.stdout.write("ok: check\n")
elif command == "lint":
    sys.stdout.write("ok: 0 lint findings\n")
else:
    total = expected[variant]
    sys.stdout.write(
        "ok listed=0 picked={t} executed={t} passed={t} "
        "failed=0 skipped=0 refused=0\n".format(t=total)
    )
'''


def check(ok: bool, label: str, detail: str = "") -> None:
    if ok:
        CHECKS.append(f"PASS {label}")
    else:
        FAILURES.append(f"FAIL {label}: {detail}")


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hashes(root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[path.relative_to(root).as_posix()] = sha_file(path)
    return out


def base_env(case: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("BLOOD_", "BLOODOS_", "PYTHON", "LD_")) or key in ("BASH_ENV", "ENV"):
            env.pop(key, None)
    env.update(
        {
            "HOME": str(case / ".bloodos" / "work" / "heavy-job" / "home"),
            "TMPDIR": str(case / ".bloodos/tmp"),
            "TMP": str(case / ".bloodos/tmp"),
            "TEMP": str(case / ".bloodos/tmp"),
            "XDG_CACHE_HOME": str(case / ".bloodos/cache/heavy-job"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    return env


def run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def prepare_case(name: str) -> Path:
    case = TEST_ROOT / "cases" / name
    if case.exists():
        shutil.rmtree(case)
    (case / "verification/sessions").mkdir(parents=True)
    (case / "components").mkdir(parents=True)
    shutil.copytree(SOURCE_WORK, case / PACKAGE_REL, symlinks=False)
    shutil.copytree(SOURCE_COMPONENTS, case / COMPONENTS_REL, symlinks=False)
    tool = case / ".bloodos/toolchains/bloodos-toolchain/v0.0.23"
    tool.mkdir(parents=True)
    for sub in ("tmp", "work/heavy-job/home", "cache/heavy-job"):
        path = case / ".bloodos" / sub
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)
    fake = tool / "blood"
    fake.write_text(FAKE_BLOOD, encoding="utf-8")
    fake.chmod(0o755)
    pins_path = case / PACKAGE_REL / "pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    pins["compiler"] = {"version": "0.0.23", "sha256": sha_file(fake)}
    pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    snap = run(
        [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/make_snapshot.py")],
        case,
        base_env(case),
        timeout=120,
    )
    if snap.returncode != 0:
        raise RuntimeError("make_snapshot failed: " + snap.stdout + snap.stderr)
    return case


def cleanup_case(case: Path) -> None:
    if case.exists():
        shutil.rmtree(case)


def make_synthetic_result(case: Path) -> Path:
    code = r'''
import json, sys
from pathlib import Path
root = Path.cwd()
sys.path.insert(0, str(root / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
pins = lib.load_pins()
comp = lib.load_manifest()
inputs = lib.collect_inputs(comp)
stage_sha = lib.stage_manifest_sha()
doc = lib.synthetic_pass_result(comp, pins, inputs, stage_sha)
gated = lib.EVIDENCE / "gated"
if gated.exists():
    import shutil
    shutil.rmtree(gated)
gated.mkdir(parents=True)
for variant in comp["variants"]:
    name = variant["name"]
    total = variant["expected_tests"]
    for command in lib.REQUIRED_COMMANDS:
        body = lib.synthetic_log_body(name, command, total, pins["compiler"]["sha256"], stage_sha)
        (gated / f"{name}-{command}.log").write_text(body, encoding="utf-8")
        rec = doc["variants"][name]["commands"][command]
        rec["log_sha256"] = lib.sha256_bytes(body.encode("utf-8"))
        rec["log_bytes"] = len(body.encode("utf-8"))
        rec["elapsed_s"] = 0.0
lib.write_json(gated / "results.json", doc)
print(gated / "results.json")
'''
    proc = run([sys.executable, "-B", "-c", code], case, base_env(case), timeout=120)
    if proc.returncode != 0:
        raise RuntimeError("make_synthetic_result failed: " + proc.stdout + proc.stderr)
    return case / PACKAGE_REL / "evidence/gated/results.json"


def validate_cli(case: Path, results: Path | None = None) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/validate_results.py")]
    if results is not None:
        argv += ["--results", str(results)]
    return run(argv, case, base_env(case), timeout=120)


def test_complete_111_identity_binding() -> None:
    case = prepare_case("complete-111")
    try:
        env = base_env(case)
        code = r'''
import json, sys
from pathlib import Path
root = Path.cwd()
sys.path.insert(0, str(root / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
comp = lib.load_manifest()
pins = lib.load_pins()
records, failures = lib.expected_test_identities(comp)
identity_sha = lib.test_identities_sha(comp)
inventory, discovery_failures = lib.expected_test_inventory(comp)
inputs = lib.collect_inputs(comp)
stage_sha = lib.stage_manifest_sha()
doc = lib.synthetic_pass_result(comp, pins, inputs, stage_sha)
per_variant = {}
for variant in comp["variants"]:
    name = variant["name"]
    per_variant[name] = {
        "expected_tests": variant["expected_tests"],
        "identity_count": sum(1 for r in records if r[0] == name),
        "discovered_total": inventory.get(name, {}).get("discovered_total"),
    }
print(json.dumps({
    "identity_count": len(records),
    "identity_failures": failures,
    "identity_sha256": identity_sha,
    "pins_test_identities_sha256": pins.get("test_identities_sha256"),
    "discovery_failures": discovery_failures,
    "per_variant": per_variant,
    "result_pins_binding_matches": doc.get("pins_sha256") == lib.sha256_file(lib.PINS_PATH),
    "result_comparison_binding_matches": doc.get("comparison_manifest_sha256") == lib.sha256_file(lib.MANIFEST_PATH),
    "pins_provenance_matches": pins.get("provenance_sha256") == lib.collect_provenance(comp),
    "pins_oracle_outputs_keys": sorted(pins.get("oracle_outputs_sha256", {})),
}, sort_keys=True))
'''
        probe = run([sys.executable, "-B", "-c", code], case, env, timeout=120)
        if probe.returncode != 0:
            raise RuntimeError(probe.stdout + probe.stderr)
        data = json.loads(probe.stdout.strip().splitlines()[-1])
        check(
            data["identity_count"] == 111
            and data["identity_failures"] == []
            and data["identity_sha256"] == data["pins_test_identities_sha256"]
            and data["discovery_failures"] == []
            and data["per_variant"]
            == {
                "published_host": {"expected_tests": 30, "identity_count": 30, "discovered_total": 30},
                "ready": {"expected_tests": 37, "identity_count": 37, "discovered_total": 37},
                "quota_release": {"expected_tests": 44, "identity_count": 44, "discovered_total": 44},
            }
            and data["result_pins_binding_matches"]
            and data["result_comparison_binding_matches"]
            and data["pins_provenance_matches"]
            and data["pins_oracle_outputs_keys"]
            == sorted(["lifetime/exhaustion-expectations.json", "lifetime/incompatibilities.json", "lifetime/oracle.txt", "lifetime/transcripts.json", "oracle.json", "quota-model.txt", "state/denial-poststate.txt", "state/exploration.json", "state/exploration.txt", "state/minimal-traces.txt", "state/regression-traces.json", "state/stale-handle.txt"]),
            "complete_111_identity_binding_chain",
            json.dumps(data, sort_keys=True),
        )
        results = make_synthetic_result(case)
        positive = validate_cli(case, results)
        check(
            positive.returncode == 0 and "ACCEPT fresh PASS results" in positive.stdout,
            "complete_binding_positive_control",
            positive.stdout + positive.stderr,
        )
    finally:
        cleanup_case(case)


def test_stale_pins_identity_refused() -> None:
    case = prepare_case("stale-identity")
    try:
        pins_path = case / PACKAGE_REL / "pins.json"
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
        pins["test_identities_sha256"] = "0" * 64
        pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        results = make_synthetic_result(case)
        cli = validate_cli(case, results)
        out = cli.stdout + cli.stderr
        check(
            cli.returncode == 2
            and "REFUSE stale_contract: pins test_identities_sha256 differs from current comparison manifest" in out,
            "stale_pins_identity_refused_by_validator",
            out,
        )
        direct_code = r'''
import json, sys
from pathlib import Path
root = Path.cwd()
sys.path.insert(0, str(root / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
comp = lib.load_manifest()
pins = lib.load_pins()
inputs = lib.collect_inputs(comp)
stage_sha = lib.stage_manifest_sha()
doc = lib.load_json(lib.EVIDENCE / "gated/results.json")
print(json.dumps(lib.validate_results_document(doc, comp, lib.load_outcomes(), pins, inputs, stage_sha), sort_keys=True))
'''
        direct = run([sys.executable, "-B", "-c", direct_code], case, base_env(case), timeout=120)
        refusals = json.loads(direct.stdout.strip().splitlines()[-1]) if direct.returncode == 0 else []
        check(
            direct.returncode == 0
            and "stale_contract: pins test_identities_sha256 differs from current comparison manifest" in refusals,
            "stale_pins_identity_refused_by_document_validator",
            direct.stdout + direct.stderr,
        )
    finally:
        cleanup_case(case)


def test_stale_pins_contract_fields_refused() -> None:
    mutations = {
        "schema": (
            lambda pins: pins.__setitem__("schema", "wrong"),
            "REFUSE stale_contract: pins schema differs from current comparison contract",
        ),
        "expected_tests": (
            lambda pins: pins.__setitem__(
                "expected_tests",
                {"published_host": 30, "ready": 37, "quota_release": 43},
            ),
            "REFUSE stale_contract: pins expected_tests differs from current comparison manifest",
        ),
        "policy_separation_mode": (
            lambda pins: pins.__setitem__("policy_separation_mode", "wrong"),
            "REFUSE stale_contract: pins policy_separation_mode differs from current comparison manifest",
        ),
        "provenance_sha256": (
            lambda pins: pins.__setitem__("provenance_sha256", {"fake": "0" * 64}),
            "REFUSE stale_contract: pins provenance_sha256 differs from current provenance inputs",
        ),
        "oracle_frozen_output": (
            lambda pins: pins["oracle_outputs_sha256"].__setitem__(
                sorted(pins["oracle_outputs_sha256"])[0], "0" * 64
            ),
            "REFUSE stale_contract: pins oracle_outputs_sha256 differs from current pinned oracle outputs",
        ),
        "oracle_generated_output": (
            lambda pins: pins["oracle_outputs_sha256"].__setitem__("oracle.json", "0" * 64),
            "REFUSE stale_contract: pins oracle_outputs_sha256 differs from current pinned oracle outputs",
        ),
        "oracle_output_set": (
            lambda pins: pins["oracle_outputs_sha256"].pop("quota-model.txt"),
            "REFUSE stale_contract: pins oracle_outputs_sha256 does not match current oracle output set",
        ),
    }
    for name, (mutate, expected_refusal) in mutations.items():
        case = prepare_case(f"stale-{name}")
        try:
            pins_path = case / PACKAGE_REL / "pins.json"
            pins = json.loads(pins_path.read_text(encoding="utf-8"))
            mutate(pins)
            pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            results = make_synthetic_result(case)
            cli = validate_cli(case, results)
            out = cli.stdout + cli.stderr
            check(
                cli.returncode == 2 and expected_refusal in out,
                f"stale_pins_{name}_refused",
                out,
            )
        finally:
            cleanup_case(case)


def test_gated_pins_identity_mutation_refused() -> None:
    case = prepare_case("gated-pins-mutation")
    try:
        env = base_env(case)
        env.update({"BLOODOS_HEAVY_SERIAL": "1", "MOCK_PINS_MUTATE": "1"})
        pins_before = sha_file(case / PACKAGE_REL / "pins.json")
        proc = run(
            [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/run_gated.py")],
            case,
            env,
            timeout=300,
        )
        result_path = case / PACKAGE_REL / "evidence/gated/results.json"
        doc = json.loads(result_path.read_text(encoding="utf-8")) if result_path.is_file() else None
        pins_after = json.loads((case / PACKAGE_REL / "pins.json").read_text(encoding="utf-8"))
        check(
            proc.returncode == 1
            and "contract files changed during gated run: pins_sha256" in proc.stderr
            and doc is not None
            and doc.get("status") == "FAIL"
            and doc.get("pins_sha256") == pins_before
            and pins_after.get("test_identities_sha256") == "0" * 64,
            "gated_pins_identity_mutation_refused",
            (proc.stdout + proc.stderr)[-1200:],
        )
        cli = validate_cli(case, result_path)
        out = cli.stdout + cli.stderr
        check(
            cli.returncode == 2
            and "REFUSE status_not_pass: 'FAIL'" in out
            and "REFUSE stale_contract: pins_sha256 differs from current comparison contract" in out
            and "REFUSE stale_contract: pins test_identities_sha256 differs from current comparison manifest" in out,
            "gated_pins_identity_mutation_result_refused",
            out,
        )
    finally:
        cleanup_case(case)


def test_gated_comparison_manifest_mutation_refused() -> None:
    case = prepare_case("gated-comparison-mutation")
    try:
        env = base_env(case)
        env.update({"BLOODOS_HEAVY_SERIAL": "1", "MOCK_COMPARISON_MUTATE": "1"})
        comparison_before = sha_file(case / PACKAGE_REL / "fixtures/comparison.json")
        proc = run(
            [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/run_gated.py")],
            case,
            env,
            timeout=300,
        )
        result_path = case / PACKAGE_REL / "evidence/gated/results.json"
        doc = json.loads(result_path.read_text(encoding="utf-8")) if result_path.is_file() else None
        check(
            proc.returncode == 1
            and "contract files changed during gated run: comparison_manifest_sha256" in proc.stderr
            and doc is not None
            and doc.get("status") == "FAIL"
            and doc.get("comparison_manifest_sha256") == comparison_before,
            "gated_comparison_manifest_mutation_refused",
            (proc.stdout + proc.stderr)[-1200:],
        )
        cli = validate_cli(case, result_path)
        out = cli.stdout + cli.stderr
        check(
            cli.returncode == 2 and "REFUSE " in out,
            "gated_comparison_manifest_mutation_result_refused",
            out,
        )
    finally:
        cleanup_case(case)


def test_missing_binding_file_clean_refusal() -> None:
    case = prepare_case("missing-binding")
    try:
        env = base_env(case)
        env["BLOODOS_HEAVY_SERIAL"] = "1"
        (case / PACKAGE_REL / "snapshot/MANIFEST.sha256").unlink()
        proc = run(
            [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/run_gated.py")],
            case,
            env,
            timeout=120,
        )
        out = proc.stdout + proc.stderr
        check(
            proc.returncode == 2
            and "cannot bind pre-run contract" in out
            and "Traceback" not in out,
            "missing_binding_file_clean_refusal",
            out,
        )
    finally:
        cleanup_case(case)


def test_discovery_identity_mismatch_refused_by_validator() -> None:
    case = prepare_case("discovery-mismatch")
    try:
        manifest_path = case / PACKAGE_REL / "fixtures/comparison.json"
        comp = json.loads(manifest_path.read_text(encoding="utf-8"))
        renamed = False
        for variant in comp["variants"]:
            if variant["name"] != "published_host":
                continue
            for group in variant["test_groups"]:
                if group["file"] == "sessions_tests.blood":
                    old = group["required_test_names"][0]
                    group["required_test_names"][0] = old + " [renamed]"
                    renamed = True
                    break
        if not renamed:
            raise RuntimeError("discovery mutation anchor missing")
        manifest_path.write_text(json.dumps(comp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        update_code = r'''
import json, sys
from pathlib import Path
root = Path.cwd()
sys.path.insert(0, str(root / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
comp = lib.load_manifest()
pins_path = lib.PINS_PATH
pins = json.loads(pins_path.read_text(encoding="utf-8"))
pins["test_identities_sha256"] = lib.test_identities_sha(comp)
pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
'''
        update = run([sys.executable, "-B", "-c", update_code], case, base_env(case), timeout=120)
        if update.returncode != 0:
            raise RuntimeError(update.stdout + update.stderr)
        snap = run(
            [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/make_snapshot.py")],
            case,
            base_env(case),
            timeout=120,
        )
        if snap.returncode != 0:
            raise RuntimeError(snap.stdout + snap.stderr)
        results = make_synthetic_result(case)
        cli = validate_cli(case, results)
        out = cli.stdout + cli.stderr
        check(
            cli.returncode == 2
            and "REFUSE stale_stage: fixture discovery failed" in out
            and "missing discovered test" in out
            and "unexpected discovered test" in out,
            "discovery_identity_mismatch_refused_by_validator",
            out,
        )
    finally:
        cleanup_case(case)


def main() -> int:
    parent_work_before = tree_hashes(SOURCE_WORK)
    parent_components_before = tree_hashes(SOURCE_COMPONENTS)
    if TEST_ROOT.exists():
        shutil.rmtree(TEST_ROOT)
    (TEST_ROOT / "tmp").mkdir(parents=True, mode=0o700)
    try:
        test_complete_111_identity_binding()
        test_stale_pins_identity_refused()
        test_stale_pins_contract_fields_refused()
        test_gated_pins_identity_mutation_refused()
        test_gated_comparison_manifest_mutation_refused()
        test_missing_binding_file_clean_refusal()
        test_discovery_identity_mismatch_refused_by_validator()
    finally:
        if TEST_ROOT.exists():
            shutil.rmtree(TEST_ROOT)
    check(tree_hashes(SOURCE_WORK) == parent_work_before, "source_package_untouched")
    check(tree_hashes(SOURCE_COMPONENTS) == parent_components_before, "source_components_untouched")
    check(not (SOURCE_WORK / "evidence/gated").exists(), "source_evidence_gated_absent")
    print("verification/sessions/bounded-storage complete-binding regression audit")
    print(f"scope: isolated copy {TEST_ROOT.relative_to(ROOT)} + mocked Blood commands only; no compiler execution")
    print("\n".join(CHECKS))
    if FAILURES:
        print(f"FAILURES: {len(FAILURES)}")
        print("\n".join(FAILURES))
        return 1
    print(f"ALL {len(CHECKS)} CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
