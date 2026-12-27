#!/usr/bin/env python3
"""Static-only tests for the runner shell precheck classifier.

Every synthetic shell input is inert text read by existing source files; no
synthetic runner, scratch helper, or provisioner is executed. The only files
read outside test scratch are this checker and the tracked runner examples
listed in ``TRACKED_RUNNER_EXAMPLES``.
"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
COORDINATION = HERE.parent
SCRIPTS = COORDINATION / "scripts"
CHECKER = SCRIPTS / "runner_precheck.py"
sys.path.insert(0, str(SCRIPTS))

import runner_precheck as rp  # noqa: E402

def _resolve_fixture_checkout_root() -> Path:
    """Resolve exactly the checkout/archive enclosing this coordination tree.

    Never walks to an ancestor checkout: a fixture tree missing its own root
    markers or a required runner must fail rather than borrow files from an
    ancestor checkout.
    """
    if HERE.name != "tests" or HERE.parent.name != "coordination":
        raise AssertionError(
            "test must reside at <fixture-root>/coordination/tests"
        )
    root = HERE.parents[1]
    if not (root / "PROJECT.md").is_file() or not (
        root / "coordination" / "AGENTS.md"
    ).is_file():
        raise AssertionError(
            "fixture/archive root markers missing under test tree root; "
            "refusing ancestor checkout discovery"
        )
    return root.resolve()


CHECKOUT = _resolve_fixture_checkout_root()

TRACKED_RUNNER_EXAMPLES = (
    (
        "boot/journal-guest-v1/tools/run_gated.sh",
        "warm-guarded-isolated-provisioner-view",
    ),
    (
        "boot/map-guest-v1/scripts/gated_acceptance.sh",
        "warm-guarded-isolated-provisioner-view",
    ),
    ("boot/vfs-guest-v1/scripts/run_gated.sh", "direct-warm-no-provisioner"),
)


def _validate_test_scratch(raw: str) -> Path:
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    checkout_real = CHECKOUT.resolve()
    allowed = (
        checkout_real / ".bloodos" / "tmp",
        checkout_real / ".bloodos" / "work",
    )
    matched = False
    for base in allowed:
        try:
            rel = candidate.relative_to(base)
        except ValueError:
            continue
        if not rel.parts:
            raise ValueError("test scratch must be a subdirectory, not scratch root")
        matched = True
        break
    if not matched:
        raise ValueError(
            "test scratch must stay under checkout .bloodos/tmp or .bloodos/work"
        )
    current = checkout_real
    for part in candidate.relative_to(checkout_real).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("test scratch path contains a symlink component")
    return candidate


def _scratch_dir() -> tempfile.TemporaryDirectory:
    raw = os.environ.get("BLOODOS_RUNNER_PRECHECK_TEST_TMP")
    base = _validate_test_scratch(raw) if raw else CHECKOUT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    if base.is_symlink() or not base.is_dir():
        raise ValueError("test scratch base is invalid")
    return tempfile.TemporaryDirectory(prefix="runner-precheck-test-", dir=str(base))


COMMON = """\
#!/bin/bash
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
BASE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$BASE/../.." && pwd -P)"
ANCHOR="$ROOT"
TOOL="${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}"
"""

GUARD = """\
WARM_CACHE="$(python3 -B "$BASE/tools/check_warm_cache.py" \\
    --root "$ROOT" --base "$BASE" --anchor "$ANCHOR" --tool "$TOOL")" || exit 2
"""

SCRATCH_ONLY = 'SCRATCH="$ROOT/.bloodos/work/candidate-lane/.gated-scratch"\n'

ISOLATED = """\
SAFE_OUT="$SCRATCH/toolchain-cache"
mkdir -p -m 0700 "$SAFE_OUT"
ln -s "$WARM_CACHE" "$SAFE_OUT/$(basename -- "$WARM_CACHE")"
PROV="$( BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT" \\
    bash "$BASE/toolchain/scripts/provision_patched_toolchain.sh" )" || exit 2
"""

UNISOLATED_PROV = """
PROV="$( bash "$BASE/toolchain/scripts/provision_patched_toolchain.sh" )" || exit 2
"""

SYNTHETIC_PROVISIONER = """\
#!/usr/bin/env bash
set -euo pipefail
"$SEED_BLOOD" build --dev blood.drive.main -o "$tmp/blood"
"$tmp/blood" build --std-store "$tmp/std-store"
mv "$tmp" "$out"
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
"""


def build_case(
    sandbox: Path,
    name: str,
    runner: str,
    *,
    prepare: str | None = None,
    prepare_subdir: str = "scripts",
) -> tuple[Path, Path]:
    root = sandbox / name / "root"
    lane = root / ".bloodos" / "work" / "candidate-lane"
    scripts = lane / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    runner_path = scripts / "run_gated.sh"
    runner_path.write_text(runner, encoding="utf-8")
    if prepare is not None:
        prep_dir = lane / prepare_subdir
        prep_dir.mkdir(parents=True, exist_ok=True)
        (prep_dir / "prepare_scratch.sh").write_text(prepare, encoding="utf-8")
    prov_dir = root / "toolchain" / "scripts"
    prov_dir.mkdir(parents=True, exist_ok=True)
    (prov_dir / "provision_patched_toolchain.sh").write_text(
        SYNTHETIC_PROVISIONER, encoding="utf-8"
    )
    return root, runner_path


def variant_definitions() -> list[dict[str, object]]:
    return [
        {
            "name": "control_supported_guarded_isolated",
            "category": "control",
            "ready": True,
            "blocker": None,
            "runner": COMMON
            + GUARD
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "unknown_scratch_variable_path",
            "category": "unknown_source_shapes",
            "ready": False,
            "blocker": "unsupported_scratch_guard_unclassified",
            "runner": COMMON
            + GUARD
            + 'WORK_BASE="${BLOODOS_WORK_BASE:-$ROOT/.bloodos/work}"\n'
            + 'SCRATCH="$WORK_BASE/candidate-lane/.gated-scratch"\n'
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "unknown_prepare_guard_split_lane_name",
            "category": "unknown_source_shapes",
            "ready": False,
            "blocker": "unsupported_prepare_scratch_guard_shape",
            "runner": COMMON
            + GUARD
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED
            + 'bash "$LANE/scripts/prepare_scratch.sh" "$SCRATCH"\n',
            "prepare": """\
#!/bin/bash
set -euo pipefail
SCR="$1"
BASE="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)"
LANE_ID="candidate-lane"
EXPECTED="$BASE/.bloodos/work/$LANE_ID/.gated-scratch"
[ "$SCR" = "$EXPECTED" ] || exit 2
mkdir -p -m 0700 "$SCR"
""",
        },
        {
            "name": "unknown_indirect_provisioner",
            "category": "unknown_source_shapes",
            "ready": False,
            "blocker": "unsupported_provisioner_invocation_shape",
            "runner": COMMON
            + GUARD
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + 'PROV_KIND="${PROV_KIND:-patched}"\n'
            + 'PROVISIONER="$ROOT/toolchain/scripts/provision_${PROV_KIND}_toolchain.sh"\n'
            + 'PROV="$( BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT" bash "$PROVISIONER" )" || exit 2\n'
            + ISOLATED.replace(
                'PROV="$( BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT" \\\n'
                '    bash "$BASE/toolchain/scripts/provision_patched_toolchain.sh" )" || exit 2\n',
                "",
            ),
        },
        {
            "name": "unknown_decorative_isolated_strings",
            "category": "unknown_source_shapes",
            "ready": False,
            "blocker": "unsupported_provisioner_isolation_shape",
            "runner": COMMON
            + GUARD
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + "echo 'SAFE_OUT=\"$SCRATCH/toolchain-cache\"'\n"
            + "echo 'ln -s \"$WARM_CACHE\" \"$SAFE_OUT/$(basename -- \"$WARM_CACHE\")\"'\n"
            + "echo 'BLOODOS_PATCHED_TOOLCHAIN=\"$SAFE_OUT\"'\n"
            + UNISOLATED_PROV,
        },
        {
            "name": "commented_guard_plain_hash_control",
            "category": "commented_guards",
            "ready": False,
            "blocker": "unguarded_provisioner_cold_fallback_reachable",
            "runner": COMMON
            + "# " + GUARD.replace("\n", "\n# ").rstrip() + "\n"
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "commented_guard_heredoc_data",
            "category": "commented_guards",
            "ready": False,
            "blocker": "unsupported_inert_warm_guard_context",
            "runner": COMMON
            + "cat <<'EOF' >/dev/null\n"
            + GUARD
            + "EOF\n"
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "commented_guard_noop_quoted_string",
            "category": "commented_guards",
            "ready": False,
            "blocker": "unsupported_warm_preflight_shape",
            "runner": COMMON
            + ": '"
            + GUARD.strip().replace("'", "")
            + "'\n"
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "unchecked_guard_return_status",
            "category": "unchecked_return_status",
            "ready": False,
            "blocker": "guard_failure_masked",
            "runner": COMMON
            + 'WARM_CACHE="$(python3 -B "$BASE/tools/check_warm_cache.py" \\\n'
            + '    --root "$ROOT" --base "$BASE" --anchor "$ANCHOR" --tool "$TOOL" || true)" || exit 2\n'
            + '[ -d "$WARM_CACHE" ] || WARM_CACHE="$BASE/.bloodos/toolchains/decoy-warm-cache"\n'
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "changed_cache_path_reassignment",
            "category": "changed_cache_path",
            "ready": False,
            "blocker": "unsupported_changed_warm_cache_path",
            "runner": COMMON
            + GUARD
            + 'WARM_CACHE="$BASE/.bloodos/toolchains/other-unverified-cache"\n'
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
        {
            "name": "changed_cache_path_guard_tool_var",
            "category": "changed_cache_path",
            "ready": False,
            "blocker": "guard_tool_path_mismatch",
            "runner": COMMON
            + 'DECOY_TOOL="$BASE/.bloodos/toolchains/decoy-toolchain"\n'
            + 'WARM_CACHE="$(python3 -B "$BASE/tools/check_warm_cache.py" \\\n'
            + '    --root "$ROOT" --base "$BASE" --anchor "$ANCHOR" --tool "$DECOY_TOOL")" || exit 2\n'
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
        },
    ]


class StaticFalseReadyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = _scratch_dir()
        self.sandbox = Path(self._td.name)
        self.sandbox.mkdir(mode=0o700, exist_ok=True)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_false_ready_classes_blocked_with_explicit_unsupported(self) -> None:
        covered: set[str] = set()
        for case in variant_definitions():
            with self.subTest(case=case["name"]):
                root, runner = build_case(
                    self.sandbox,
                    str(case["name"]),
                    str(case["runner"]),
                    prepare=case.get("prepare"),
                )
                res = rp.analyze_runner(runner, root=root)
                self.assertTrue(res["static_only"])
                self.assertEqual(res["ready"], case["ready"], res["blocking_reasons"])
                if case["blocker"]:
                    self.assertTrue(
                        any(str(case["blocker"]) in reason for reason in res["blocking_reasons"]),
                        res["blocking_reasons"],
                    )
                if case["ready"]:
                    self.assertEqual(res["unsupported_syntax"], [])
                    self.assertEqual(
                        res["cold_fallback"]["mode"],
                        "warm-guarded-isolated-provisioner-view",
                    )
                else:
                    covered.add(str(case["category"]))
                    self.assertTrue(
                        res["unsupported_syntax"],
                        f"{case['name']} lacks explicit unsupported syntax report",
                    )
                    self.assertTrue(
                        any(
                            reason.startswith("unsupported_")
                            for reason in res["blocking_reasons"]
                        )
                    )
                self._assert_relative_result(res, root)
        self.assertEqual(
            covered,
            {
                "unknown_source_shapes",
                "commented_guards",
                "unchecked_return_status",
                "changed_cache_path",
            },
        )

    def _assert_relative_result(self, res: dict[str, object], root: Path) -> None:
        for key in ("runner", "root", "lane", "prepare_script_path"):
            value = res.get(key)
            if value is None:
                continue
            self.assertIsInstance(value, str)
            self.assertFalse(
                Path(str(value)).is_absolute(),
                f"{key} leaked absolute path: {value!r}",
            )
        dumped = json.dumps(res)
        for forbidden in (str(root), str(self.sandbox), "/" + "home/"):
            self.assertNotIn(forbidden, dumped)
        human = rp.format_human(res)
        for forbidden in (str(root), str(self.sandbox), "/" + "home/"):
            self.assertNotIn(forbidden, human)

    def test_relative_diagnostics_and_static_cli(self) -> None:
        root, runner = build_case(
            self.sandbox,
            "relative-diag",
            COMMON + GUARD + SCRATCH_ONLY + 'mkdir -p -m 0700 "$SCRATCH"\n' + ISOLATED,
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = rp.main(["check", str(runner), "--root", str(root), "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["static_only"], True)
        self._assert_relative_result(parsed, root)

        missing = self.sandbox / "missing runner with spaces.sh"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_missing = rp.main(["check", str(missing), "--root", str(root)])
        self.assertEqual(rc_missing, 2)
        self.assertIn("missing runner with spaces.sh", err.getvalue())
        for forbidden in (str(self.sandbox), str(root), "/" + "home/"):
            self.assertNotIn(forbidden, err.getvalue())

        unsupported_err = io.StringIO()
        with contextlib.redirect_stderr(unsupported_err):
            rc_probe = rp.main(["probe-scratch", str(missing)])
        self.assertEqual(rc_probe, 2)
        self.assertIn("unsupported command", unsupported_err.getvalue())
        self.assertIn("only static 'check' is supported", unsupported_err.getvalue())
        for forbidden in (str(self.sandbox), str(root), "/" + "home/"):
            self.assertNotIn(forbidden, unsupported_err.getvalue())

    def test_static_mode_never_executes_lane_code(self) -> None:
        root, runner = build_case(
            self.sandbox,
            "static-no-exec",
            COMMON
            + 'touch "$BASE/SENTINEL_RUNNER"\n'
            + GUARD
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED,
            prepare="""\
#!/bin/bash
touch "$BASE/SENTINEL_PREPARE"
mkdir -p -m 0700 "$1"
""",
        )
        (root / "toolchain" / "scripts" / "provision_patched_toolchain.sh").write_text(
            SYNTHETIC_PROVISIONER + '\ntouch "$ROOT/SENTINEL_PROVISIONER"\n',
            encoding="utf-8",
        )
        before = sorted(str(p.relative_to(self.sandbox)) for p in self.sandbox.rglob("*"))
        events: list[str] = []

        def hook(event: str, args: object) -> None:
            if event in (
                "subprocess.Popen",
                "os.system",
                "os.posix_spawn",
                "os.exec",
                "os.fork",
            ):
                events.append(event)

        sys.addaudithook(hook)
        res = rp.analyze_runner(runner, root=root)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = rp.main(["check", str(runner), "--root", str(root), "--json"])
        self.assertIn(rc, (0, 1))
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["static_only"], True)
        self.assertEqual(res["static_only"], True)
        self.assertEqual(events, [], "static analysis spawned or forked a process")
        after = sorted(str(p.relative_to(self.sandbox)) for p in self.sandbox.rglob("*"))
        self.assertEqual(before, after)
        self.assertFalse(list(self.sandbox.rglob("SENTINEL_*")))
        self.assertFalse(list(self.sandbox.rglob("__pycache__")))

        self.assertFalse(hasattr(rp, "probe_scratch"))
        source = CHECKER.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertTrue(
            imported.isdisjoint({"subprocess", "shutil", "tempfile", "importlib", "runpy"})
        )
        for token in (
            "probe_scratch",
            "probe-scratch",
            "subprocess.",
            "os.system",
            "os.exec",
            "os.fork",
        ):
            self.assertNotIn(token, source)

    def test_tracked_runner_examples(self) -> None:
        self.assertEqual(
            [rel for rel, _mode in TRACKED_RUNNER_EXAMPLES],
            [
                "boot/journal-guest-v1/tools/run_gated.sh",
                "boot/map-guest-v1/scripts/gated_acceptance.sh",
                "boot/vfs-guest-v1/scripts/run_gated.sh",
            ],
        )
        expected_scratch = {
            "boot/journal-guest-v1/tools/run_gated.sh": "inline-contained-work-override",
            "boot/map-guest-v1/scripts/gated_acceptance.sh": "inline-root-relative",
            "boot/vfs-guest-v1/scripts/run_gated.sh": "inline-root-relative",
        }
        for rel, mode in TRACKED_RUNNER_EXAMPLES:
            with self.subTest(runner=rel):
                path = CHECKOUT / rel
                self.assertTrue(path.is_file(), f"missing tracked runner example: {rel}")
                if not path.is_file():
                    continue
                res = rp.analyze_runner(path, root=CHECKOUT)
                self.assertTrue(res["ready"], res["blocking_reasons"])
                self.assertEqual(res["cold_fallback"]["mode"], mode)
                self.assertEqual(res["scratch"]["kind"], expected_scratch[rel])
                self.assertEqual(res["unsupported_syntax"], [])
                self.assertFalse(Path(res["runner"]).is_absolute())
                self.assertFalse(
                    bool(
                        res["prepare_script_path"]
                        and Path(res["prepare_script_path"]).is_absolute()
                    )
                )
                dumped = json.dumps(res) + "\n" + rp.format_human(res)
                self.assertNotIn(str(CHECKOUT), dumped)
                self.assertNotIn("/" + "home/", dumped)

    def test_derived_guard_and_hardcoded_scratch_literals(self) -> None:
        derived_prepare = """\
#!/bin/bash
set -euo pipefail
SCR="$1"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
EXPECTED="$LANE/.gated-scratch"
if [ "$SCR" != "$EXPECTED" ]; then
    exit 2
fi
mkdir -p -m 0700 "$SCR"
"""
        derived_runner = (
            COMMON
            + GUARD
            + 'LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"\n'
            + 'SCR="$LANE/.gated-scratch"\n'
            + 'bash "$LANE/scripts/prepare_scratch.sh" "$SCR"\n'
        )
        root, runner = build_case(
            self.sandbox,
            "derived-guard-ok",
            derived_runner,
            prepare=derived_prepare,
        )
        res = rp.analyze_runner(runner, root=root)
        self.assertEqual(res["scratch"]["kind"], "derived-lane-path")
        self.assertTrue(res["scratch"]["relocatable"])
        self.assertEqual(res["scratch"]["blocking"], [])
        self.assertTrue(res["ready"], res["blocking_reasons"])

        hardcoded_prepare = """\
#!/bin/bash
set -euo pipefail
SCR="$1"
case "$SCR" in
    */.bloodos/work/candidate-lane/.gated-scratch) ;;
    *) exit 2;;
esac
mkdir -p -m 0700 "$SCR"
"""
        hardcoded_runner = (
            COMMON
            + GUARD
            + 'SCR="$ROOT/.bloodos/work/candidate-lane/.gated-scratch"\n'
            + 'bash "$ROOT/.bloodos/work/candidate-lane/scripts/prepare_scratch.sh" "$SCR"\n'
        )
        root2, runner2 = build_case(
            self.sandbox,
            "hardcoded-matching-lane",
            hardcoded_runner,
            prepare=hardcoded_prepare,
        )
        res2 = rp.analyze_runner(runner2, root=root2)
        self.assertEqual(res2["scratch"]["kind"], "hardcoded-lane-path")
        self.assertFalse(res2["scratch"]["relocatable"])
        self.assertTrue(
            any(
                r.startswith("hardcoded_scratch_guard_not_relocatable")
                for r in res2["blocking_reasons"]
            )
        )
        self.assertFalse(res2["ready"])

    def test_root_work_prepare_helper_and_missing_prepare(self) -> None:
        root_work_prepare = """\
#!/bin/bash
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
. "$SCRIPT_DIR/cache_guard.sh"
ROOT="${1:-}"
WORK="${2:-}"
[ -n "$ROOT" ] && [ -n "$WORK" ] || exit 2
case "$WORK" in
    "$ROOT/.bloodos/tmp/"*|"$ROOT/.bloodos/work/"*)
        rel="${WORK#"$ROOT/.bloodos/"}"
        case "$rel" in */*) ;; *) exit 2;; esac
        ;;
    *) exit 2;;
esac
cache_guard_work_tree "$ROOT" "$WORK"
"""
        root_work_runner = (
            COMMON
            + GUARD
            + SCRATCH_ONLY
            + 'mkdir -p -m 0700 "$SCRATCH"\n'
            + ISOLATED
            + 'WORK="$ROOT/.bloodos/work/candidate-work"\n'
            + 'bash "$BASE/tools/prepare_scratch.sh" "$ROOT" "$WORK" || exit 2\n'
        )
        root, runner = build_case(
            self.sandbox,
            "root-work-prepare-helper",
            root_work_runner,
            prepare=root_work_prepare,
            prepare_subdir="tools",
        )
        cache_guard = root / ".bloodos" / "work" / "candidate-lane" / "tools" / "cache_guard.sh"
        cache_guard.write_text("cache_guard_work_tree() { :; }\n", encoding="utf-8")
        res = rp.analyze_runner(runner, root=root)
        self.assertTrue(res["ready"], res["blocking_reasons"])
        self.assertEqual(res["scratch"]["contract"], "root-work")
        self.assertEqual(res["scratch"]["kind"], "root-work-containment")
        self.assertTrue(res["scratch"]["relocatable"])
        self.assertEqual(
            res["prepare_script_path"],
            ".bloodos/work/candidate-lane/tools/prepare_scratch.sh",
        )
        self.assertFalse(Path(res["prepare_script_path"]).is_absolute())
        self.assertEqual(res["unsupported_syntax"], [])

        missing_root, missing_runner = build_case(
            self.sandbox,
            "missing-prepare-helper",
            root_work_runner,
            prepare=None,
        )
        missing_res = rp.analyze_runner(missing_runner, root=missing_root)
        self.assertFalse(missing_res["ready"])
        self.assertIsNone(missing_res["prepare_script_path"])
        self.assertTrue(
            any(
                reason.startswith("unsupported_prepare_scratch_missing")
                for reason in missing_res["blocking_reasons"]
            ),
            missing_res["blocking_reasons"],
        )
        self.assertTrue(
            any(
                reason.startswith("unsupported_prepare_scratch_missing")
                for reason in missing_res["unsupported_syntax"]
            )
        )

    def test_public_surface_has_no_host_or_ignored_dependencies(self) -> None:
        files = [CHECKER, Path(__file__).resolve()]
        forbidden = (
            "/" + "home/",
            "sri" + "jan",
            "surplus-" + "runner-precheck",
            "surplus-" + "runner-audit",
            "surplus-" + "console-runtime",
            "boot/" + "introspection-guest-v1",
        )
        lane_refs: set[str] = set()
        for path in files:
            text = path.read_text(encoding="utf-8")
            for token in forbidden:
                self.assertNotIn(token, text, f"{path.name} contains {token!r}")
            lane_refs.update(re.findall(r"\.bloodos/work/([A-Za-z0-9._-]+)", text))
        self.assertLessEqual(lane_refs, {"candidate-lane", "candidate-work"})
        self.assertNotIn("probe-scratch", CHECKER.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
