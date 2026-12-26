#!/usr/bin/env python3
"""Isolated regression tests for the public-snapshot Git-tree helper audit.

Run from the checkout/test directory (lightweight, stdlib-only):
    TMPDIR="$PWD/.bloodos/tmp" python3 -B -m unittest -v \
      coordination/tests/test_profile_snapshot_review.py

Fixtures are temporary Git repositories created under the configured scratch
root (default ``<checkout>/.bloodos/tmp``), which is ignored and never shared.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import generate_profiles as gp  # noqa: E402

SCRATCH_ROOT = Path(
    os.environ.get("PROFILE_REVIEW_SCRATCH", str(ROOT / ".bloodos" / "tmp"))
)
SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)


def git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def init_repo(root: Path, files: dict[str, str | bytes], object_format: str = "sha256") -> str:
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", f"--object-format={object_format}")
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    if files:
        git(root, "add", "-A")
    return git(root, "write-tree")


def fixture_config(preserve_paths: list[str]) -> dict:
    return {
        "suites": [
            {
                "id": "fixture",
                "title": "fixture",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "preserve_paths": list(preserve_paths),
            }
        ]
    }


def profile_doc(snapshot: dict, *, include_modes: bool = False, include_minimal: bool = False) -> dict:
    profile: dict = {
        "hydration": "absent",
        "inputs": snapshot["inputs"],
        "combined_input_sha256": snapshot["combined_input_sha256"],
    }
    if not include_minimal:
        profile["description"] = "fixture public snapshot"
        profile["hydrated_inputs_present"] = False
    if include_modes:
        profile["mode_inputs"] = snapshot["mode_inputs"]
        profile["combined_mode_sha256"] = snapshot["combined_mode_sha256"]
    return {
        "schema": 1,
        "type": "orchestration_input_profiles",
        "profiles": {
            "public_checkout": profile,
            "hydrated_inputs": {
                "description": "fixture hydrated profile",
                "hydration": "complete",
                "hydrated_inputs_present": True,
                "inputs": dict(snapshot["inputs"]),
                "combined_input_sha256": snapshot["combined_input_sha256"],
            },
        },
    }


class ProfileSnapshotAuditTests(unittest.TestCase):
    def scratch(self):
        return tempfile.TemporaryDirectory(prefix="review-", dir=str(SCRATCH_ROOT))

    def test_sha256_tree_export_and_trailing_slash_parity(self) -> None:
        for object_format, expected_len in (("sha256", 64), ("sha1", 40)):
            with self.subTest(object_format=object_format), self.scratch() as td:
                root = Path(td) / "repo"
                tree = init_repo(
                    root,
                    {
                        "src/a.txt": "one\n",
                        "src/sub/b.bin": b"\x00\xffbinary\n",
                        "src/space name \u00fc.txt": "unicode\n",
                    },
                    object_format,
                )
                self.assertEqual(len(tree), expected_len)
                self.assertEqual(git(root, "rev-parse", "HEAD^{tree}") if False else tree, tree)
                snapshot = gp.public_snapshot_from_git_tree(root, tree, ["src"])
                self.assertEqual(snapshot["tree"], tree)
                self.assertEqual(snapshot["source"], "explicit_git_tree")
                self.assertEqual(snapshot["missing"], [])

                scratch = root / ".bloodos" / "tmp"
                scratch.mkdir(parents=True)
                candidate_files = gp.candidate_public_files(root, ["src"])
                with tempfile.TemporaryDirectory(prefix="candidate-", dir=str(scratch)) as ctd:
                    gp._materialize_public_candidate(root, Path(ctd), candidate_files)
                    expected_inputs, expected_combined = gp._hash_paths(Path(ctd), ["src"])
                self.assertEqual(snapshot["inputs"], expected_inputs)
                self.assertEqual(snapshot["combined_input_sha256"], expected_combined)

                cfg = fixture_config(["src"])
                doc = profile_doc(snapshot)
                result = gp.validate_public_snapshot(root, tree, doc, cfg)
                self.assertEqual(result["status"], "pass")
                self.assertEqual(result["validation_mode"], "explicit_git_tree_snapshot")
                self.assertIs(result["live_worktree_checked"], False)
                self.assertEqual(result["profile"], "public_checkout")

                # A config preserve path with a trailing slash is normalized for
                # tree lookup but retains the config key in the returned inputs.
                slash_snapshot = gp.public_snapshot_from_git_tree(root, tree, ["src/"])
                self.assertEqual(slash_snapshot["missing"], [])
                self.assertEqual(slash_snapshot["inputs"]["src/"], snapshot["inputs"]["src"])
                slash_doc = profile_doc(slash_snapshot)
                self.assertEqual(
                    gp.validate_public_snapshot(root, tree, slash_doc, fixture_config(["src/"]))["status"],
                    "pass",
                )

    def test_tracked_mode_and_content_changes_detected(self) -> None:
        with self.scratch() as td:
            root = Path(td) / "repo"
            tree_one = init_repo(root, {"src/a.txt": "one\n"})
            cfg = fixture_config(["src"])
            snap_one = gp.public_snapshot_from_git_tree(root, tree_one, ["src"])
            doc_one = profile_doc(snap_one)
            doc_one_modes = profile_doc(snap_one, include_modes=True)
            self.assertEqual(gp.validate_public_snapshot(root, tree_one, doc_one, cfg)["status"], "pass")

            # Executable mode change is a distinct Git tree. The legacy
            # content-only profile hash cannot distinguish it, but the explicit
            # optional mode metadata does.
            os.chmod(root / "src" / "a.txt", 0o755)
            git(root, "add", "src/a.txt")
            tree_two = git(root, "write-tree")
            self.assertNotEqual(tree_one, tree_two)
            snap_two = gp.public_snapshot_from_git_tree(root, tree_two, ["src"])
            self.assertEqual(snap_one["inputs"], snap_two["inputs"])
            self.assertEqual(snap_one["combined_input_sha256"], snap_two["combined_input_sha256"])
            self.assertNotEqual(snap_one["mode_inputs"], snap_two["mode_inputs"])
            self.assertNotEqual(snap_one["combined_mode_sha256"], snap_two["combined_mode_sha256"])
            legacy_result = gp.validate_public_snapshot(root, tree_two, doc_one, cfg)
            self.assertIs(legacy_result["mode_metadata_checked"], False)
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tree_two, doc_one_modes, cfg)
            self.assertIn("mode hash tamper/mismatch", str(ctx.exception))
            doc_two_modes = profile_doc(snap_two, include_modes=True)
            self.assertEqual(
                gp.validate_public_snapshot(root, tree_two, doc_two_modes, cfg)["status"],
                "pass",
            )

            # Working-tree tracked mode/content changes and untracked overlays
            # do not alter the explicit tree snapshot.
            (root / "src" / "a.txt").write_text("two\n", encoding="utf-8")
            os.chmod(root / "src" / "a.txt", 0o644)
            (root / "src" / "overlay.txt").write_text("overlay\n", encoding="utf-8")
            self.assertEqual(
                gp.validate_public_snapshot(root, tree_two, doc_two_modes, cfg)["status"],
                "pass",
            )
            # Staging changed content changes the tree and fails validation.
            git(root, "add", "src/a.txt")
            tree_three = git(root, "write-tree")
            self.assertNotEqual(tree_two, tree_three)
            snap_three = gp.public_snapshot_from_git_tree(root, tree_three, ["src"])
            self.assertNotEqual(snap_two["inputs"]["src"], snap_three["inputs"]["src"])
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tree_three, doc_two_modes, cfg)
            self.assertIn("hash tamper/mismatch", str(ctx.exception))

            # Live matrices still see the uncommitted content/overlay drift.
            matrices = gp.profile_matrices(root, cfg)
            self.assertNotEqual(matrices["public_inputs"]["src"], snap_two["inputs"]["src"])
            self.assertNotEqual(matrices["live_inputs"]["src"], snap_two["inputs"]["src"])
            files = gp.candidate_public_files(root, ["src"])
            self.assertIn("src/overlay.txt", files)

    def test_unsafe_paths_symlinks_submodules_rejected(self) -> None:
        with self.scratch() as td:
            root = Path(td) / "repo"
            init_repo(root, {"src/a.txt": "ok\n", "other/b.txt": "ok\n"})
            for bad in ("../escape", "/abs", ".bloodos/private", ".git/config", "src/../x", "src//x", "./src"):
                with self.subTest(bad=bad):
                    with self.assertRaises(gp.ProfileGenerationError):
                        gp.public_snapshot_from_git_tree(root, "HEAD", [bad])
            for bad in ("", "-bad", "does-not-exist", "HEAD\n"):
                with self.subTest(treeish=bad):
                    with self.assertRaises(gp.ProfileGenerationError):
                        gp.resolve_git_tree(root, bad)

            # Symlink escaping, internal, and at a preserve root are rejected.
            slash = Path(td) / "symlink"
            init_repo(slash, {"src/a.txt": "ok\n", "outside.txt": "secret\n"})
            os.symlink("../../outside.txt", slash / "src" / "escape")
            git(slash, "add", "src/escape")
            tree = git(slash, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(slash, tree, ["src"])
            self.assertIn("escaping symlink rejected", str(ctx.exception))

            inside = Path(td) / "inside"
            init_repo(inside, {"src/a.txt": "ok\n", "target/a.txt": "ok\n"})
            os.symlink("a.txt", inside / "src" / "link")
            os.symlink("target", inside / "linkroot")
            git(inside, "add", "src/link", "linkroot")
            tree = git(inside, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(inside, tree, ["src"])
            self.assertIn("public snapshot symlink rejected", str(ctx.exception))
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(inside, tree, ["linkroot"])
            self.assertIn("public snapshot symlink rejected", str(ctx.exception))

            # A blob's mode tampered to symlink is rejected.
            tamper = Path(td) / "tamper"
            init_repo(tamper, {"src/a.txt": "payload\n"})
            blob = git(tamper, "rev-parse", ":src/a.txt")
            git(tamper, "update-index", "--cacheinfo", f"120000,{blob},src/a.txt")
            tree = git(tamper, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(tamper, tree, ["src"])
            self.assertIn("public snapshot symlink rejected", str(ctx.exception))

            # Gitlinks (submodules) are rejected anywhere in the object tree.
            for rel in ("src/sub", "other/sub"):
                sub = Path(td) / f"sub-{rel.replace('/', '-')}"
                init_repo(sub, {"src/a.txt": "ok\n", "other/b.txt": "ok\n"})
                oid = git(sub, "rev-parse", ":src/a.txt")
                git(sub, "update-index", "--add", "--cacheinfo", f"160000,{oid},{rel}")
                tree = git(sub, "write-tree")
                with self.assertRaises(gp.ProfileGenerationError) as ctx:
                    gp.public_snapshot_from_git_tree(sub, tree, ["src", "other"])
                self.assertIn("gitlink mode rejected", str(ctx.exception))

            # Tracking a private .bloodos path fails even outside preserve paths.
            private = Path(td) / "private"
            init_repo(private, {"src/a.txt": "ok\n", "other/b.txt": "ok\n"})
            (private / ".bloodos").mkdir()
            (private / ".bloodos" / "secret.txt").write_text("secret\n")
            git(private, "add", "-f", ".bloodos/secret.txt")
            tree = git(private, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(private, tree, ["src"])
            self.assertIn("unsafe/private Git tree path rejected", str(ctx.exception))

    def test_unsafe_output_paths_and_atomic_write(self) -> None:
        with self.scratch() as td:
            root = Path(td) / "repo"
            init_repo(root, {"src/a.txt": "ok\n"})
            for bad in (Path("../evil.json"), Path("/tmp/evil.json"), Path(".bloodos/evil.json"), Path(".git/evil.json"), Path(".")):
                with self.subTest(bad=bad):
                    with self.assertRaises(gp.ProfileGenerationError):
                        gp._resolve_output(root, bad)
            safe = gp._resolve_output(root, Path("coordination/evidence/out.json"))
            self.assertEqual(safe, (root / "coordination/evidence/out.json").resolve())

            out = root / "out.json"
            outside = Path(td) / "outside.json"
            outside.write_text("ORIGINAL", encoding="utf-8")
            os.symlink(outside, root / "out.json.tmp")
            with mock.patch.object(gp, "build_profiles_document", return_value={"safe": True}):
                gp.generate(root, fixture_config(["src"]), out)
            self.assertEqual(outside.read_text(encoding="utf-8"), "ORIGINAL")
            self.assertFalse(out.is_symlink())
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), {"safe": True})
            leftover = sorted(
                p.name
                for p in root.iterdir()
                if p.name.startswith("out.json.") and p.name != "out.json.tmp"
            )
            self.assertEqual(leftover, [])
            self.assertTrue((root / "out.json.tmp").is_symlink())

    def test_live_drift_strict_and_snapshot_not_live(self) -> None:
        with self.scratch() as td:
            root = Path(td) / "repo"
            tree = init_repo(root, {"src/tracked.txt": "one\n", ".gitignore": ".bloodos/\n*.deb\n"})
            cfg = fixture_config(["src"])
            snapshot = gp.public_snapshot_from_git_tree(root, tree, ["src"])
            doc = profile_doc(snapshot, include_modes=True)

            (root / "src/tracked.txt").write_text("two\n", encoding="utf-8")
            (root / "src/overlay.txt").write_text("overlay\n", encoding="utf-8")
            (root / "src/payload.deb").write_bytes(b"ignored payload")
            (root / ".bloodos/private").mkdir(parents=True, exist_ok=True)
            (root / ".bloodos/private/secret.txt").write_text("private\n", encoding="utf-8")
            status_before = git(root, "status", "--porcelain")
            index_before = (root / ".git/index").read_bytes()
            with mock.patch.object(gp.shutil, "copy2", side_effect=AssertionError("copy2 called")):
                with mock.patch.object(gp.os, "link", side_effect=AssertionError("link called")):
                    again = gp.public_snapshot_from_git_tree(root, tree, ["src"])
                    result = gp.validate_public_snapshot(root, tree, doc, cfg)
            self.assertEqual(again, snapshot)
            self.assertEqual(result["status"], "pass")
            self.assertIs(result["live_worktree_checked"], False)
            self.assertEqual(git(root, "status", "--porcelain"), status_before)
            self.assertEqual((root / ".git/index").read_bytes(), index_before)
            self.assertTrue((root / ".bloodos/private/secret.txt").is_file())
            self.assertNotIn("src/payload.deb", snapshot["inputs"])
            self.assertTrue((root / "src/overlay.txt").is_file())

            matrices = gp.profile_matrices(root, cfg)
            self.assertNotEqual(matrices["public_inputs"]["src"], snapshot["inputs"]["src"])
            self.assertNotEqual(matrices["live_inputs"]["src"], snapshot["inputs"]["src"])
            files = gp.candidate_public_files(root, ["src"])
            self.assertIn("src/overlay.txt", files)
            self.assertNotIn("src/payload.deb", files)

    def test_profile_mismatch_metadata_and_cli_confusion_rejected(self) -> None:
        with self.scratch() as td:
            root = Path(td) / "repo"
            tree = init_repo(root, {"src/a.txt": "a\n"})
            cfg = fixture_config(["src"])
            snapshot = gp.public_snapshot_from_git_tree(root, tree, ["src"])
            doc = profile_doc(snapshot)
            self.assertEqual(gp.validate_public_snapshot(root, tree, doc, cfg)["status"], "pass")
            self.assertEqual(
                gp.validate_public_snapshot(root, tree, profile_doc(snapshot, include_minimal=True), cfg)["status"],
                "pass",
            )

            def bad_doc(mutator):
                copy = json.loads(json.dumps(doc))
                mutator(copy)
                return copy

            cases = {
                "doc_type": bad_doc(lambda d: d.update(type="wrong")),
                "doc_schema": bad_doc(lambda d: d.update(schema=999)),
                "doc_schema_missing": bad_doc(lambda d: d.pop("schema")),
                "hydrated_present": bad_doc(lambda d: d["profiles"]["public_checkout"].update(hydrated_inputs_present=True)),
                "hydration": bad_doc(lambda d: d["profiles"]["public_checkout"].update(hydration="complete")),
                "extra_path": bad_doc(lambda d: d["profiles"]["public_checkout"]["inputs"].update(extra="0" * 64)),
                "missing_path": bad_doc(lambda d: d["profiles"]["public_checkout"]["inputs"].pop("src")),
                "input_hash": bad_doc(lambda d: d["profiles"]["public_checkout"]["inputs"].update(src="0" * 64)),
                "input_hash_format": bad_doc(lambda d: d["profiles"]["public_checkout"]["inputs"].update(src="A" * 64)),
                "combined_hash": bad_doc(lambda d: d["profiles"]["public_checkout"].update(combined_input_sha256="f" * 64)),
                "combined_format": bad_doc(lambda d: d["profiles"]["public_checkout"].update(combined_input_sha256="not-a-hash")),
                "bare_wrong_type": {"type": "wrong", "hydration": "absent", "inputs": snapshot["inputs"], "combined_input_sha256": snapshot["combined_input_sha256"]},
                "non_string_key": {"hydration": "absent", "inputs": {**snapshot["inputs"], 1: "x"}, "combined_input_sha256": snapshot["combined_input_sha256"]},
            }
            for label, bad in cases.items():
                with self.subTest(label=label):
                    with self.assertRaises(gp.ProfileGenerationError):
                        gp.validate_public_snapshot(root, tree, bad, cfg)

            # Mode metadata mismatch is rejected when present.
            mode_doc = profile_doc(snapshot, include_modes=True)
            mode_doc["profiles"]["public_checkout"]["mode_inputs"]["src"] = "0" * 64
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tree, mode_doc, cfg)
            self.assertIn("mode hash tamper/mismatch", str(ctx.exception))

            # CLI modes stay distinct and read-only.
            snapshot_path = root / "snapshot.json"
            snapshot_path.write_text(json.dumps(doc), encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(gp.orch, "load_config", return_value=cfg), mock.patch.object(
                gp, "build_profiles_document", side_effect=AssertionError("live generator called")
            ):
                with contextlib.redirect_stdout(out):
                    rc = gp.main([
                        "--root", str(root),
                        "--validate-public-snapshot",
                        "--git-tree", tree,
                        "--snapshot", str(snapshot_path),
                    ])
            self.assertEqual(rc, 0)
            parsed = json.loads(out.getvalue())
            self.assertEqual(parsed["validation_mode"], "explicit_git_tree_snapshot")
            self.assertIs(parsed["live_worktree_checked"], False)
            self.assertEqual(parsed["profile"], "public_checkout")

            for args, needle in (
                (["--root", str(root), "--validate-public-snapshot", "--git-tree", tree, "--snapshot", str(snapshot_path), "--check"], "cannot be combined"),
                (["--root", str(root), "--validate-public-snapshot", "--git-tree", tree, "--snapshot", str(snapshot_path), "--out", "x.json"], "cannot be combined"),
                (["--root", str(root), "--validate-public-snapshot"], "requires --git-tree"),
                (["--root", str(root), "--git-tree", tree, "--check"], "require --validate-public-snapshot"),
                (["--root", str(root), "--snapshot", str(snapshot_path), "--check"], "require --validate-public-snapshot"),
            ):
                with self.subTest(args=args):
                    err = io.StringIO()
                    with mock.patch.object(gp.orch, "load_config", return_value=cfg):
                        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                            rc = gp.main(args)
                    self.assertEqual(rc, 2)
                    self.assertIn(needle, err.getvalue())


if __name__ == "__main__":
    unittest.main()
