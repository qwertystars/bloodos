#!/usr/bin/env python3
"""Execute direct descriptor-table regression fixtures against a model module.

Usage:
  python3 -B scripts/run_fixtures.py [--model scripts/fd_model.py] [--out FILE]

The fixture file is `fixtures/regressions.json`. Each operation returns a
small dict; expectations are exact key/value subsets. Errors are compared by
the model exception full kind (`FdError.X` or `VfsError.X`). The runner is
deterministic and reports the first failing step per fixture plus a summary.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
FIXTURES = LANE / "fixtures" / "regressions.json"


def load_module(path: Path):
    spec = importlib.util.spec_from_file_location("fd_model_under_test", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def expand_value(model, value):
    if isinstance(value, str) and value == "O_CLOEXEC":
        return getattr(model, "O_CLOEXEC", 0x80000)
    if isinstance(value, str) and value == "FD_CLOEXEC":
        return getattr(model, "FD_CLOEXEC", 1)
    if isinstance(value, list):
        return tuple(expand_value(model, v) for v in value)
    if isinstance(value, dict):
        return {k: expand_value(model, v) for k, v in value.items()}
    return value


def check_expected(expected, actual, prefix=""):
    errors = []
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [(prefix or "result", f"expected object, got {actual!r}")]
        for key, value in expected.items():
            if key not in actual:
                errors.append((prefix + key, f"missing key (actual={actual!r})"))
            else:
                errors.extend(check_expected(value, actual[key], prefix + key + "."))
        return errors
    if isinstance(expected, list):
        if isinstance(actual, tuple):
            actual = list(actual)
        if not isinstance(actual, list):
            return [(prefix.rstrip("."), f"expected list {expected!r}, got {actual!r}")]
        if len(expected) != len(actual):
            return [(prefix.rstrip("."), f"expected {expected!r}, got {actual!r}")]
        for i, (e, a) in enumerate(zip(expected, actual)):
            errors.extend(check_expected(e, a, f"{prefix}{i}"))
        return errors
    if expected != actual:
        return [(prefix.rstrip("."), f"expected {expected!r}, got {actual!r}")]
    return []


def run_fixture(model, fx: dict):
    trace = model.Trace(False)
    owner = fx.get("owner", 1)
    vfs_cfg = fx.get("vfs_config", {"max_nodes": 16, "max_handles": 16, "max_mounts": 4})
    vfs = model.VfsModel(owner, vfs_cfg, trace)
    root = vfs.root_handle()
    for name in fx.get("files", ["f"]):
        handle = vfs.create_file(owner, root, name.encode())
        vfs.close_handle(owner, handle)
    table_cfg = fx.get("table_config", {})
    if "table_config_expect_error" in fx:
        try:
            model.FdTableModel(owner, table_cfg, trace)
            return [("config", "expected table creation error")]
        except Exception as exc:  # noqa: BLE001
            kind = getattr(exc, "full_kind", type(exc).__name__)
            expected = fx["table_config_expect_error"]
            if kind == expected or getattr(exc, "kind", None) == expected:
                return []
            return [("config", f"expected {expected}, got {kind}")]
    table = model.FdTableModel(owner, table_cfg, trace)
    last_handle = None
    anchors: dict = {}
    events = []
    for index, step in enumerate(fx.get("steps", [])):
        op = step["op"]
        expected_error = step.get("error")
        actual = None
        actual_error = None
        try:
            if op == "open":
                actual = table.open(
                    vfs, step.get("start", anchors.get("root", root)),
                    step["path"], step.get("policy"),
                    expand_value(model, step.get("rights", {"read": True})),
                    bool(step.get("cloexec", False)),
                )
            elif op == "attach_last":
                actual = table.attach(vfs, last_handle, bool(step.get("cloexec", False)))
            elif op == "attach_raw":
                actual = table.attach(vfs, tuple(step["handle"]), bool(step.get("cloexec", False)))
            elif op == "vfs_open_path":
                opened = vfs.open_path(owner, root, step["path"], None, {"read": True})
                last_handle = opened["handle"]
                actual = {"handle": last_handle}
            elif op == "vfs_close_fd_backing":
                info = table.fd_info(vfs, tuple(step["fd"]))
                vfs.close_handle(owner, info["handle"])
                actual = {}
            elif op == "vfs_close_last":
                vfs.close_handle(owner, last_handle)
                actual = {}
            elif op == "dup":
                actual = table.dup(vfs, tuple(step["fd"]))
            elif op == "dup2":
                actual = table.dup2(vfs, tuple(step["fd"]), step["new_number"])
            elif op == "dup3":
                actual = table.dup3(
                    vfs, tuple(step["fd"]), step["new_number"],
                    expand_value(model, step["flags"]),
                )
            elif op == "dup_fd":
                actual = table.dup_fd(
                    vfs, tuple(step["fd"]), step["min_number"],
                    bool(step.get("cloexec", False)),
                )
            elif op == "close":
                actual = table.close(vfs, tuple(step["fd"]))
            elif op == "get_fd_flags":
                actual = table.get_fd_flags(vfs, tuple(step["fd"]))
            elif op == "set_fd_flags":
                actual = table.set_fd_flags(
                    vfs, tuple(step["fd"]), expand_value(model, step["flags"]),
                )
            elif op == "offset":
                actual = table.offset(vfs, tuple(step["fd"]))
            elif op == "set_offset":
                actual = table.set_offset(vfs, tuple(step["fd"]), step["offset"])
            elif op == "advance_offset":
                actual = table.advance_offset(vfs, tuple(step["fd"]), step["delta"])
            elif op == "exec":
                actual = table.exec(vfs)
            elif op == "fd_info":
                actual = table.fd_info(vfs, tuple(step["fd"]))
            elif op == "counts":
                actual = {
                    "fd_count": table.fd_count(),
                    "ofd_count": table.ofd_count(),
                    "cloexec_count": table.cloexec_count(),
                }
            elif op == "vfs_counts":
                actual = {"vfs_counts": vfs.counts()}
            elif op == "audit":
                actual = table.audit(vfs)
            elif op == "vfs_audit":
                actual = {"vfs_audit": vfs.audit()}
            elif op == "inject_generation":
                table.inject_generation(step["kind"], step["slot"], expand_value(model, step["generation"]))
                actual = {}
            elif op == "set_fd_flags_no_vfs":
                actual = table.set_fd_flags(vfs, tuple(step["fd"]), expand_value(model, step["flags"]))
            else:
                return [(f"step[{index}]", f"unknown op {op!r}")]
        except Exception as exc:  # noqa: BLE001
            actual_error = getattr(exc, "full_kind", None) or getattr(exc, "kind", None) or type(exc).__name__
        events.append([op, actual_error if actual_error else json.dumps(actual, sort_keys=True, default=str)])
        if expected_error is not None:
            if actual_error is None:
                return [(f"step[{index}] {op}", f"expected error {expected_error}, got success {actual!r}")]
            if actual_error != expected_error and getattr_from_kind(actual_error) != expected_error:
                return [(f"step[{index}] {op}", f"expected error {expected_error}, got {actual_error}")]
        else:
            if actual_error is not None:
                return [(f"step[{index}] {op}", f"unexpected error {actual_error}")]
            if "expect" in step:
                exp = expand_value(model, step["expect"])
                errors = check_expected(exp, actual)
                if errors:
                    return [(f"step[{index}] {op} {k}", v) for k, v in errors]
            if "save" in step:
                anchors[step["save"]] = actual.get("fd") if isinstance(actual, dict) else actual
    return []


def getattr_from_kind(kind: str):
    return kind.split(".")[-1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=str(HERE / "fd_model.py"))
    parser.add_argument("--fixtures", default=str(FIXTURES))
    parser.add_argument("--out")
    args = parser.parse_args()
    model = load_module(Path(args.model))
    data = json.loads(Path(args.fixtures).read_text(encoding="utf-8"))
    pass_count = 0
    fail_count = 0
    lines = [f"fixtures: model={Path(args.model).name} schema={data.get('schema')} cases={len(data['fixtures'])}"]
    for fx in data["fixtures"]:
        failures = run_fixture(model, fx)
        if failures:
            fail_count += 1
            for step, detail in failures:
                lines.append(f"FAIL {fx['name']} :: {step}: {detail}")
        else:
            pass_count += 1
            lines.append(f"PASS {fx['name']}")
    lines.append(f"fixtures: {'PASS' if fail_count == 0 else 'FAIL'} pass={pass_count} fail={fail_count}")
    text = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
