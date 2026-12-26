#!/usr/bin/env python3
"""Portable invariants for the verification/ipc/waitset independently reproduced candidate.

No Blood compiler/build/VM/native, QEMU, scope, external scratch, Git write,
worktree, delegation, or wait. Reads only the lane's own files plus pinned
published scheduler/IPC inputs (and the published host reference model) under
an explicit root. All checks are pure static/model checks.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

# Frozen-ready source identity preserved for provenance only. package.blood
# remains byte-identical; runtime isolated corrections fixed multi-failure
# call-site `try`/catch lint/type misuse in demo.blood and waitset_tests.blood,
# dropped unused SchedulerError from Waitset.resolve fails, and added the
# scoped blood-lint.json allowance matching published scheduler/IPC lanes.
FROZEN_READY_LANE_SOURCES = {
    "waitset.blood": "bde68b0e5d7e37c6d44144c86c6d08788f076b82a702eb416c254c74df49b2a7",
    "waitset_tests.blood": "d9d0d507292f839e1c5cdece8d9e680ba3a195addac1fdb1c05ffee56566de42",
    "demo.blood": "79af4b0d65887d88064bc31b155e6df5f36abc308f8c9d0770482793532996fe",
    "package.blood": "d68b04c56e109cb9af4ba676e10167b467fb00f11cd21cec8287ae0cac38ef49",
}

# Current isolated candidate identity.
REVIEWED_LANE_SOURCES = {
    "waitset.blood": "539ee67eb5edbbf1a67b6d1d2bb8dad416a105cd821f193ddf6199556d6cb340",
    "waitset_tests.blood": "c70205f1548273ba31d727320cd83a7e4c7f4f4cce7dec63a97deb913856a65b",
    "demo.blood": "5dd532df1f1b5f3429efaf30e96a6ce2d6922b87b5f232b8225c8889405a32fa",
    "package.blood": "d68b04c56e109cb9af4ba676e10167b467fb00f11cd21cec8287ae0cac38ef49",
    "blood-lint.json": "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f",
}

PUBLISHED_INPUTS = {
    "components/scheduler/scheduler.blood": "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "components/ipc/ipc.blood": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "boot/task-guest-v1/tools/blood_model.py": "5694aa08350846cc4f521cc9123ed2a133d60654e671efc96ac96b5a913f753f",
}

# Exact staged external dependency set. Guest shims (scheduler_guest.blood /
# ipc_guest.blood) and component package.blood files are not dependencies of
# the standalone waitset package and must not enter the stage.
STAGE_DEPENDENCIES = {
    "scheduler.blood": "components/scheduler/scheduler.blood",
    "ipc.blood": "components/ipc/ipc.blood",
}

STAGE_SCOPE = (
    "verification/ipc/waitset independently reproduced waitset stage against "
    "published scheduler/IPC; corrected call sites and scoped lint config"
)

EXPECTED_TEST_NAMES = [
    "bounded config, entry capacity, snapshots, clear and init",
    "readiness-before-block picks lowest ready index and cancels earlier tokens",
    "blocked wait uses serialized notify and deterministic resolve winner",
    "explicit cancellation cancels tokens wakes owner and prevents dispatch",
    "revocation wakes blocked owner and deterministically reports cancellation or ready winner",
    "rollback on waitset and realm waiter capacity exhaustion and revoked handle",
    "task cancellation and slot reuse reject stale waitset and clean tokens",
    "stale notify after external wake and key reuse preserves other waiter",
    "arm rejects duplicate wait key while another task is blocked",
    "armed init rejects busy and preserves token ownership",
    "failed notify WrongOwner keeps blocked obligation and retries after wait-slot reuse",
    "failed cancel under waiter exhaustion reclaims slot and retry wakes owner",
    "stale token after endpoint close and waiter slot reuse preserves new waiter",
]

EXPECTED_NAMESPACES = {
    "waitset.blood": ["waitset"],
    "waitset_tests.blood": ["waitset.tests"],
    "demo.blood": ["waitset.demo"],
    "package.blood": [],
    "blood-lint.json": [],
    "scheduler.blood": ["scheduler"],
    "ipc.blood": ["ipc"],
}

FORBIDDEN_SOURCE_PATTERNS = [
    (r"\bstd\.", "std"),
    (r"\bVec\b", "Vec"),
    (r"\bBox\b", "Box"),
    (r"\bString\b", "String"),
    (r"\buse\b", "use"),
    (r"\bextern\b", "extern"),
    (r"\bsyscall\b", "syscall"),
    (r"\blibc\b", "libc"),
    (r"#\[", "attribute"),
]

FORBIDDEN_NAMESPACE_PATTERNS = [
    (r"\bjournal\.", "journal"),
    (r"\bvfs\.", "vfs"),
    (r"\bmemory\.", "memory"),
    (r"\belf\.", "elf"),
    (r"\bvm\.", "vm"),
    (r"\bsessions\.", "sessions"),
    (r"\brecovery\.", "recovery"),
    (r"\bserial\.", "serial"),
    (r"\bintrospection\.", "introspection"),
    (r"\bcore\.", "core"),
    (r"\balloc\.", "alloc"),
]


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def strip_comments(text: str) -> str:
    out = []
    in_block = False
    for line in text.splitlines():
        buf = ""
        i = 0
        while i < len(line):
            if in_block:
                if line[i:i + 2] == "*/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            elif line[i:i + 2] == "/*":
                in_block = True
                i += 2
            elif line[i:i + 2] == "//":
                break
            else:
                buf += line[i]
                i += 1
        out.append(buf)
    return "\n".join(out)


def balanced(text: str) -> tuple[bool, str]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    i = 0
    in_string = in_line = in_block = False
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_line:
            if ch == "\n":
                in_line = False
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return False, f"unexpected {ch} at {i}"
            stack.pop()
        i += 1
    if in_string or in_block:
        return False, "unterminated string/comment"
    if stack:
        return False, "unclosed " + "".join(stack)
    return True, "balanced"


def scan_test_declarations(text: str) -> list[str]:
    cleaned = strip_comments(text)
    return re.findall(r'^\s*test\s+"([^"]+)"\s*\{', cleaned, re.MULTILINE)


def scan_namespaces(text: str) -> list[str]:
    cleaned = strip_comments(text)
    return re.findall(r"^\s*namespace\s+([A-Za-z0-9_.]+)\s*;", cleaned, re.MULTILINE)


def drop_test_block(text: str, ordinal: int = 0) -> str:
    """Remove one complete top-level `test "..." { ... }` block (test copy only)."""
    matches = list(re.finditer(r'(?m)^\s*test\s+"[^"]+"\s*\{', text))
    if ordinal >= len(matches):
        return text
    match = matches[ordinal]
    brace = match.end() - 1
    depth = 0
    i = brace
    in_string = in_line = in_block = False
    end = len(text)
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_line:
            if ch == "\n":
                in_line = False
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
        i += 1
    start = match.start()
    if start > 0 and text[start - 1] == "\n":
        start -= 1
    return text[:start] + text[end:]


def extract_fn(text: str, signature: str) -> str:
    start = text.find(signature)
    if start < 0:
        return ""
    brace = text.find("{", start)
    if brace < 0:
        return ""
    if "fails" in text[start:brace]:
        depth = 0
        i = brace
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    brace = text.find("{", i + 1)
                    break
            i += 1
        if brace < 0:
            return ""
    depth = 0
    i = brace
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    return ""


def multi_failure_functions(text: str) -> set[str]:
    """Collect function/method names whose `fails { ... }` set names >1 type."""
    cleaned = strip_comments(text)
    names: set[str] = set()
    pattern = re.compile(
        r"\bfn\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\([^)]*\)[^{;\n]*\bfails\s*\{([^}]*)\}"
    )
    for match in pattern.finditer(cleaned):
        failures = [part.strip() for part in match.group(2).split(",") if part.strip()]
        if len(failures) > 1:
            names.add(match.group(1).split(".")[-1])
    return names


def audit_multi_failure_try(sources: dict[str, str]) -> list[str]:
    """Reject direct `try <call>` on a multi-failure callee.

    Blood's `try <expr>` wraps exactly one failure type into Result; a call
    whose `fails` set names two or more types must use an explicit
    `try { ... } catch { ... }` (or `?` where enclosing failure propagation
    permits). This is the cheapest host-static regression for the earliest
    gated compile failure.
    """
    multi: set[str] = set()
    cleaned_sources: dict[str, str] = {}
    for name, text in sources.items():
        multi |= multi_failure_functions(text)
        cleaned_sources[name] = strip_comments(text)
    if not multi:
        return []
    errors: list[str] = []
    pattern = re.compile(r"\btry\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\(")
    for name, cleaned in sorted(cleaned_sources.items()):
        for match in pattern.finditer(cleaned):
            callee = match.group(1).split(".")[-1]
            if callee in multi:
                errors.append(f"multi_failure_direct_try:{name}:{match.group(1)}")
    return errors


def expected_stage_files(root: Path, lane: Path) -> tuple[dict[str, bytes], list[str]]:
    errors: list[str] = []
    files: dict[str, bytes] = {}
    for name, expected_hash in REVIEWED_LANE_SOURCES.items():
        path = lane / name
        if path.is_symlink() or not path.is_file():
            errors.append(f"lane_source_missing: {name}")
            continue
        data = path.read_bytes()
        if sha_bytes(data) != expected_hash:
            errors.append(f"reviewed_identity: {name} sha256 {sha_bytes(data)} != {expected_hash}")
        files[name] = data
    for target, rel in STAGE_DEPENDENCIES.items():
        path = root / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"published_dependency_missing: {rel}")
            continue
        data = path.read_bytes()
        expected_hash = PUBLISHED_INPUTS[rel]
        if sha_bytes(data) != expected_hash:
            errors.append(
                f"published_dependency_drift: {rel} sha256 {sha_bytes(data)} != {expected_hash}"
            )
        files[target] = data
    model = root / "boot/task-guest-v1/tools/blood_model.py"
    if model.is_symlink() or not model.is_file():
        errors.append("published_dependency_missing: boot/task-guest-v1/tools/blood_model.py")
    elif sha_path(model) != PUBLISHED_INPUTS["boot/task-guest-v1/tools/blood_model.py"]:
        errors.append("published_dependency_drift: boot/task-guest-v1/tools/blood_model.py")
    return files, errors


def manifest_text(files: dict[str, bytes]) -> str:
    lines = [f"{sha_bytes(files[name])}  {name}" for name in sorted(files)]
    return "\n".join(lines) + "\n"


def audit_lane(lane: Path) -> list[str]:
    errors: list[str] = []
    for name, expected_hash in REVIEWED_LANE_SOURCES.items():
        path = lane / name
        if path.is_symlink() or not path.is_file():
            errors.append(f"lane_source_missing: {name}")
            continue
        actual = sha_path(path)
        if actual != expected_hash:
            errors.append(f"reviewed_identity: {name} sha256 {actual} != {expected_hash}")
    return errors


def audit_wake_obligations(source_text: str) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []

    def need(ok: bool, name: str, detail: str = ""):
        checks.append((name, bool(ok), detail))

    arm_body = extract_fn(source_text, "pub fn Waitset.arm(")
    init_body = extract_fn(source_text, "pub fn Waitset.init(")
    notify_body = extract_fn(source_text, "pub fn Waitset.notify(")
    resolve_body = extract_fn(source_text, "pub fn Waitset.resolve(")
    cancel_body = extract_fn(source_text, "pub fn Waitset.cancel(")
    release_body = extract_fn(source_text, "priv fn release_blocked_tokens(")
    blocked_body = extract_fn(source_text, "priv fn owner_blocked_on_key(")
    need(bool(arm_body), "arm_body_present")
    need(bool(init_body), "init_body_present")
    need(bool(notify_body), "notify_body_present")
    need(bool(resolve_body), "resolve_body_present")
    need(bool(cancel_body), "cancel_body_present")
    need(bool(release_body), "release_blocked_tokens_present")
    need(bool(blocked_body), "owner_blocked_on_key_present")

    # Token ownership: armed init refuses Busy before mutation; arm rejects a
    # duplicate wait key before registering tokens or blocking.
    need("if !(w.state is WaitsetState.Idle)" in init_body, "init_busy_guard")
    need("fail WaitsetError.Busy" in init_body, "init_busy_failure")
    busy_pos = init_body.find("fail WaitsetError.Busy")
    owner_assign = init_body.find("w.owner =")
    need(0 <= busy_pos < owner_assign, "init_busy_pre_mutation")
    need("s.waiter_count(w.wait_key) != 0u64" in arm_body, "arm_key_uniqueness_guard")
    need("fail WaitsetError.WrongOwner" in arm_body, "arm_key_collision_wrongowner")
    key_pos = arm_body.find("s.waiter_count(w.wait_key) != 0u64")
    wait_pos = arm_body.find("r.wait(w.actor")
    block_pos = arm_body.find("s.block_current(w.wait_key)")
    need(0 <= key_pos < wait_pos < block_pos, "arm_key_guard_before_tokens_and_block")
    need("rollback_arm" in arm_body, "arm_failure_rollback")

    # Wake validity/obligation: owner-blocked-on-key helper and failed wake
    # cleanup that cancels tokens while preserving Blocked and the obligation.
    need("s.task_state(w.owner)" in blocked_body, "owner_blocked_reads_task_state")
    need(".Blocked { wait_key }" in blocked_body, "owner_blocked_matches_blocked")
    need("wait_key == w.wait_key" in blocked_body, "owner_blocked_matches_key")
    need("cancel_token" in release_body, "release_blocked_cancels_tokens")
    need("token_live = false" in release_body, "release_blocked_clears_live")
    need("cancelled = true" in release_body, "release_blocked_marks_cancelled")
    need("WaitsetState.Idle" not in release_body and "w.state =" not in release_body,
         "release_blocked_keeps_state")
    need("if !owner_blocked_on_key(s, w)" in notify_body, "notify_owner_blocked_guard")
    need(notify_body.find("if !owner_blocked_on_key(s, w)")
         < notify_body.find("fail WaitsetError.WakeupLost"),
         "notify_guard_before_wakeup_lost")
    need(notify_body.count("release_blocked_tokens") >= 7,
         "notify_wake_failure_releases_to_blocked",
         str(notify_body.count("release_blocked_tokens")))
    need(notify_body.count("cleanup_stale(mut w, mut r)") == 6,
         "notify_cleanup_only_stale_or_unblocked",
         str(notify_body.count("cleanup_stale(mut w, mut r)")))
    need(notify_body.count("s.wake_one(w.wait_key)") >= 2,
         "notify_wake_paths_present")
    need("w.state = WaitsetState.Idle" not in notify_body,
         "notify_never_resets_idle")
    need(resolve_body.count("cancel_token") >= 3, "resolve_defensive_cancel")
    need("release_live_tokens(mut w, mut r)" in resolve_body, "resolve_releases_tokens")
    need(resolve_body.count("w.state = WaitsetState.Idle") == 1,
         "resolve_single_idle_transition")
    need(cancel_body.count("release_blocked_tokens") >= 3,
         "cancel_wake_failure_releases_to_blocked",
         str(cancel_body.count("release_blocked_tokens")))
    need(cancel_body.count("w.state = WaitsetState.Idle") == 1,
         "cancel_single_idle_transition")
    need("release_live_tokens(mut w, mut r)" in cancel_body, "cancel_releases_tokens")
    need("s.task_state(w.owner)" in cancel_body and "wait_key == w.wait_key" in cancel_body,
         "cancel_wake_only_when_owner_blocked_on_key")
    cleaned = strip_comments(source_text)
    need("next_order" not in cleaned, "source_does_not_touch_private_scheduler_order")
    need("init_guest" not in cleaned, "source_no_guest_shim_dependency")
    return checks


def audit_stage(root: Path, lane: Path, stage_dir: Path | None = None) -> dict:
    stage_dir = stage_dir if stage_dir is not None else lane / "stage"
    errors: list[str] = []
    errors.extend(audit_lane(lane))
    expected_files, dep_errors = expected_stage_files(root, lane)
    errors.extend(dep_errors)
    expected_names = sorted(list(expected_files) + ["MANIFEST.sha256", "stage.json"])

    if stage_dir.is_symlink() or not stage_dir.is_dir():
        errors.append("stage_missing_or_symlinked")
        return {"errors": errors, "checks": [], "test_names": []}

    actual_names = sorted(p.name for p in stage_dir.iterdir())
    if actual_names != expected_names:
        errors.append(f"stage_entries: {actual_names} != {expected_names}")
    for path in stage_dir.rglob("*"):
        if path.is_symlink():
            errors.append(f"stage_symlink: {path.relative_to(stage_dir)}")

    for name in REVIEWED_LANE_SOURCES:
        staged = stage_dir / name
        lane_path = lane / name
        if staged.is_symlink() or not staged.is_file():
            errors.append(f"stage_source_missing: {name}")
        elif name in expected_files and staged.read_bytes() != expected_files[name]:
            category = "source_drift" if lane_path.is_file() else "stage_source"
            errors.append(f"{category}: {name} differs from lane source")
    for name, rel in STAGE_DEPENDENCIES.items():
        staged = stage_dir / name
        if staged.is_symlink() or not staged.is_file():
            errors.append(f"stale_dependency: {name} missing")
        elif name in expected_files and staged.read_bytes() != expected_files[name]:
            errors.append(f"stale_dependency: {name} differs from published {rel}")

    if all(name in expected_files
           for name in list(REVIEWED_LANE_SOURCES) + list(STAGE_DEPENDENCIES)):
        manifest = manifest_text(expected_files)
        manifest_path = stage_dir / "MANIFEST.sha256"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            errors.append("stage_manifest_missing")
        elif manifest_path.read_text(encoding="utf-8") != manifest:
            errors.append("stage_manifest_mismatch")
        info_path = stage_dir / "stage.json"
        if info_path.is_symlink() or not info_path.is_file():
            errors.append("stage_json_missing")
        else:
            try:
                info = json.loads(info_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"stage_json_invalid: {exc}")
                info = {}
            if info.get("schema") != 1:
                errors.append("stage_json_schema")
            if info.get("scope") != STAGE_SCOPE:
                errors.append(f"stage_json_scope: {info.get('scope')!r}")
            expected_hashes = {name: sha_bytes(data) for name, data in sorted(expected_files.items())}
            if info.get("files") != expected_hashes:
                errors.append("stage_json_files_mismatch")
            if info.get("read_only_sources") != STAGE_DEPENDENCIES:
                errors.append(
                    f"stage_json_dependency_set: {info.get('read_only_sources')!r} != "
                    f"{STAGE_DEPENDENCIES!r}"
                )
            if info.get("manifest_sha256") != sha_bytes(manifest.encode("utf-8")):
                errors.append("stage_json_manifest_hash_mismatch")

    # Source hygiene / exact namespaces / exact test discovery on staged bytes.
    test_names: list[str] = []
    if stage_dir.is_dir():
        for name in sorted(expected_files):
            path = stage_dir / name
            if not path.is_file() or path.is_symlink():
                continue
            text = path.read_text(encoding="utf-8")
            ok, detail = balanced(text)
            if not ok:
                errors.append(f"source_balance: {name}: {detail}")
            if "\t" in text:
                errors.append(f"source_tab: {name}")
            namespaces = scan_namespaces(text)
            if namespaces != EXPECTED_NAMESPACES.get(name):
                errors.append(
                    f"dependency_namespace: {name} has {namespaces} expected "
                    f"{EXPECTED_NAMESPACES.get(name)}"
                )
            cleaned = strip_comments(text)
            if "let mut" in cleaned:
                errors.append(f"source_let_mut: {name}")
            if name in REVIEWED_LANE_SOURCES:
                for pattern, label in FORBIDDEN_SOURCE_PATTERNS:
                    if re.search(pattern, cleaned):
                        errors.append(f"source_forbidden_{label}: {name}")
                for pattern, label in FORBIDDEN_NAMESPACE_PATTERNS:
                    if re.search(pattern, cleaned):
                        errors.append(f"dependency_forbidden_{label}: {name}")
                if "init_guest" in cleaned:
                    errors.append(f"dependency_guest_shim: {name}")
            tests = scan_test_declarations(text)
            if tests:
                if name != "waitset_tests.blood":
                    errors.append(f"test_discovery_unexpected_file: {name} has {len(tests)}")
                else:
                    test_names = tests
        if test_names != EXPECTED_TEST_NAMES:
            missing = [n for n in EXPECTED_TEST_NAMES if n not in test_names]
            extra = [n for n in test_names if n not in EXPECTED_TEST_NAMES]
            errors.append(
                f"test_discovery: count={len(test_names)} expected=13 "
                f"missing={missing} extra={extra} order_match={test_names == EXPECTED_TEST_NAMES}"
            )
        if len(set(test_names)) != len(test_names):
            errors.append("test_discovery_duplicate_name")

        tests_text = (
            (stage_dir / "waitset_tests.blood").read_text(encoding="utf-8")
            if (stage_dir / "waitset_tests.blood").is_file() else ""
        )
        for needle in [
            "priv fn token_of(outcome: ipc.WaitOutcome) -> ipc.WaitToken",
            "waitset.WaitsetError.WrongOwner",
            "ipc.Failure.WaitLimit",
            "ipc.WaitStatus.Waiting",
            "r.close_endpoint(actor_a, e1.handle)?",
            "closed.cancelled_waits == 1u64",
            "s.block_current(150u64)? == b",
            "s.block_current(150u64)? == a",
            "rep.cancelled_tokens == 0u64 && rep.woke",
            ".WokenCancelled { index } => assert index == 0u64",
        ]:
            if needle not in tests_text:
                errors.append(f"native_regression_token_missing: {needle}")

        pkg = (stage_dir / "package.blood").read_text(encoding="utf-8") \
            if (stage_dir / "package.blood").is_file() else ""
        if 'caps: []' not in pkg:
            errors.append("package_caps_not_empty")
        if 'entry: "waitset.demo.main"' not in pkg:
            errors.append("package_entry_mismatch")
        if "Ffi { symbols: [] }" not in pkg:
            errors.append("package_ffi_not_empty")
        package_decls = re.findall(r"\bPackage\s*\{", "\n".join(
            strip_comments((stage_dir / n).read_text(encoding="utf-8"))
            for n in ("package.blood", "waitset.blood") if (stage_dir / n).is_file()
        ))
        if len(package_decls) != 1:
            errors.append(f"package_count: {len(package_decls)}")

        lint_path = stage_dir / "blood-lint.json"
        if lint_path.is_file() and not lint_path.is_symlink():
            try:
                lint = json.loads(lint_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"lint_config_invalid: {exc}")
                lint = {}
            if sorted(lint.get("allow", [])) != ["large_copy_struct", "unwired_export"]:
                errors.append(f"lint_config_allow: {lint.get('allow')!r}")
            if set(lint) != {"allow"}:
                errors.append(f"lint_config_keys: {sorted(lint)}")
        else:
            errors.append("lint_config_missing")

        demo_path = stage_dir / "demo.blood"
        if demo_path.is_file() and not demo_path.is_symlink():
            demo_text = demo_path.read_text(encoding="utf-8")
            if "pub fn main() -> u8 {" not in demo_text:
                errors.append("demo_main_signature")
            if "pub fn main() -> u8 fails" in demo_text:
                errors.append("demo_main_fails_row")
            if "priv fn same_task(" not in demo_text:
                errors.append("demo_same_task_helper_missing")
            main_start = demo_text.find("pub fn main() -> u8 {")
            if main_start >= 0:
                main_text = demo_text[main_start:]
                if "_ =>" in main_text:
                    errors.append("demo_main_catch_all")
                if "run()?" not in main_text:
                    errors.append("demo_main_missing_run")
                if "ipc.Failure.TeardownIncomplete => 1u8" not in main_text:
                    errors.append("demo_main_incomplete_exhaustive_catch")

        staged_texts = {
            name: (stage_dir / name).read_text(encoding="utf-8")
            for name in expected_files
            if (stage_dir / name).is_file() and not (stage_dir / name).is_symlink()
        }
        errors.extend(audit_multi_failure_try(staged_texts))

    checks: list[tuple[str, bool, str]] = []
    source_path = stage_dir / "waitset.blood"
    if source_path.is_file() and not source_path.is_symlink():
        checks = audit_wake_obligations(source_path.read_text(encoding="utf-8"))
        for name, ok, detail in checks:
            if not ok:
                errors.append(f"wake_obligation_{name}" + (f": {detail}" if detail else ""))
    else:
        errors.append("wake_obligation_source_missing")
    return {"errors": errors, "checks": checks, "test_names": test_names}
