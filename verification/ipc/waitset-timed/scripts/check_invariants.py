#!/usr/bin/env python3
"""Static timer-cancellation and IPC-token-cancellation invariant derivation.

Checks the isolated corrected timed adapter source over published corrected
scheduler/clock/IPC contracts. Host-static only; no compiler/VM/QEMU.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402


def strip_comments_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end < 0:
                return "".join(out)
            i = end + 2
            continue
        if text[i] == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('"')
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def extract_fn(text: str, signature: str) -> str:
    start = text.find(signature)
    if start < 0:
        return ""
    brace = text.find("{", start)
    if brace < 0:
        return ""
    # Skip a `fails { ... }` clause preceding the function body.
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


def run_checks() -> dict:
    adapter_raw = (tc.SOURCE / "waitset_deadlines.blood").read_text(encoding="utf-8")
    adapter = strip_comments_strings(adapter_raw)
    tests = (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8")
    sched = strip_comments_strings(
        (tc.ROOT / tc.STAGE_DEPENDENCIES["scheduler.blood"]["source"]).read_text(encoding="utf-8"))
    clock = strip_comments_strings(
        (tc.ROOT / tc.STAGE_DEPENDENCIES["clock.blood"]["source"]).read_text(encoding="utf-8"))

    arm = extract_fn(adapter, "pub fn Waitset.arm(")
    notify = extract_fn(adapter, "pub fn Waitset.notify(")
    resolve = extract_fn(adapter, "pub fn Waitset.resolve(")
    cancel = extract_fn(adapter, "pub fn Waitset.cancel(")
    clear_deadline = extract_fn(adapter, "priv fn clear_deadline(")
    observe = extract_fn(adapter, "priv fn observe_timeout(")
    release_blocked = extract_fn(adapter, "priv fn release_blocked_tokens(")
    cleanup_stale = extract_fn(adapter, "priv fn cleanup_stale(")
    rollback = extract_fn(adapter, "priv fn rollback_arm(")
    release_live = extract_fn(adapter, "priv fn release_live_tokens(")
    cancel_token = extract_fn(adapter, "priv fn cancel_token(")
    init = extract_fn(adapter, "pub fn Waitset.init(")
    clear = extract_fn(adapter, "pub fn Waitset.clear(")

    checks = []

    def check(name: str, ok: bool, detail: str = ""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # --- Timer cancellation invariants ---
    check("arm_uses_attached_block_until_once",
          arm.count("s.block_current_until(w.wait_key, deadline_ns)") == 1
          and "s.block_current(" not in arm)
    check("arm_records_deadline_only_from_task_deadline_some",
          arm.find("s.block_current_until(w.wait_key, deadline_ns)")
          < arm.find("match s.task_deadline(w.owner)")
          < arm.find("w.has_deadline = true")
          < arm.find("w.deadline = held"))
    check("arm_deadline_overflow_prechecked_before_tokens",
          0 <= arm.find("timeout_ns > U64_MAX - now_ns")
          < arm.find("clear_entry_flags(mut w)")
          < arm.find("r.wait(w.actor"))
    check("notify_win_clears_observation_after_owner_wake",
          notify.count("clear_deadline(mut w)") >= 2
          and notify.find("same_task(id, w.owner)") < notify.find("clear_deadline(mut w)")
          < notify.find("w.state = WaitsetState.Woken"))
    obs_pos = notify.find("if observe_timeout(w, s)")
    check("notify_expiry_observation_does_not_mutate_tokens_or_wake",
          obs_pos >= 0
          and obs_pos < notify.find("w.state = WaitsetState.TimedOut", obs_pos)
          < notify.find("return NotifyOutcome.TimedOut", obs_pos)
          and "release_live_tokens" not in notify.split("if observe_timeout(w, s)", 1)[1].split("cleanup_stale", 1)[0])
    check("observe_timeout_requires_deadline_not_live_and_time_reached",
          "s.deadline(w.deadline)" in observe
          and "s.now_ns() >= w.deadline_ns" in observe
          and "cancel_deadline" not in observe)
    check("clear_deadline_is_observation_only_no_scheduler_cancel",
          "cancel_deadline" not in clear_deadline
          and "w.has_deadline = false" in clear_deadline
          and "w.deadline = zero_deadline()" in clear_deadline
          and "w.deadline_ns = 0u64" in clear_deadline)
    for api in ("schedule_deadline", "schedule_after", "cancel_deadline", "expire_next_deadline"):
        check(f"adapter_never_calls_generic_{api}",
              re.search(r"\b" + api + r"\s*\(", adapter) is None)
    check("rollback_and_stale_cleanup_clear_observation",
          "clear_deadline(mut w)" in rollback and "clear_deadline(mut w)" in cleanup_stale)
    check("cancel_wakes_only_actually_blocked_owner_on_key",
          cancel.count("owner_blocked_on_key(s, w)") >= 1
          and cancel.find("if s.is_live(w.owner) && (w.state is WaitsetState.Blocked)")
          < cancel.find("owner_blocked_on_key(s, w)")
          < cancel.find("s.wake_one(w.wait_key)")
          and "s.cancel_deadline" not in cancel)
    check("cancel_blocked_clears_timer_and_expired_does_not_wake",
          cancel.find("let woke = false") < cancel.find("if should_wake")
          and cancel.find("if should_wake") < cancel.find("let released = release_live_tokens")
          and "clear_deadline(mut w)" in cancel)
    check("resolve_timeout_releases_tokens_flags_and_deadline",
          resolve.find("if w.state is WaitsetState.TimedOut")
          < resolve.find("release_live_tokens(mut w, mut r)", resolve.find("if w.state is WaitsetState.TimedOut"))
          < resolve.find("clear_entry_flags(mut w)", resolve.find("if w.state is WaitsetState.TimedOut"))
          < resolve.find("clear_deadline(mut w)", resolve.find("if w.state is WaitsetState.TimedOut"))
          < resolve.find("w.state = WaitsetState.Idle", resolve.find("if w.state is WaitsetState.TimedOut"))
          < resolve.find("return Resolution.Timeout"))
    check("resolve_blocked_transition_requires_timeout_observation",
          "if observe_timeout(w, s)" in resolve
          and resolve.find("if owner_blocked_on_key(s, w)")
          < resolve.find("if observe_timeout(w, s)")
          < resolve.find("w.state = WaitsetState.TimedOut"))
    check("failed_wake_paths_retain_attached_deadline_obligation",
          "clear_deadline" not in release_blocked
          and "WaitsetState.Idle" not in release_blocked
          and "w.state =" not in release_blocked
          and notify.count("release_blocked_tokens(mut w, mut r)") >= 4
          and cancel.count("release_blocked_tokens(mut w, mut r)") >= 3)
    check("scheduler_has_attached_deadline_and_atomic_retirement",
          "block_current_until" in sched and "task_deadline" in sched
          and "release_task_deadline" in sched and "DeadlineQueue.cancel" in sched
          and "pub struct MonotonicClock" in clock)

    # --- IPC token cancellation invariants ---
    check("token_live_true_only_on_realm_wait_waiting",
          arm.count("w.entries[i].token_live = true") == 1
          and arm.find(".Waiting { token }")
          < arm.find("w.entries[i].token = token")
          < arm.find("w.entries[i].token_live = true"))
    check("cancel_token_catches_realm_cancel_wait",
          "r.cancel_wait(actor, token)" in cancel_token
          and "true" in cancel_token and "false" in cancel_token)
    check("release_live_clears_live_after_cancel_wait",
          release_live.find("cancel_token(mut r, w.actor, w.entries[i].token)")
          < release_live.find("w.entries[i].token_live = false"))
    check("release_blocked_marks_cancelled_and_keeps_state",
          release_blocked.find("w.entries[i].token_live = false")
          < release_blocked.find("w.entries[i].cancelled = true")
          and "w.state =" not in release_blocked)
    check("resolve_releases_all_tokens_before_every_idle_return",
          resolve.count("release_live_tokens(mut w, mut r)") == 2
          and resolve.count("w.state = WaitsetState.Idle") == 2
          and "return Resolution.Retry" in resolve)
    check("cancel_releases_all_tokens_and_clears_flags",
          "let released = release_live_tokens(mut w, mut r)" in cancel
          and "clear_entry_flags(mut w)" in cancel
          and "CancelReport { cancelled_tokens: released, woke: woke }" in cancel)
    check("stale_cleanup_cancels_adapter_tokens_only",
          "release_live_tokens(mut w, mut r)" in cleanup_stale
          and "s.cancel(" not in cleanup_stale
          and "s.wake_one" not in cleanup_stale
          and "s.cancel_deadline" not in cleanup_stale)
    check("rollback_cancels_all_tokens_and_clears_flags",
          "release_live_tokens(mut w, mut r)" in rollback
          and "clear_entry_flags(mut w)" in rollback)
    check("arm_failed_wait_rolls_back_tokens",
          "rollback_arm(mut w, mut r)" in arm
          and arm.find(".Err(err) =>") < arm.find("rollback_arm(mut w, mut r)", arm.find(".Err(err) =>")))
    check("arm_ready_cancels_earlier_tokens_without_block",
          "if ready_found" in arm
          and arm.find("if ready_found") < arm.find("release_live_tokens(mut w, mut r)", arm.find("if ready_found"))
          < arm.find("return ArmOutcome.Ready", arm.find("if ready_found"))
          < arm.find("s.block_current_until"))
    check("duplicate_wait_key_rejected_before_tokens",
          arm.find("s.waiter_count(w.wait_key) != 0u64")
          < arm.find("r.wait(w.actor")
          and "fail WaitsetError.WrongOwner" in arm[:arm.find("r.wait(w.actor")])
    check("init_and_clear_refuse_live_tokens_or_deadline",
          "w.entries[j].token_live" in init and "w.has_deadline" in init
          and "fail WaitsetError.Busy" in init
          and "w.entries[j].token_live" in clear and "w.has_deadline" in clear
          and "fail WaitsetError.Busy" in clear)
    check("woken_state_keeps_tokens_until_resolve",
          "release_live_tokens" not in notify.split("clear_deadline(mut w)", 1)[1]
          if notify.count("clear_deadline(mut w)") == 2 else False)
    check("native_tests_cover_both_winner_cancellations_and_rollback",
          "explicit cancellation wakes blocked timed owner" in tests
          and "cancel of expired wait does not steal single wake" in tests
          and "failed timed arm rolls back tokens" in tests
          and "stale timeout after slot reuse preserves new timed waiter" in tests
          and "recoverable wrong owner keeps blocked obligation" in tests
          and "terminal timeout exhaustion cleans all tokens" in tests)

    failed = [c for c in checks if not c["ok"]]
    payload = {
        "schema": 1,
        "scope": "derived timer/token cancellation invariants over corrected isolated source and published corrected scheduler/clock/IPC; host-static only",
        "source": "source/waitset_deadlines.blood",
        "source_sha256": tc.sha_path(tc.SOURCE / "waitset_deadlines.blood"),
        "scheduler_dependency": tc.STAGE_DEPENDENCIES["scheduler.blood"]["source"],
        "clock_dependency": tc.STAGE_DEPENDENCIES["clock.blood"]["source"],
        "ipc_dependency": tc.STAGE_DEPENDENCIES["ipc.blood"]["source"],
        "ok": not failed,
        "checks_run": len(checks),
        "failed": [c["name"] for c in failed],
        "checks": checks,
    }
    return payload


def main() -> int:
    payload = run_checks()
    tc.EVIDENCE.mkdir(parents=True, exist_ok=True)
    (tc.EVIDENCE / "invariants.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        f"timer/token cancellation invariants: {'PASS' if payload['ok'] else 'FAIL'} "
        f"checks={payload['checks_run']} failed={len(payload['failed'])}"
    ]
    for c in payload["checks"]:
        if not c["ok"]:
            lines.append(f"  FAIL {c['name']} {c['detail']}")
    text = "\n".join(lines) + "\n"
    (tc.EVIDENCE / "invariants.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
