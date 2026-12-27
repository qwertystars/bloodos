#!/usr/bin/env python3
"""Independent timed-waitset trace scenarios over actual reproduced models.

Each scenario runs twice: once over the frozen runtime-lane source-derived fixed
model and once over its independent transactional reference model, paired with
the published IPC reference model. Traces are host-model only (no Blood
compiler/VM/native, QEMU, or gate). The terminal scheduler CounterOverflow
scenario injects private next_order == U64_MAX on a throwaway fixture and never
resets it or places it in a native gate.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import review_timed_model as tm  # noqa: E402

U64_MAX = tm.U64_MAX


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


def recorder(name, covers):
    steps = []

    def step(action, s, r, w=None, extra=None, result=None):
        rec = {
            "action": action,
            "snapshot": tm.snapshot(s, r, w),
        }
        if extra is not None:
            rec["extra"] = extra
        if result is not None:
            rec["result"] = result
        steps.append(rec)

    def expect_error(label, fn, expected, s, r, w, extra=None):
        try:
            fn()
        except tm.ReviewError as exc:
            kind = exc.kind
        except tm.BACKEND_ERRORS as exc:
            kind = tm.err_kind(exc)
        except Exception as exc:  # unexpected assertion should fail loudly
            raise
        else:
            raise AssertionError(f"{label}: expected error {expected}, got success")
        need(kind == expected, f"{label}: expected error {expected}, got {kind}")
        step(label, s, r, w, extra=extra, result={"error": kind})
        return kind

    return {"name": name, "covers": list(covers), "steps": steps, "step": step,
            "expect_error": expect_error}


def _send_grant(r, owner_actor, root_handle, holder_actor):
    return r.grant(owner_actor, root_handle, holder_actor, {"Send"})


def notify_wins_scenario(backend):
    rec = recorder("simultaneous_notify_wins", [
        "exactly-once-wake", "notify-before-expiry", "timer-cancellation",
        "ipc-token-ownership"])
    s = tm.make_scheduler(backend, tm.sched_cfg(2))
    r = tm.make_realm(tm.realm_cfg(4))
    a = s.spawn(0)
    b = s.spawn(0)
    aa, ab = tm.actor_of(a), tm.actor_of(b)
    need(tm.pick_one(s) == a, "pick a")
    ep1, h1 = r.create_endpoint(aa, 1)
    ep2, h2 = r.create_endpoint(aa, 1)
    send1 = _send_grant(r, aa, h1, ab)
    w = tm.TimedWaitset(a, aa, 170, 2)
    w.add(s, h1, "Receive")
    w.add(s, h2, "Receive")
    rec["step"]("setup_arm_ready_to_arm", s, r, w)
    need(w.arm(s, r, 10) == ("Blocked", None), "arm blocks")
    need(w.state == "Blocked" and w.has_deadline and w.deadline_time == 10, "attached state")
    need(s.deadline_count() == 1 and tm.same_deadline(s.task_deadline(a), w.deadline),
         "attached deadline matches task_deadline")
    info = s.deadline(w.deadline)
    need(info is not None and info["deadline_ns"] == 10 and info["tag"] == 170,
         "deadline info")
    need(w.live_token_count() == 2 and r.counts()["waiters"] == 2, "two live tokens")
    need(s.waiter_count(170) == 1, "owner blocked key 170")
    rec["step"]("arm_attached_deadline_two_tokens", s, r, w, result="Blocked")
    need(tm.pick_one(s) == b, "pick b")
    r.send(ab, send1, [0x11], 1)
    need(r.counts()["messages"] == 1 and r.counts()["waiters"] == 2, "ready queued")
    need(w.notify(s, r) == ("Woken", 0), "notify wakes lowest ready index")
    need(w.state == "Woken" and not w.has_deadline and w.deadline_time == 0,
         "notify clears recorded deadline")
    need(s.deadline_count() == 0 and s.task_deadline(a) is None, "timer cancelled once")
    need(s.waiter_count(170) == 0 and tm.blocked_key(s, a) is None, "owner woken once")
    need(tm.task_state_str(s, a) == "Runnable", "owner runnable")
    need(w.live_token_count() == 2 and r.counts()["waiters"] == 2,
         "tokens retained until resolve")
    rec["step"]("notify_before_expiry_cancels_timer_single_wake", s, r, w, result=["Woken", 0])
    s.tick(10)
    need(s.now_ns() == 10 and s.deadline_count() == 0, "tick retires nothing")
    need(tm.task_state_str(s, a) == "Runnable" and s.waiter_count(170) == 0,
         "no second wake at old expiry")
    need(w.state == "Woken" and w.live_token_count() == 2, "state stable")
    rec["step"]("tick_after_notify_no_duplicate_wake", s, r, w)
    need(s.yield_current() == b, "yield b")
    need(tm.pick_one(s) == a, "pick owner a")
    need(w.resolve(s, r) == ("Winner", 0), "resolve picks ready winner")
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "resolve cleans waitset")
    need(r.counts()["waiters"] == 0, "resolve cancels all tokens")
    rec["step"]("resolve_winner_cancels_remaining_tokens", s, r, w, result=["Winner", 0])
    msg = r.receive(aa, h1)
    need(msg["payload"][0][0] == 0x11 and msg["payload"][1] == 1, "message preserved")
    need(s.exit_current() == a and tm.pick_one(s) == b and s.exit_current() == b, "exit")
    need(s.audit_ok() and r.audit() == 0, "audits clean")
    rec["step"]("message_retained_owner_exits_clean", s, r, w)
    return rec


def expiry_wins_scenario(backend):
    rec = recorder("simultaneous_expiry_wins", [
        "exactly-once-wake", "expiry-before-notify", "simultaneous-ready-and-expiry",
        "timer-cancellation", "terminal-timeout"])
    s = tm.make_scheduler(backend, tm.sched_cfg(2))
    r = tm.make_realm(tm.realm_cfg(4))
    a = s.spawn(0)
    b = s.spawn(0)
    aa, ab = tm.actor_of(a), tm.actor_of(b)
    need(tm.pick_one(s) == a, "pick a")
    ep1, h1 = r.create_endpoint(aa, 1)
    send1 = _send_grant(r, aa, h1, ab)
    w = tm.TimedWaitset(a, aa, 171, 1)
    w.add(s, h1, "Receive")
    need(w.arm(s, r, 10) == ("Blocked", None), "arm blocks")
    need(tm.pick_one(s) == b, "pick b")
    # Readiness and expiry are both true before notify: expiry runs in tick first.
    r.send(ab, send1, [0x22], 1)
    need(r.counts()["messages"] == 1 and r.counts()["waiters"] == 1,
         "ready message queued while blocked")
    rec["step"]("arm_blocked_with_ready_message_and_attached_deadline", s, r, w)
    s.tick(10)
    need(s.now_ns() == 10 and s.deadline_count() == 0, "tick retires attached deadline")
    need(tm.task_state_str(s, a) == "Runnable" and s.task_deadline(a) is None,
         "expiry wakes owner once")
    need(s.waiter_count(171) == 0, "blocked wait obligation retired")
    need(w.state == "Blocked" and w.has_deadline, "adapter observes pending expiry")
    need(s.deadline(w.deadline) is None, "recorded attached deadline is stale")
    need(w.live_token_count() == 1 and r.counts()["waiters"] == 1,
         "expiry does not mutate tokens")
    rec["step"]("tick_expiry_wins_owner_once_tokens_unchanged", s, r, w)
    need(w.notify(s, r) == ("TimedOut", None), "notify after expiry observes timeout")
    need(w.state == "TimedOut", "timeout state recorded")
    need(w.live_token_count() == 1 and r.counts()["waiters"] == 1,
         "notify after expiry does not mutate tokens")
    need(tm.task_state_str(s, a) == "Runnable" and s.waiter_count(171) == 0,
         "no second wake from notify")
    rec["step"]("notify_after_expiry_timed_out_no_second_wake", s, r, w, result=["TimedOut", None])
    need(w.notify(s, r) == ("TimedOut", None), "repeat notify idempotent")
    need(w.live_token_count() == 1 and r.counts()["waiters"] == 1, "repeat notify inert")
    rec["step"]("repeat_notify_after_expiry_inert", s, r, w, result=["TimedOut", None])
    need(s.yield_current() == b and tm.pick_one(s) == a, "pick owner a")
    need(w.resolve(s, r) == ("Timeout", None), "resolve returns terminal timeout")
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "resolve timeout cleans waitset")
    need(r.counts()["waiters"] == 0 and r.counts()["messages"] == 1,
         "resolve timeout cancels token, retains late message")
    rec["step"]("resolve_timeout_cancels_tokens_message_retained", s, r, w,
                result=["Timeout", None])
    rec["expect_error"]("repeat_resolve_rejected", lambda: w.resolve(s, r),
                        "NotWoken", s, r, w)
    msg = r.receive(aa, h1)
    need(msg["payload"][0][0] == 0x22, "late message intact")
    need(s.exit_current() == a and tm.pick_one(s) == b and s.exit_current() == b, "exit")
    need(s.audit_ok() and r.audit() == 0, "audits clean")
    rec["step"]("late_message_received_clean_exit", s, r, w)
    return rec


def blocked_cancel_scenario(backend):
    rec = recorder("blocked_cancel", [
        "explicit-cancel", "timer-cancellation", "ipc-token-ownership"])
    s = tm.make_scheduler(backend, tm.sched_cfg(2))
    r = tm.make_realm(tm.realm_cfg(4))
    a = s.spawn(0)
    b = s.spawn(0)
    aa = tm.actor_of(a)
    need(tm.pick_one(s) == a, "pick a")
    ep1, h1 = r.create_endpoint(aa, 1)
    w = tm.TimedWaitset(a, aa, 180, 1)
    w.add(s, h1, "Receive")
    need(w.arm(s, r, 10) == ("Blocked", None), "arm blocks")
    need(tm.pick_one(s) == b, "pick b")
    need(s.deadline_count() == 1 and w.live_token_count() == 1, "armed live")
    rec["step"]("armed_blocked_deadline_and_token", s, r, w)
    rep = w.cancel(s, r)
    need(rep == {"cancelled_tokens": 1, "woke": True}, "blocked cancel report")
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "cancel cleans adapter")
    need(s.deadline_count() == 0 and s.task_deadline(a) is None, "cancel retires timer")
    need(r.counts()["waiters"] == 0 and s.waiter_count(180) == 0, "cancel clears waiter")
    need(tm.task_state_str(s, a) == "Runnable", "owner woken")
    rec["step"]("blocked_cancel_wakes_once_retires_timer_and_token", s, r, w, result=rep)
    need(s.yield_current() == b and tm.pick_one(s) == a and s.exit_current() == a, "exit a")
    need(tm.pick_one(s) == b and s.exit_current() == b, "exit b")
    need(s.audit_ok() and r.audit() == 0, "audits clean")
    rec["step"]("clean_exit", s, r, w)
    return rec


def expired_cancel_competitor_scenario(backend):
    rec = recorder("expired_cancel_competitor", [
        "expired-cancel", "single-wake", "competitor-preserved"])
    s = tm.make_scheduler(backend, tm.sched_cfg(3))
    r = tm.make_realm(tm.realm_cfg(4))
    a, b, c = s.spawn(0), s.spawn(0), s.spawn(0)
    aa = tm.actor_of(a)
    need(tm.pick_one(s) == a, "pick a")
    ep1, h1 = r.create_endpoint(aa, 1)
    w = tm.TimedWaitset(a, aa, 181, 1)
    w.add(s, h1, "Receive")
    need(w.arm(s, r, 10) == ("Blocked", None), "arm blocks")
    need(tm.pick_one(s) == b, "pick b")
    need(s.yield_current() == b, "yield b")
    need(tm.pick_one(s) == c, "pick c")
    s.tick(10)
    need(s.now_ns() == 10 and s.deadline_count() == 0, "attached deadline expired")
    need(tm.task_state_str(s, a) == "Runnable" and w.state == "Blocked",
         "expiry woke owner adapter pending")
    need(s.current_id() == c, "c remains running")
    need(s.block_current(181) == c, "c blocks on recycled key")
    need(s.waiter_count(181) == 1 and tm.blocked_key(s, c) == 181, "competitor blocked")
    rec["step"]("expired_owner_runnable_competitor_blocked_same_key", s, r, w)
    rep = w.cancel(s, r)
    need(rep == {"cancelled_tokens": 1, "woke": False}, "expired cancel must not wake")
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "expired cancel cleans tokens")
    need(r.counts()["waiters"] == 0 and r.counts()["messages"] == 0, "token cancelled only")
    need(s.waiter_count(181) == 1 and tm.blocked_key(s, c) == 181,
         "competitor still blocked on key")
    need(tm.task_state_str(s, a) == "Runnable", "owner still runnable")
    rec["step"]("expired_cancel_does_not_steal_competitor_wake", s, r, w, result=rep)
    need(s.wake_one(181) == c, "competitor wakes separately")
    need(tm.blocked_key(s, c) is None and tm.task_state_str(s, c) == "Runnable",
         "competitor woken once")
    rec["step"]("competitor_woken_by_own_wake", s, r, w)
    s.cancel(a)
    s.cancel(b)
    s.cancel(c)
    need(s.active_count() == 0 and s.audit_ok() and r.audit() == 0, "audits clean")
    rec["step"]("cleanup_audit", s, r, w)
    return rec


def stale_timeout_slot_reuse_scenario(backend):
    rec = recorder("stale_timeout_slot_reuse", [
        "slot-reuse", "stale-owner-cleanup", "new-deadline-preserved",
        "ipc-token-ownership"])
    s = tm.make_scheduler(backend, tm.sched_cfg(2))
    r = tm.make_realm(tm.realm_cfg(4))
    a, b = s.spawn(0), s.spawn(0)
    aa = tm.actor_of(a)
    need(tm.pick_one(s) == a, "pick a")
    ep1, h1 = r.create_endpoint(aa, 1)
    w = tm.TimedWaitset(a, aa, 190, 1)
    w.add(s, h1, "Receive")
    need(w.arm(s, r, 10) == ("Blocked", None), "old arm blocks")
    old_deadline = dict(w.deadline)
    need(s.deadline_count() == 1 and r.counts()["waiters"] == 1, "old arm live")
    need(tm.pick_one(s) == b, "pick b")
    s.cancel(a)
    need(not s.is_live(a) and s.deadline_count() == 0, "task cancel retires old deadline")
    d = s.spawn(0)
    ad = tm.actor_of(d)
    need(d["slot"] == a["slot"] and d["generation"] == a["generation"] + 1,
         "task slot generation reuse")
    need(ad != aa and s.is_live(d), "new actor generation")
    need(s.yield_current() == b and tm.pick_one(s) == d, "pick new d")
    rec["step"]("old_owner_cancelled_new_task_reused_slot", s, r, w,
                extra={"old_deadline": tm._deadline_dict(old_deadline)})
    ep2, h2 = r.create_endpoint(ad, 1)
    w2 = tm.TimedWaitset(d, ad, 191, 1)
    w2.add(s, h2, "Receive")
    need(w2.arm(s, r, 20) == ("Blocked", None), "new arm blocks")
    new_deadline = dict(w2.deadline)
    need(new_deadline["slot"] == old_deadline["slot"]
         and new_deadline["generation"] != old_deadline["generation"],
         "deadline slot generation reuse")
    need(s.deadline_count() == 1 and r.counts()["waiters"] == 2, "new + stale tokens/domain")
    need(w2.state == "Blocked" and w2.has_deadline and w2.deadline_time == 20,
         "new waitset armed")
    rec["step"]("new_task_armed_new_deadline_same_slot_new_generation", s, r, w2,
                extra={"new_deadline": tm._deadline_dict(new_deadline)})
    s.cancel(b)
    rec["expect_error"]("old_notify_stale_cleans_old_only", lambda: w.notify(s, r),
                        "StaleOwner", s, r, w)
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "old waitset cleaned")
    need(r.counts()["waiters"] == 1 and w2.live_token_count() == 1,
         "new task token preserved")
    need(w2.state == "Blocked" and tm.same_deadline(w2.deadline, new_deadline)
         and s.deadline_count() == 1, "new deadline preserved")
    need(tm.blocked_key(s, d) == 191, "new owner still blocked")
    rec["expect_error"]("old_resolve_stale_inert", lambda: w.resolve(s, r),
                        "StaleOwner", s, r, w)
    rep = w.cancel(s, r)
    need(rep == {"cancelled_tokens": 0, "woke": False}, "old cancel inert")
    need(w2.state == "Blocked" and s.deadline_count() == 1
         and r.counts()["waiters"] == 1, "old cancel does not touch new")
    rec["step"]("old_cancel_inert_new_preserved", s, r, w, result=rep)
    s.tick(10)
    need(s.now_ns() == 10 and s.deadline_count() == 1 and w2.state == "Blocked",
         "stale deadline timestamp cannot expire new")
    need(tm.blocked_key(s, d) == 191, "new owner still blocked at old time")
    rec["step"]("tick_at_stale_deadline_time_preserves_new", s, r, w2)
    s.tick(10)
    need(s.now_ns() == 20 and s.deadline_count() == 0, "new deadline expires at 20")
    need(tm.task_state_str(s, d) == "Runnable" and tm.blocked_key(s, d) is None,
         "new owner woken once")
    need(w2.state == "Blocked" and w2.has_deadline, "new waitset observes pending expiry")
    need(tm.pick_one(s) == d, "pick d")
    need(w2.resolve(s, r) == ("Timeout", None), "new timeout outcome")
    need(w2.state == "Idle" and w2.live_token_count() == 0 and not w2.has_deadline,
         "new adapter clean")
    need(r.counts()["waiters"] == 0, "new token cancelled")
    rec["step"]("new_timeout_resolved_clean", s, r, w2, result=["Timeout", None])
    s.cancel(d)
    need(s.active_count() == 0 and s.audit_ok() and r.audit() == 0, "audits clean")
    rec["step"]("cleanup_audit", s, r, w2)
    return rec


def failed_arm_rollback_scenario(backend):
    rec = recorder("failed_arm_rollback", [
        "failed-arm-atomic", "realm-waitlimit", "deadline-capacity",
        "overflow-precheck", "duplicate-key-wrong-owner", "ipc-token-ownership"])
    # Realm wait capacity failure after registering 2 of 3 entries.
    s1 = tm.make_scheduler(backend, tm.sched_cfg(1))
    r1 = tm.make_realm(tm.realm_cfg(2))
    a1 = s1.spawn(0)
    aa1 = tm.actor_of(a1)
    need(tm.pick_one(s1) == a1, "pick a1")
    e1, h1 = r1.create_endpoint(aa1, 1)
    e2, h2 = r1.create_endpoint(aa1, 1)
    e3, h3 = r1.create_endpoint(aa1, 1)
    w1 = tm.TimedWaitset(a1, aa1, 111, 3)
    w1.add(s1, h1, "Receive")
    w1.add(s1, h2, "Receive")
    w1.add(s1, h3, "Receive")
    rec["step"]("realm_waitlimit_setup_three_entries_two_slots", s1, r1, w1)
    rec["expect_error"]("arm_realm_waitlimit_rolls_back",
                        lambda: w1.arm(s1, r1, 10), "WaitLimit", s1, r1, w1)
    need(w1.state == "Idle" and w1.live_token_count() == 0 and not w1.has_deadline,
         "w1 idle")
    need(r1.counts()["waiters"] == 0 and s1.deadline_count() == 0, "w1 clean")
    need(tm.task_state_str(s1, a1) == "Running" and s1.waiter_count(111) == 0,
         "owner unchanged")
    rec["step"]("realm_waitlimit_rollback_verified", s1, r1, w1)

    # Deadline capacity failure with generic deadline prefilled, then retry.
    s2 = tm.make_scheduler(backend, tm.sched_cfg(1, max_deadlines=1))
    r2 = tm.make_realm(tm.realm_cfg(2))
    a = s2.spawn(0)
    aa = tm.actor_of(a)
    need(tm.pick_one(s2) == a, "pick a")
    e4, h4 = r2.create_endpoint(aa, 1)
    e5, h5 = r2.create_endpoint(aa, 1)
    w = tm.TimedWaitset(a, aa, 112, 2)
    w.add(s2, h4, "Receive")
    w.add(s2, h5, "Receive")
    generic = s2.schedule_deadline(30, 999)
    need(s2.deadline_count() == 1, "queue prefilled with generic deadline")
    rec["step"]("generic_deadline_prefilled_queue_full", s2, r2, w)
    rec["expect_error"]("arm_deadline_capacity_rolls_back_tokens",
                        lambda: w.arm(s2, r2, 10), "CapacityExhausted", s2, r2, w)
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "w idle after capacity failure")
    need(r2.counts()["waiters"] == 0, "tokens rolled back")
    info_generic = s2.deadline(generic)
    need(s2.deadline_count() == 1 and info_generic is not None
         and tm.same_deadline(info_generic["id"], generic),
         "generic deadline untouched")
    need(tm.task_state_str(s2, a) == "Running" and s2.task_deadline(a) is None,
         "owner still running no attached deadline")
    rec["step"]("deadline_capacity_failure_atomic", s2, r2, w)
    s2.tick(30)
    need(s2.now_ns() == 30 and s2.deadline_count() == 0, "generic deadline expires")
    rec["step"]("generic_deadline_expiry_no_wake", s2, r2, w)
    need(w.arm(s2, r2, 5) == ("Blocked", None), "retry arm succeeds")
    need(w.deadline_time == 35 and s2.deadline_count() == 1
         and r2.counts()["waiters"] == 2, "retry attached and tokens live")
    rec["step"]("retry_arm_attached_deadline", s2, r2, w, result="Blocked")
    rep = w.cancel(s2, r2)
    need(rep == {"cancelled_tokens": 2, "woke": True}, "retry cancel")
    need(s2.deadline_count() == 0 and r2.counts()["waiters"] == 0, "retry clean")
    need(tm.pick_one(s2) == a, "pick a")
    rec["step"]("retry_cancel_clean", s2, r2, w, result=rep)
    rec["expect_error"]("arm_timeout_overflow_precheck",
                        lambda: w.arm(s2, r2, U64_MAX), "DeadlineOverflow", s2, r2, w)
    need(w.state == "Idle" and w.live_token_count() == 0
         and r2.counts()["waiters"] == 0, "overflow registers no tokens")
    need(s2.deadline_count() == 0 and tm.task_state_str(s2, a) == "Running",
         "overflow no deadline/state mutation")
    rec["step"]("overflow_precheck_atomic", s2, r2, w)

    # Duplicate wait_key rejected before any token/deadline mutation.
    s3 = tm.make_scheduler(backend, tm.sched_cfg(2))
    r3 = tm.make_realm(tm.realm_cfg(2))
    x = s3.spawn(0)
    y = s3.spawn(0)
    ax, ay = tm.actor_of(x), tm.actor_of(y)
    need(tm.pick_one(s3) == x, "pick x")
    need(s3.block_current(113) == x, "raw x blocks key113")
    need(tm.pick_one(s3) == y, "pick y")
    e6, h6 = r3.create_endpoint(ay, 1)
    w3 = tm.TimedWaitset(y, ay, 113, 1)
    w3.add(s3, h6, "Receive")
    rec["expect_error"]("arm_duplicate_wait_key_wrong_owner",
                        lambda: w3.arm(s3, r3, 10), "WrongOwner", s3, r3, w3)
    need(w3.state == "Idle" and w3.live_token_count() == 0 and not w3.has_deadline,
         "duplicate-key arm pre-mutation")
    need(r3.counts()["waiters"] == 0 and s3.waiter_count(113) == 1,
         "competitor waiter untouched")
    need(tm.blocked_key(s3, x) == 113 and tm.task_state_str(s3, y) == "Running",
         "existing block/current unaffected")
    rec["step"]("duplicate_key_premutation_verified", s3, r3, w3)

    s1.cancel(a1)
    s2.cancel(a)
    s3.cancel(x)
    s3.cancel(y)
    need(s1.audit_ok() and s2.audit_ok() and s3.audit_ok(), "scheduler audits")
    need(r1.audit() == 0 and r2.audit() == 0 and r3.audit() == 0, "realm audits")
    rec["step"]("all_failed_arm_fixtures_clean", s1, r1, w1)
    return rec


def wrong_owner_retry_scenario(backend):
    rec = recorder("recoverable_wrong_owner", [
        "wrong-owner-recoverable", "blocked-obligation-retained",
        "token-release", "reused-waiter-preserved", "retry-wake"])
    s = tm.make_scheduler(backend, tm.sched_cfg(3))
    r = tm.make_realm(tm.realm_cfg(2))
    a, b = s.spawn(0), s.spawn(0)
    aa, ab = tm.actor_of(a), tm.actor_of(b)
    need(tm.pick_one(s) == a, "pick a")
    e1, h1 = r.create_endpoint(aa, 1)
    eb, hb = r.create_endpoint(ab, 1)
    w = tm.TimedWaitset(a, aa, 200, 1)
    w.add(s, h1, "Receive")
    need(w.arm(s, r, 100) == ("Blocked", None), "arm blocks with deadline")
    need(tm.pick_one(s) == b, "pick b")
    need(s.block_current(200) == b, "older competitor b blocks same key")
    need(s.wake_one(200) == a, "external wake wakes a and retires attached deadline")
    need(s.deadline_count() == 0 and tm.task_state_str(s, a) == "Runnable",
         "old deadline retired")
    need(tm.pick_one(s) == a, "pick a")
    need(s.block_current(200) == a, "a reblocks as newer competitor to b")
    need(s.waiter_count(200) == 2, "two blocked waiters on key")
    need(w.state == "Blocked" and w.has_deadline and s.deadline(w.deadline) is None,
         "adapter retains blocked obligation with stale recorded attached deadline")
    p = s.spawn(0)
    ap = tm.actor_of(p)
    send_p = _send_grant(r, aa, h1, ap)
    need(tm.pick_one(s) == p, "pick p")
    r.send(ap, send_p, [0x22], 1)
    rec["step"]("wrong_owner_setup_older_b_newer_a_ready", s, r, w)
    rec["expect_error"]("failed_notify_wrong_owner_releases_tokens_retains_block",
                        lambda: w.notify(s, r), "WrongOwner", s, r, w)
    need(w.state == "Blocked", "failed wake must retain Blocked obligation")
    need(w.live_token_count() == 0 and r.counts()["waiters"] == 0,
         "failed wake releases all adapter tokens")
    ent = w.entry(0)
    need(ent is not None and ent["cancelled"] and not ent["token_live"],
         "entry released/cancelled")
    need(s.waiter_count(200) == 1 and tm.blocked_key(s, a) == 200,
         "owner a still blocked")
    need(tm.task_state_str(s, b) == "Runnable", "older competitor b woken")
    rec["step"]("failed_wrong_owner_state_tokens_verified", s, r, w)
    reused = r.wait(ab, hb, "Receive")
    need(reused[0] == "Waiting", "reused waiter registered")
    rtok = reused[1]
    need(r.counts()["waiters"] == 1 and r.wait_status(ab, rtok) == "Waiting",
         "reused waiter waiting")
    need(w.notify(s, r) == ("WokenCancelled", 0),
         "retry wakes owner via cancelled obligation")
    need(w.state == "Woken" and not w.has_deadline and w.deadline_time == 0,
         "retry clears adapter deadline record")
    need(s.waiter_count(200) == 0 and tm.task_state_str(s, a) == "Runnable",
         "owner woken once on retry")
    need(r.counts()["waiters"] == 1 and r.wait_status(ab, rtok) == "Waiting",
         "reused waiter generation preserved")
    rec["step"]("retry_notify_wakes_owner_preserves_reused_waiter", s, r, w,
                result=["WokenCancelled", 0])
    s.cancel(b)
    s.cancel(p)
    need(tm.pick_one(s) == a, "pick a")
    need(w.resolve(s, r) == ("Cancelled", 0), "resolve reports cancelled entry")
    need(w.state == "Idle" and w.live_token_count() == 0, "resolve clean")
    need(r.wait_status(ab, rtok) == "Waiting", "reused waiter still safe")
    rec["step"]("resolve_cancelled_reused_waiter_preserved", s, r, w,
                result=["Cancelled", 0])
    r.cancel_wait(ab, rtok)
    need(r.counts()["waiters"] == 0, "reused waiter cleaned explicitly")
    msg = r.receive(aa, h1)
    need(msg["payload"][0][0] == 0x22, "ready message preserved")
    need(s.exit_current() == a and s.audit_ok() and r.audit() == 0, "audit clean")
    rec["step"]("message_received_clean_exit", s, r, w)
    return rec


def terminal_timeout_cleanup_scenario(backend):
    rec = recorder("terminal_timeout_cleanup", [
        "terminal-timeout", "token-exhaustion", "repeat-wake-rejected",
        "no-timer-after-resolve"])
    s = tm.make_scheduler(backend, tm.sched_cfg(2))
    r = tm.make_realm(tm.realm_cfg(4))
    a, b = s.spawn(0), s.spawn(0)
    aa, ab = tm.actor_of(a), tm.actor_of(b)
    need(tm.pick_one(s) == a, "pick a")
    e1, h1 = r.create_endpoint(aa, 1)
    e2, h2 = r.create_endpoint(aa, 1)
    send2 = _send_grant(r, aa, h2, ab)
    w = tm.TimedWaitset(a, aa, 210, 2)
    w.add(s, h1, "Receive")
    w.add(s, h2, "Receive")
    need(w.arm(s, r, 5) == ("Blocked", None), "arm blocks")
    need(tm.pick_one(s) == b, "pick b")
    s.tick(5)
    need(s.now_ns() == 5 and s.deadline_count() == 0, "expiry retires deadline")
    need(tm.task_state_str(s, a) == "Runnable", "owner woken once")
    need(w.state == "Blocked" and w.live_token_count() == 2
         and r.counts()["waiters"] == 2, "two tokens live until resolve")
    r.send(ab, send2, [0x33], 1)
    need(s.yield_current() == b and tm.pick_one(s) == a, "pick owner a")
    rec["step"]("expired_two_tokens_pending_owner_running", s, r, w)
    need(w.resolve(s, r) == ("Timeout", None), "terminal timeout result")
    need(w.state == "Idle" and w.live_token_count() == 0 and not w.has_deadline,
         "timeout cleanup all tokens")
    need(r.counts()["waiters"] == 0, "all realm waiters exhausted/released")
    need(r.counts()["messages"] == 1, "late ready message retained")
    rec["step"]("resolve_timeout_exhausts_all_tokens", s, r, w, result=["Timeout", None])
    need(w.notify(s, r) == ("NotArmed", None), "late notify not armed")
    rec["step"]("late_notify_not_armed", s, r, w, result=["NotArmed", None])
    rec["expect_error"]("repeat_resolve_after_timeout_rejected",
                        lambda: w.resolve(s, r), "NotWoken", s, r, w)
    rep = w.cancel(s, r)
    need(rep == {"cancelled_tokens": 0, "woke": False}, "idle cancel inert")
    rec["step"]("idle_cancel_inert", s, r, w, result=rep)
    msg = r.receive(aa, h2)
    need(msg["payload"][0][0] == 0x33, "message intact")
    need(s.exit_current() == a and tm.pick_one(s) == b, "exit a pick b")
    s.tick(20)
    need(s.now_ns() == 25 and s.deadline_count() == 0 and s.waiter_count(210) == 0,
         "no timer or wait left behind")
    need(tm.task_state_str(s, b) == "Running", "b running after tick")
    need(s.exit_current() == b and s.audit_ok() and r.audit() == 0, "audits clean")
    rec["step"]("no_repeat_wake_clean_exit", s, r, w)
    return rec


def model_only_terminal_exhaustion_scenario(backend):
    rec = recorder("terminal_scheduler_order_exhaustion_model_only", [
        "terminal-scheduler-counteroverflow", "model-injected-private-state",
        "token-conservation", "blocked-obligation-retained"])
    s = tm.make_scheduler(backend, tm.sched_cfg(2))
    r = tm.make_realm(tm.realm_cfg(4))
    a, b = s.spawn(0), s.spawn(0)
    aa, ab = tm.actor_of(a), tm.actor_of(b)
    need(tm.pick_one(s) == a, "pick a")
    e1, h1 = r.create_endpoint(aa, 1)
    send1 = _send_grant(r, aa, h1, ab)
    w = tm.TimedWaitset(a, aa, 220, 1)
    w.add(s, h1, "Receive")
    need(w.arm(s, r, 10) == ("Blocked", None), "arm blocks")
    need(tm.pick_one(s) == b, "pick b")
    r.send(ab, send1, [0x44], 1)
    # Model-only private-state injection on a throwaway fixture. Never reset;
    # never put this in a native Blood gate or claim public-API reachability.
    s.next_order = U64_MAX
    rec["step"]("model_only_inject_next_order_u64_max_no_reset", s, r, w,
                extra={"model_only_private_injection": True,
                       "next_order_injected": U64_MAX})
    rec["expect_error"]("notify_terminal_counteroverflow", lambda: w.notify(s, r),
                        "CounterOverflow", s, r, w)
    need(w.state == "Blocked", "terminal failure retains blocked obligation")
    need(w.live_token_count() == 0 and r.counts()["waiters"] == 0,
         "terminal failure conserves/releases tokens")
    ent = w.entry(0)
    need(ent is not None and ent["cancelled"] and not ent["token_live"],
         "entry cancelled without obligation loss")
    need(tm.blocked_key(s, a) == 220, "owner still blocked on key")
    need(w.has_deadline and s.deadline(w.deadline) is not None,
         "attached deadline still owned by blocked task")
    need(tm.task_state_str(s, b) == "Running", "b running before terminal notify")
    rec["step"]("terminal_obligation_retained_tokens_conserved", s, r, w)
    rec["expect_error"]("tick_terminal_counteroverflow_atomic", lambda: s.tick(10),
                        "CounterOverflow", s, r, w)
    need(s.now_ns() == 0 and tm.blocked_key(s, a) == 220, "tick failure atomic")
    rec["step"]("tick_failure_atomic_time_and_block_preserved", s, r, w)
    rec["expect_error"]("retry_notify_terminal_cannot_repair", lambda: w.notify(s, r),
                        "CounterOverflow", s, r, w)
    need(w.state == "Blocked" and w.live_token_count() == 0
         and r.counts()["waiters"] == 0, "retry cannot wake/release obligation")
    rec["expect_error"]("retry_cancel_terminal_cannot_repair", lambda: w.cancel(s, r),
                        "CounterOverflow", s, r, w)
    need(w.state == "Blocked" and w.live_token_count() == 0
         and r.counts()["waiters"] == 0, "cancel retry cannot repair")
    rec["step"]("terminal_no_public_repair_fixture_discarded", s, r, w)
    return rec


SCENARIOS = {
    "notify_before_expiry_wins": notify_wins_scenario,
    "expiry_before_notify_wins": expiry_wins_scenario,
    "blocked_cancel": blocked_cancel_scenario,
    "expired_cancel_competitor": expired_cancel_competitor_scenario,
    "stale_timeout_slot_reuse": stale_timeout_slot_reuse_scenario,
    "failed_arm_rollback": failed_arm_rollback_scenario,
    "recoverable_wrong_owner": wrong_owner_retry_scenario,
    "terminal_timeout_cleanup": terminal_timeout_cleanup_scenario,
    "terminal_scheduler_order_exhaustion_model_only": model_only_terminal_exhaustion_scenario,
}

NATIVE_BINDINGS = {
    "notify_before_expiry_wins":
        "timed arm attaches scheduler deadline and notify before expiry wins single wake",
    "expiry_before_notify_wins":
        "expiry before notify owns single wake and resolve returns timeout",
    "blocked_cancel":
        "explicit cancellation wakes blocked timed owner and cancels attached deadline",
    "expired_cancel_competitor":
        "cancel of expired wait does not steal single wake from key competitor",
    "stale_timeout_slot_reuse":
        "stale timeout after slot reuse preserves new timed waiter and deadline",
    "failed_arm_rollback":
        "failed timed arm rolls back tokens on realm capacity deadline capacity and overflow",
    "recoverable_wrong_owner":
        "recoverable wrong owner keeps blocked obligation and retry wakes reused waiter safe",
    "terminal_timeout_cleanup":
        "terminal timeout exhaustion cleans all tokens and rejects repeat wake",
    "terminal_scheduler_order_exhaustion_model_only": None,
}


def run_scenario(name, backend):
    return SCENARIOS[name](backend)


def run_all(backends=None):
    backends = list(backends or tm.BACKENDS)
    out = {}
    for name in SCENARIOS:
        per_backend = {}
        for backend in backends:
            rec = run_scenario(name, backend)
            per_backend[backend] = {
                "name": rec["name"],
                "covers": rec["covers"],
                "steps": rec["steps"],
                "step_count": len(rec["steps"]),
            }
        # Cross-backend equality of observable trace states/results.
        first = per_backend[backends[0]]
        for backend in backends[1:]:
            other = per_backend[backend]
            if first["steps"] != other["steps"]:
                for idx, (a, b) in enumerate(zip(first["steps"], other["steps"])):
                    if a != b:
                        raise AssertionError(
                            f"backend trace mismatch {name} step {idx} {a['action']}:\n"
                            f"{backends[0]}={a}\n{backend}={b}")
                raise AssertionError(f"backend trace length mismatch {name}")
        out[name] = {
            "name": first["name"],
            "covers": first["covers"],
            "steps": first["steps"],
            "step_count": first["step_count"],
            "backends": backends,
            "native_binding": NATIVE_BINDINGS[name],
            "model_only_terminal_injection": name.endswith("_model_only"),
        }
    return out
