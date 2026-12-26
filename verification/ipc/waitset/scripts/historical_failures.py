#!/usr/bin/env python3
"""Preserve earliest failures of the new retry/reuse/exhaustion scenarios.

Uses the packaged baseline/review-patch/corrected Python models to execute
the new scenarios and record the first failed invariant per model. This is
historical failure preservation, not authoritative validation: the staged
native Blood regressions in waitset_tests.blood are the execution gate.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import fix_models as fm  # noqa: E402
import waitset_models as rm  # noqa: E402
import blood_model as bm  # noqa: E402

OUT = LANE / "evidence" / "earliest_failures.txt"


def actor_of(tid):
    return (tid[1] << 8) | (tid[0] + 1)


def cfg_s(n):
    return {"max_tasks": n, "base_slice": 4, "wakeup_credit": 1,
            "starvation_threshold": 100}


def cfg_r(w):
    return {"max_endpoints": 8, "max_handles": 32, "max_messages": 8,
            "max_waiters": w, "word_budget": 32, "max_queue_depth": 4,
            "max_message_words": 4}


def check(ok, msg):
    if not ok:
        raise AssertionError(msg)


def setup_competing(model_cls, max_waiters):
    s = rm.RealSchedulerModel(cfg_s(3), fm.SC)
    r = bm.IpcModel(cfg_r(max_waiters), fm.IC)
    a = s.spawn(0)
    b = s.spawn(0)
    aa, ab = actor_of(a), actor_of(b)
    check(rm.pick_one(s) == a, "setup pick a")
    e1 = r.create_endpoint(aa, 1)
    eb = r.create_endpoint(ab, 1)
    w = model_cls.new(a, aa, 150, 1)
    w.add(s, e1[1], "Receive")
    check(w.arm(s, r) == ("Blocked", None), "setup arm")
    check(rm.pick_one(s) == b, "setup pick b")
    check(s.block_current(150) == b, "setup block b")
    check(s.wake_one(150) == a, "setup wake a")
    check(rm.pick_one(s) == a, "setup pick a2")
    check(s.block_current(150) == a, "setup reblock a")
    p = s.spawn(0)
    ap = actor_of(p)
    send_p = r.grant(aa, e1[1], ap, {"Send"})
    check(rm.pick_one(s) == p, "setup pick p")
    r.send(ap, send_p, (0x22,), 1)
    return s, r, a, b, p, aa, ab, e1, eb, w


def call(fn):
    try:
        return ("ok", fn())
    except (bm.ModelError, rm.AdapterError) as exc:
        return ("err", exc.kind)


def sc_notify_reuse(model_cls):
    s, r, a, b, p, aa, ab, e1, eb, w = setup_competing(model_cls, 4)
    out = call(lambda: w.notify(s, r))
    check(out == ("err", "WrongOwner"), f"expected WrongOwner, got {out}")
    check(w.live_token_count() == 0,
          f"leaked waitset tokens after failed notify: {w.live_token_count()}")
    check(r.counts()["waiters"] == 0,
          f"leaked realm waiters after failed notify: {r.counts()['waiters']}")
    check(w.state == "Blocked",
          f"failed notify dropped blocked obligation: state={w.state}")
    check(s.state_of(a) == ("Blocked", 150), "owner not blocked after failed notify")
    reused = r.wait(ab, eb[1], "Receive")
    check(reused[0] == "Waiting", "reused wait failed")
    check(r.wait_status(ab, reused[1]) == "Waiting", "reused token not Waiting")
    out = w.notify(s, r)
    check(out == ("WokenCancelled", 0), f"retry notify outcome {out}")
    check(w.state == "Woken" and s.state_of(a) == "Runnable",
          "retry notify did not wake owner")
    check(r.wait_status(ab, reused[1]) == "Waiting", "new waiter disturbed")


def sc_cancel_exhaustion(model_cls):
    s, r, a, b, p, aa, ab, e1, eb, w = setup_competing(model_cls, 1)
    out = call(lambda: r.wait(ab, eb[1], "Receive"))
    check(out == ("err", "WaitLimit"), f"expected WaitLimit, got {out}")
    out = call(lambda: w.cancel(s, r))
    check(out == ("err", "WrongOwner"), f"expected WrongOwner, got {out}")
    check(w.live_token_count() == 0,
          f"leaked waitset tokens after failed cancel: {w.live_token_count()}")
    check(r.counts()["waiters"] == 0,
          f"leaked realm waiters after failed cancel: {r.counts()['waiters']}")
    check(w.state == "Blocked",
          f"failed cancel dropped blocked obligation: state={w.state}")
    check(s.state_of(a) == ("Blocked", 150), "owner not blocked after failed cancel")
    reused = r.wait(ab, eb[1], "Receive")
    check(reused[0] == "Waiting", "slot not reclaimed under exhaustion")
    check(r.wait_status(ab, reused[1]) == "Waiting", "reused token not Waiting")
    rep = w.cancel(s, r)
    check(rep == {"cancelled_tokens": 0, "woke": True}, f"retry cancel report {rep}")
    check(w.state == "Idle" and s.state_of(a) == "Runnable",
          "retry cancel did not wake owner")
    check(r.wait_status(ab, reused[1]) == "Waiting", "new waiter disturbed")


def sc_terminal_exhaustion(model_cls):
    s = rm.RealSchedulerModel(cfg_s(2), fm.SC)
    r = bm.IpcModel(cfg_r(2), fm.IC)
    a = s.spawn(0)
    b = s.spawn(0)
    aa, ab = actor_of(a), actor_of(b)
    check(rm.pick_one(s) == a, "pick a")
    e1 = r.create_endpoint(aa, 1)
    send_b = r.grant(aa, e1[1], ab, {"Send"})
    w = model_cls.new(a, aa, 170, 1)
    w.add(s, e1[1], "Receive")
    check(w.arm(s, r) == ("Blocked", None), "arm")
    check(rm.pick_one(s) == b, "pick b")
    r.send(ab, send_b, (0x33,), 1)
    s.next_order = bm.U64_MAX
    out = call(lambda: w.notify(s, r))
    check(out == ("err", "CounterOverflow"), f"expected CounterOverflow, got {out}")
    check(w.live_token_count() == 0,
          f"leaked waitset tokens at terminal exhaustion: {w.live_token_count()}")
    check(r.counts()["waiters"] == 0,
          f"leaked realm waiters at terminal exhaustion: {r.counts()['waiters']}")
    check(w.state == "Blocked",
          f"terminal exhaustion dropped blocked obligation: state={w.state}")
    check(s.state_of(a) == ("Blocked", 170), "owner not blocked at terminal exhaustion")
    out = call(lambda: w.cancel(s, r))
    check(out == ("err", "CounterOverflow"), f"retry cancel expected CounterOverflow, got {out}")
    check(w.live_token_count() == 0 and r.counts()["waiters"] == 0,
          "retry cancel leaked tokens at terminal exhaustion")
    check(w.state == "Blocked", "retry cancel dropped blocked obligation")


SCENARIOS = [
    ("failed_notify_wrong_owner_slot_reuse", sc_notify_reuse),
    ("failed_cancel_wrong_owner_exhaustion_reclaim", sc_cancel_exhaustion),
    ("terminal_scheduler_order_exhaustion", sc_terminal_exhaustion),
]


def main() -> int:
    lines = []
    total_failures = 0
    for model in ("baseline", "review-patch", "corrected"):
        lines.append(f"model: {model}")
        for name, fn in SCENARIOS:
            try:
                fn(fm.MODELS[model])
                lines.append(f"PASS {name}")
            except Exception as exc:
                total_failures += 1
                lines.append(f"FAIL {name}: {type(exc).__name__}: {exc}")
        lines.append("")
    # Expected: baseline 3 fail, review-patch 3 fail, corrected 0 fail.
    expect_fail = sum(1 for line in lines if line.startswith("FAIL "))
    ok = expect_fail == 6 and total_failures == 6
    lines.append(f"result: {'PASS' if ok else 'FAIL'} preserved_failures={expect_fail}")
    text = "\n".join(lines) + "\n"
    OUT.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
