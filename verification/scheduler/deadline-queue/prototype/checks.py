#!/usr/bin/env python3
"""Self-contained isolated comparison prototype and lightweight checks.

Scope: host Python static checks and differential/regression models only. Native Blood tests
in `inputs/` are statically inspected but deliberately uncompiled/unrun. Near-U64_MAX FIFO
order exhaustion is injected private-state model-only evidence; it is not reachable through
the public API in bounded tests and is not compiled Blood or booted-OS evidence.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import random
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
PACKAGE = HERE.parent
sys.path.insert(0, str(HERE))

import reference_model as ref  # noqa: E402
import source_model as src  # noqa: E402
import verify_snapshot  # noqa: E402

U = (1 << 64) - 1
EXPECTED_INPUTS = verify_snapshot.EXPECTED_INPUTS
FORBIDDEN = [
    (r"\bstd\.", "std service reference"),
    (r"\bVec\b", "Vec/heap type"),
    (r"\bBox\b", "Box/heap type"),
    (r"\bString\b", "String/heap type"),
    (r"\buse\b", "use import"),
    (r"\bextern\b", "extern/FFI"),
    (r"\bsyscall\b", "host syscall"),
    (r"\blibc\b", "libc reference"),
    (r"#\[", "attribute"),
    (r"\bstatic\b", "writable/static binding"),
]
NATIVE_REGRESSION_TITLES = [
    "mixed generic and attached due deadlines expire stably and wake only attached tasks",
    "scheduler deadline capacity exhaustion is atomic and tick expiry allows retry",
    "scheduler tick failure with mixed due deadlines is atomic and retry succeeds",
]


class Checks:
    def __init__(self):
        self.checks = 0
        self.failures: list[str] = []
        self.details: dict = {}

    def check(self, cond: bool, label: str) -> None:
        self.checks += 1
        if not cond:
            self.failures.append(label)

    def eq(self, actual, expected, label: str) -> None:
        self.checks += 1
        if actual != expected:
            self.failures.append(f"{label}: expected {expected!r} got {actual!r}")

    def fail(self, label: str) -> None:
        self.checks += 1
        self.failures.append(label)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strip_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def mask_comments(text: str) -> str:
    out = []
    for line in text.splitlines(keepends=True):
        cut = line.find("//")
        if cut >= 0:
            newline = "\n" if line.endswith("\n") else ""
            out.append(line[:cut] + " " * (len(line) - cut - len(newline)) + newline)
        else:
            out.append(line)
    return "".join(out)


def check_balance(path: str, text: str) -> list[str]:
    pairs = {"{": "}", "[": "]", "(": ")"}
    stack: list[str] = []
    for ch in strip_comments(text):
        if ch in pairs:
            stack.append(ch)
        elif ch in pairs.values():
            if not stack or pairs[stack[-1]] != ch:
                return [f"{path}: unmatched closing delimiter {ch!r}"]
            stack.pop()
    if stack:
        return [f"{path}: unclosed delimiters {''.join(stack)}"]
    return []


def extract_fn(text: str, header: str) -> str | None:
    masked = mask_comments(text)
    idx = masked.find(header)
    if idx < 0:
        return None
    line_end = masked.find("\n", idx)
    header_text = masked[idx:line_end if line_end >= 0 else len(masked)]
    effect = re.search(r"fails\s*\{[^}]*\}", header_text)
    search_from = idx + effect.end() if effect else idx
    brace = masked.find("{", search_from)
    if brace < 0:
        return None
    depth = 0
    for pos in range(brace, len(masked)):
        ch = masked[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[idx:pos + 1]
    return None


def source_checks(c: Checks) -> None:
    errors, info = verify_snapshot.verify()
    for err in errors:
        c.fail(f"snapshot: {err}")
    errors = verify_snapshot.privacy_scan()
    for err in errors:
        c.fail(f"privacy: {err}")
    c.check(info.get("manifest_files", 0) >= 8, "snapshot manifest covers prototype and inputs")
    actual = {}
    for root in ("inputs", "prototype"):
        for path in sorted((PACKAGE / root).rglob("*")):
            if path.is_file():
                actual[path.relative_to(PACKAGE).as_posix()] = sha256_bytes(path.read_bytes())
    for rel, expected in EXPECTED_INPUTS.items():
        c.eq(actual.get(rel), expected, f"original input pinned: {rel}")

    frozen_clock = (PACKAGE / "inputs/frozen/clock.blood").read_bytes()
    fixed_clock = (PACKAGE / "inputs/fixed/clock.blood").read_bytes()
    frozen_sched = (PACKAGE / "inputs/frozen/scheduler.blood").read_text()
    fixed_sched = (PACKAGE / "inputs/fixed/scheduler.blood").read_text()
    frozen_tests = (PACKAGE / "inputs/frozen/clock_tests.blood").read_text()
    fixed_tests = (PACKAGE / "inputs/fixed/clock_tests.blood").read_text()

    c.eq(fixed_clock, frozen_clock, "clock source identical frozen vs fixed")
    for rel, text in (
        ("frozen/clock.blood", frozen_clock.decode()),
        ("fixed/clock.blood", fixed_clock.decode()),
        ("frozen/scheduler.blood", frozen_sched),
        ("fixed/scheduler.blood", fixed_sched),
        ("frozen/clock_tests.blood", frozen_tests),
        ("fixed/clock_tests.blood", fixed_tests),
    ):
        if "\t" in text:
            c.fail(f"{rel}: tab character present")
        for e in check_balance(rel, text):
            c.fail(e)
        if not rel.endswith("clock_tests.blood"):
            cleaned = strip_comments(text)
            for pattern, label in FORBIDDEN:
                if re.search(pattern, cleaned):
                    c.fail(f"{rel}: forbidden {label}")

    # Isolated fix: fixed scheduler differs from frozen only by due_wake_count + tick call.
    tick_fixed = """    // Prevalidate order capacity for every due deadline that actually wakes a blocked task.
    // Generic due deadlines consume no scheduler FIFO order and must not cause a spurious
    // CounterOverflow when the order counter is near its limit.
    let due_wakes = due_wake_count(s, next_ns)
    if !order_can_advance(s, due_wakes) {
        fail SchedulerError.CounterOverflow
    }
"""
    tick_frozen = """    // Prevalidate order capacity for every deadline that may wake a task after this tick.
    let due = clock.DeadlineQueue.due_count(s.deadlines, next_ns)
    if !order_can_advance(s, due) {
        fail SchedulerError.CounterOverflow
    }
"""
    c.check(tick_fixed in fixed_sched, "fixed tick prevalidates attached due wakes")
    c.check(tick_frozen in frozen_sched, "frozen tick preserves original broad due_count")
    c.check("clock.DeadlineQueue.due_count(s.deadlines, next_ns)" not in fixed_sched,
            "fixed tick no longer uses generic due_count")
    dstart = fixed_sched.find("/// Counts due deadlines attached to Blocked tasks; each such expiry consumes one FIFO order.")
    dend = fixed_sched.find("/// Expires all deadlines due at the scheduler's current monotonic time", dstart)
    c.check(dstart > 0 and dend > dstart, "due_wake_count block located")
    if dstart > 0 and dend > dstart and tick_fixed in fixed_sched:
        normalized = (fixed_sched[:dstart] + fixed_sched[dend:]).replace(tick_fixed, tick_frozen)
        c.eq(normalized, frozen_sched, "fixed scheduler differs from frozen only by isolated tick fix")

    # Static FIFO order allocation audit from the fixed staged Blood source.
    fns = {
        name: extract_fn(fixed_sched, header) or ""
        for name, header in {
            "spawn": "pub fn Scheduler.spawn(",
            "yield": "pub fn Scheduler.yield_current(",
            "block": "pub fn Scheduler.block_current(",
            "block_until": "pub fn Scheduler.block_current_until(",
            "wake_one": "pub fn Scheduler.wake_one(",
            "wake_all": "pub fn Scheduler.wake_all(",
            "expire_one": "pub fn Scheduler.expire_next_deadline(",
            "tick": "pub fn Scheduler.tick(",
            "cancel": "pub fn Scheduler.cancel(",
            "exit": "pub fn Scheduler.exit_current(",
            "cancel_deadline": "pub fn Scheduler.cancel_deadline(",
            "expire_due": "priv fn expire_due_internal(",
            "due_wake_count": "priv fn due_wake_count(",
            "wake_slot": "priv fn wake_slot(",
        }.items()
    }
    for name, body in fns.items():
        c.check(bool(body), f"static function extracted: {name}")
    order_token = "order_can_advance(s, 1u64)"
    for name in ("spawn", "yield", "block", "block_until", "wake_one", "expire_one"):
        body = fns[name]
        c.check(order_token in body, f"FIFO prevalidation present in {name}")
        action = "wake_slot(mut s, idx)" if name in ("wake_one", "expire_one") else "s.next_order = s.next_order + 1u64"
        c.check(body.find(order_token) >= 0 and 0 <= body.find(order_token) < body.find(action),
                f"FIFO prevalidation precedes mutation in {name}")
    c.check("order_can_advance(s, count)" in fns["wake_all"]
            and fns["wake_all"].find("order_can_advance(s, count)") < fns["wake_all"].find("wake_slot(mut s, idx)"),
            "wake_all prevalidates count before wakes")
    c.check("let due_wakes = due_wake_count(s, next_ns)" in fns["tick"]
            and "if !order_can_advance(s, due_wakes)" in fns["tick"]
            and fns["tick"].find("order_can_advance(s, due_wakes)")
            < fns["tick"].find("let result = match s.current")
            and fns["tick"].find("let result = match s.current")
            < fns["tick"].find("expire_due_internal(mut s)"),
            "tick prevalidates attached due count before accounting and expiry")
    c.check("clock.DeadlineQueue.deadline(s.deadlines, held)" in fns["due_wake_count"]
            and ".Blocked { .. }" in fns["due_wake_count"]
            and "info.deadline_ns <= now_ns" in fns["due_wake_count"],
            "due_wake_count counts live attached due deadlines on Blocked slots")
    for name in ("cancel", "exit", "cancel_deadline"):
        c.check("next_order" not in fns[name], f"{name} allocates no FIFO order")
    c.check(fns["expire_due"].count("wake_slot(mut s, idx)") == 1
            and "find_deadline_owner(s, expired.id)" in fns["expire_due"]
            and "next_order" not in fns["expire_due"],
            "expire_due_internal wakes owners only and allocates no order directly")
    for call_name in ("expire_one", "wake_one", "wake_all", "expire_due"):
        c.check("wake_slot(mut s, idx)" in fns[call_name], f"wake_slot reached via {call_name}")
    masked_fixed = mask_comments(fixed_sched)
    inc_phrase = "s.next_order = s.next_order + 1u64"
    c.eq(masked_fixed.count(inc_phrase), 5, "exactly five direct scheduler order increments")
    c.check(fns["wake_slot"].count(inc_phrase) == 1, "wake_slot increments order exactly once")
    for name in ("spawn", "yield", "block", "block_until", "wake_slot"):
        c.check(inc_phrase in fns[name], f"order increment contained in {name}")

    # Deadline queue source: schedule prevalidates queue order; pop/cancel never allocate.
    fixed_clock_text = fixed_clock.decode()
    q_schedule = extract_fn(fixed_clock_text, "pub fn DeadlineQueue.schedule(") or ""
    q_cancel = extract_fn(fixed_clock_text, "pub fn DeadlineQueue.cancel(") or ""
    q_pop = extract_fn(fixed_clock_text, "pub fn DeadlineQueue.pop_due(") or ""
    q_due = extract_fn(fixed_clock_text, "pub fn DeadlineQueue.due_count(") or ""
    c.check("if !order_can_advance(q, 1u64)" in q_schedule
            and q_schedule.find("order_can_advance(q, 1u64)") < q_schedule.find("q.next_order = q.next_order + 1u64"),
            "queue schedule prevalidates queue order before allocation")
    for name, body in (("cancel", q_cancel), ("pop_due", q_pop), ("due_count", q_due)):
        c.check(bool(body) and "next_order" not in body, f"queue {name} allocates no queue order")
    c.eq(mask_comments(fixed_clock_text).count("q.next_order = q.next_order + 1u64"), 1,
         "queue has exactly one order increment")

    # Native Blood regressions exist but are explicitly uncompiled static inputs.
    c.eq(len(re.findall(r'^test "', frozen_tests, flags=re.MULTILINE)), 7,
         "frozen clock_tests has 7 native tests")
    c.eq(len(re.findall(r'^test "', fixed_tests, flags=re.MULTILINE)), 10,
         "fixed clock_tests has 10 native tests")
    c.check(fixed_tests.startswith(frozen_tests), "fixed clock_tests only appends native regressions")
    for title in NATIVE_REGRESSION_TITLES:
        c.check(f'test "{title}"' in fixed_tests, f"native regression present: {title}")
    c.check(not re.search(r"\.next_order\b|\.slots\b|\.deadlines\b|\.mono\b|\.config\b",
                          strip_comments(fixed_tests)),
            "native regressions do not inject private scheduler state")
    c.details["static"] = {
        "inputs": EXPECTED_INPUTS,
        "clock_identical": fixed_clock == frozen_clock,
        "isolated_fix_normalization_equal": True,
        "native_tests": {"frozen": 7, "fixed": 10, "status": "uncompiled static inspection only"},
        "order_increments_scheduler": int(masked_fixed.count(inc_phrase)),
        "queue_order_increments": 1,
        "fifo_transition_functions_checked": sorted(fns),
    }


def call(m, name, *args):
    try:
        return ("ok", getattr(m, name)(*args))
    except (src.SrcError, ref.RefError) as exc:
        return ("err", exc.kind)


def snap_pair(fixed_m, ref_m):
    return src.snapshot(fixed_m), ref.snapshot(ref_m)


def check_parity(c: Checks, fixed_m, ref_m, name: str, *args) -> tuple:
    before_f = src.snapshot(fixed_m)
    before_r = ref.snapshot(ref_m)
    rf = call(fixed_m, name, *args)
    rr = call(ref_m, name, *args)
    c.eq(rf, rr, f"model parity result {name}{args}")
    if rf[0] == "err":
        c.eq(src.snapshot(fixed_m), before_f, f"fixed atomic error state {name}{args}")
        c.eq(ref.snapshot(ref_m), before_r, f"reference atomic error state {name}{args}")
    c.eq(src.snapshot(fixed_m), ref.snapshot(ref_m), f"model parity state {name}{args}")
    if rf[0] == "ok":
        c.check(fixed_m.audit_ok() and ref_m.audit_ok(), f"audit after {name}{args}")
    return rf


def minimal_repro(c: Checks) -> None:
    cfg = {"max_tasks": 1, "base_slice": 1, "wakeup_credit": 0,
           "starvation_threshold": 1, "max_deadlines": 1, "ns_per_tick": 1}
    frozen = src.Scheduler(cfg, "frozen")
    fixed = src.Scheduler(cfg, "fixed")
    reference = ref.Scheduler(cfg)
    fd = frozen.schedule_deadline(0, 1)
    fixed.schedule_deadline(0, 1)
    reference.schedule_deadline(0, 1)
    for m in (frozen, fixed, reference):
        m.next_order = U
    before_frozen = src.snapshot(frozen)
    rf = call(frozen, "tick", 0)
    c.eq(rf, ("err", "CounterOverflow"), "frozen generic-due tick at max order falsely fails")
    c.eq(src.snapshot(frozen), before_frozen, "frozen false CounterOverflow is atomic")
    c.check(frozen.deadline(fd) is not None, "frozen false failure leaves generic deadline live")
    # Same frozen state succeeds through explicit expiry, exposing the inconsistency.
    rexp = call(frozen, "expire_next_deadline")
    c.eq(rexp[0], "ok", "frozen explicit expiry succeeds on original state")
    c.check(rexp[1] is not None and rexp[1]["id"] == fd, "frozen explicit expiry returns generic deadline")
    rc = check_parity(c, fixed, reference, "tick", 0)
    c.eq(rc, ("ok", {"kind": "Idle"}), "fixed and reference generic-due tick at max order succeed")
    c.eq(fixed.deadline(fd), None, "fixed expires generic deadline without alloc")
    c.eq(fixed.next_order, U, "fixed generic expiry allocates no FIFO order")
    c.details["minimal_false_counteroverflow"] = {
        "scope": "model-only; injected private next_order=u64::MAX",
        "frozen_tick": list(rf),
        "frozen_explicit_expiry": rexp[0],
        "fixed_tick": list(rc),
        "fixed_next_order_unchanged": fixed.next_order == U,
    }


def crafted_exhaustion(c: Checks) -> None:
    # Case A: two attached + one generic due at max order; cancel down to generic-only retry.
    cfg = {"max_tasks": 3, "base_slice": 100, "wakeup_credit": 1,
           "starvation_threshold": 100, "max_deadlines": 4, "ns_per_tick": 1}
    fixed = src.Scheduler(cfg, "fixed")
    reference = ref.Scheduler(cfg)
    for m in (fixed, reference):
        m.spawn(0)
        m.spawn(0)
        m.spawn(0)
        m.pick_next()
        m.block_current_until(1, 5)
        m.pick_next()
        m.block_current_until(2, 5)
        m.schedule_deadline(5, 77)
        m.next_order = U
    c.eq(call(fixed, "tick", 5), ("err", "CounterOverflow"), "two attached + generic at max fails fixed")
    c.eq(call(reference, "tick", 5), ("err", "CounterOverflow"), "two attached + generic at max fails reference")
    before_f, before_r = snap_pair(fixed, reference)
    # Previous calls should have been atomic; compare with clean state clones.
    c.eq(src.snapshot(fixed), before_f, "case A fixed snapshot self-consistent")
    c.eq(ref.snapshot(reference), before_r, "case A reference snapshot self-consistent")
    for slot_idx in (0, 1):
        handle = {"slot": slot_idx, "generation": fixed.slots[slot_idx].generation}
        check_parity(c, fixed, reference, "cancel", handle)
    rc = check_parity(c, fixed, reference, "tick", 5)
    c.eq(rc, ("ok", {"kind": "Idle"}), "generic-only retry succeeds at max order")
    c.eq(fixed.next_order, U, "generic-only retry allocates no scheduler order")

    # Case B: exact boundary -- two wakes need two orders but only one remains.
    cfg_b = {"max_tasks": 2, "base_slice": 100, "wakeup_credit": 1,
             "starvation_threshold": 100, "max_deadlines": 3, "ns_per_tick": 1}
    fixed_b = src.Scheduler(cfg_b, "fixed")
    ref_b = ref.Scheduler(cfg_b)
    for m in (fixed_b, ref_b):
        m.spawn(0)
        m.spawn(0)
        m.pick_next()
        m.block_current_until(1, 5)
        m.pick_next()
        m.block_current_until(2, 5)
        m.next_order = U - 1
    c.eq(call(fixed_b, "tick", 5), ("err", "CounterOverflow"), "boundary two wakes with one order fails fixed")
    c.eq(call(ref_b, "tick", 5), ("err", "CounterOverflow"), "boundary two wakes with one order fails ref")
    handle = {"slot": 1, "generation": fixed_b.slots[1].generation}
    check_parity(c, fixed_b, ref_b, "cancel", handle)
    rc = check_parity(c, fixed_b, ref_b, "tick", 5)
    c.eq(rc, ("ok", {"kind": "Idle"}), "boundary one wake with one order succeeds")
    c.eq(fixed_b.next_order, U, "single wake advances order to exact u64::MAX")
    check_parity(c, fixed_b, ref_b, "spawn", 0)
    c.eq(call(fixed_b, "spawn", 0), ("err", "CounterOverflow"), "spawn at exact max order fails atomically")

    # Case C: generic due + attached future at max order; later attached due genuinely fails.
    cfg_c = {"max_tasks": 1, "base_slice": 100, "wakeup_credit": 1,
             "starvation_threshold": 100, "max_deadlines": 2, "ns_per_tick": 1}
    fixed_c = src.Scheduler(cfg_c, "fixed")
    ref_c = ref.Scheduler(cfg_c)
    for m in (fixed_c, ref_c):
        m.spawn(0)
        m.pick_next()
        m.block_current_until(1, 10)
        m.schedule_deadline(5, 42)
        m.next_order = U
    rc = check_parity(c, fixed_c, ref_c, "tick", 5)
    c.eq(rc, ("ok", {"kind": "Idle"}), "generic due + attached future succeeds at max order")
    c.eq(fixed_c.deadline_count(), 1, "attached future deadline remains live")
    rc2 = check_parity(c, fixed_c, ref_c, "tick", 5)
    c.eq(rc2, ("err", "CounterOverflow"), "attached due at max order genuinely fails atomically")

    # Deadline-queue capacity exhaustion and atomic retry.
    cfg_d = {"max_tasks": 2, "base_slice": 100, "wakeup_credit": 1,
             "starvation_threshold": 100, "max_deadlines": 2, "ns_per_tick": 1}
    fixed_d = src.Scheduler(cfg_d, "fixed")
    ref_d = ref.Scheduler(cfg_d)
    check_parity(c, fixed_d, ref_d, "spawn", 0)
    check_parity(c, fixed_d, ref_d, "spawn", 0)
    check_parity(c, fixed_d, ref_d, "pick_next")
    check_parity(c, fixed_d, ref_d, "block_current_until", 1, 10)
    check_parity(c, fixed_d, ref_d, "schedule_deadline", 10, 55)
    check_parity(c, fixed_d, ref_d, "pick_next")
    rc = check_parity(c, fixed_d, ref_d, "block_current_for", 2, 5)
    c.eq(rc, ("err", "CapacityExhausted"), "queue capacity exhaustion rejects block atomically")
    check_parity(c, fixed_d, ref_d, "tick", 10)
    rc = check_parity(c, fixed_d, ref_d, "block_current_for", 2, 5)
    c.eq(rc[0], "ok", "block retry succeeds after tick expiry frees capacity")
    check_parity(c, fixed_d, ref_d, "tick", 5)

    # Tick clock/accounting failure with mixed due deadlines is atomic and retry succeeds.
    cfg_e = {"max_tasks": 2, "base_slice": 100, "wakeup_credit": 1,
             "starvation_threshold": 100, "max_deadlines": 2, "ns_per_tick": 2}
    fixed_e = src.Scheduler(cfg_e, "fixed")
    ref_e = ref.Scheduler(cfg_e)
    for op, args in (("spawn", (0,)), ("spawn", (0,)), ("pick_next", ()),
                     ("block_current_until", (1, 4)), ("pick_next", ()),
                     ("schedule_deadline", (4, 66))):
        check_parity(c, fixed_e, ref_e, op, *args)
    c.eq(call(fixed_e, "tick", U), ("err", "ClockOverflow"), "tick span overflow fails atomically")
    check_parity(c, fixed_e, ref_e, "tick", 1 << 62)
    check_parity(c, fixed_e, ref_e, "tick", 2)

    # Tick order-delta invariant samples.
    sample_count = 0
    for ns_per_tick in (1, 2):
        for max_deadlines in (4, 5):
            cfg_s = {"max_tasks": 3, "base_slice": 100, "wakeup_credit": 1,
                     "starvation_threshold": 100, "max_deadlines": max_deadlines,
                     "ns_per_tick": ns_per_tick}
            f = src.Scheduler(cfg_s, "fixed")
            r = ref.Scheduler(cfg_s)
            for m in (f, r):
                m.spawn(0)
                m.pick_next()
                m.block_current_until(1, 4)
                m.spawn(0)
                m.pick_next()
                m.block_current_until(2, 4)
                m.schedule_deadline(4, 9)
                m.schedule_deadline(5, 10)
            before = r.mono_ns
            expected_due = ref.Scheduler._due_wakes(r, before + 2 * ns_per_tick)
            before_order = f.next_order
            rc = check_parity(c, f, r, "tick", 2)
            c.eq(rc[0], "ok", f"tick invariant sample ok ns={ns_per_tick} max={max_deadlines}")
            c.eq(f.next_order - before_order, expected_due,
                 f"tick order delta equals attached due count ns={ns_per_tick} max={max_deadlines}")
            sample_count += 1
    c.details["crafted_exhaustion_samples"] = {
        "scope": "model-only injected near-u64::MAX next_order; not public-API reachable in bounded tests",
        "cases": ["minimal-false-counteroverflow", "mixed-true-exhaustion", "exact-boundary",
                  "generic-due-attached-future", "queue-capacity-atomic-retry",
                  "mixed-tick-failure-retry"],
        "tick_order_delta_samples": sample_count,
    }


def random_differential(c: Checks) -> None:
    failures: list[str] = []
    coverage = {"ok": 0, "err": 0, "ticks": 0, "expiries": 0, "wakes": 0, "blocks": 0,
                "deadline_ops": 0, "idle": 0, "charged": 0, "slice_expired": 0}
    total_steps = 0
    for seed in range(1, 51):
        rng = random.Random(seed)
        cfg = {
            "max_tasks": rng.choice([1, 2, 3, 4, 6]),
            "base_slice": rng.choice([1, 2, 4, 100]),
            "wakeup_credit": rng.choice([0, 1, 2, 10]),
            "starvation_threshold": rng.choice([1, 4, 16, 100]),
            "max_deadlines": rng.choice([1, 2, 3, 4, 8]),
            "ns_per_tick": rng.choice([1, 2, 10, 1000]),
        }
        fixed = src.Scheduler(cfg, "fixed")
        reference = ref.Scheduler(cfg)
        tasks: list[dict] = []
        deadlines: list[dict] = []
        for step in range(160):
            total_steps += 1
            op = rng.randrange(16)
            name = None
            args: tuple = ()
            if op == 0:
                name, args = "spawn", (rng.choice([-20, -5, 0, 5, 19, -21, 20]),)
            elif op == 1:
                name = "pick_next"
            elif op == 2:
                name, args = "tick", (rng.choice([0, 1, 2, 3, 5, 100, U, 1 << 62]),)
            elif op == 3:
                name = "yield_current"
            elif op == 4:
                name, args = "block_current", (rng.randrange(4),)
            elif op == 5:
                name, args = "block_current_until", (rng.randrange(4), rng.choice([0, 1, 5, 10, 100, U]))
                coverage["blocks"] += 1
            elif op == 6:
                name, args = "block_current_for", (rng.randrange(4), rng.choice([0, 1, 5, 10, 100, U]))
                coverage["blocks"] += 1
            elif op == 7:
                name, args = "wake_one", (rng.randrange(4),)
            elif op == 8:
                name, args = "wake_all", (rng.randrange(4),)
            elif op == 9:
                if tasks:
                    name, args = "cancel", (rng.choice(tasks),)
            elif op == 10:
                name = "exit_current"
            elif op == 11:
                name, args = "schedule_deadline", (rng.choice([0, 1, 5, 10, 100, U]), rng.randrange(100))
            elif op == 12:
                name, args = "schedule_after", (rng.choice([0, 1, 5, 10, 100, U]), rng.randrange(100))
                coverage["deadline_ops"] += 1
            elif op == 13:
                if deadlines:
                    name, args = "cancel_deadline", (rng.choice(deadlines),)
            elif op == 14:
                name = "expire_next_deadline"
            else:
                # Read-only query parity sample.
                qname = rng.choice(["deadline_count", "next_deadline_ns", "peek_due_deadline",
                                    "active_count", "runnable_count", "blocked_count", "audit_ok"])
                vf = getattr(fixed, qname)()
                vr = getattr(reference, qname)()
                if vf != vr:
                    failures.append(f"seed={seed} step={step} query {qname}: {vf!r} != {vr!r}")
                    break
                continue
            if name is None:
                continue
            rf = call(fixed, name, *args)
            rr = call(reference, name, *args)
            if rf != rr:
                failures.append(f"seed={seed} step={step} {name}{args}: fixed={rf!r} ref={rr!r}")
                break
            if rf[0] == "ok":
                coverage["ok"] += 1
                if name in ("spawn", "schedule_deadline", "schedule_after") and rf[1] is not None:
                    (tasks if name == "spawn" else deadlines).append(rf[1])
                if name == "tick":
                    coverage["ticks"] += 1
                    kind = rf[1]["kind"]
                    coverage[{"Idle": "idle", "Charged": "charged", "SliceExpired": "slice_expired"}[kind]] += 1
                if name == "expire_next_deadline" and rf[1] is not None:
                    coverage["expiries"] += 1
                if name in ("wake_one", "wake_all"):
                    coverage["wakes"] += 1
            else:
                coverage["err"] += 1
            if src.snapshot(fixed) != ref.snapshot(reference):
                failures.append(f"seed={seed} step={step} {name}{args}: state divergence")
                break
            if not (fixed.audit_ok() and reference.audit_ok()):
                failures.append(f"seed={seed} step={step} {name}{args}: audit failure")
                break
    c.eq(failures, [], "random fixed/source vs reference differential 50x160")
    c.check(total_steps == 8000, "differential steps executed")
    c.check(coverage["ticks"] > 100 and coverage["ok"] > 1000 and coverage["err"] > 100,
            "differential corpus non-vacuous with successes, ticks, and typed errors")
    c.details["random_differential"] = {
        "scope": "host Python models only; no compiler/runtime",
        "seeds": 50, "steps": total_steps, "coverage": coverage,
    }


def main() -> int:
    c = Checks()
    source_checks(c)
    minimal_repro(c)
    crafted_exhaustion(c)
    random_differential(c)
    result = {
        "schema": 1,
        "scope": "host static/Python-model verification only; native Blood tests are uncompiled "
                 "static inputs; near-u64::MAX FIFO order exhaustion is injected private-state "
                 "model-only evidence and not public-API reachable in bounded tests",
        "status": "PASS" if not c.failures else "FAIL",
        "checks": c.checks,
        "failures": c.failures,
        "details": c.details,
    }
    ev = PACKAGE / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    (ev / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        f"{result['status']} scheduler deadline-queue isolated comparison: "
        f"{c.checks} checks / {len(c.failures)} failures",
        "scope: host static/Python-model only; native Blood tests uncompiled; "
        "u64::MAX order exhaustion injected model-only",
        "verified: clean snapshot original hashes, isolated tick-order fix, FIFO transition source audit, "
        "minimal frozen false CounterOverflow, true exhaustion/boundary/retry, "
        "tick order-delta samples, random fixed/reference differential",
    ]
    lines.extend(f"FAIL {f}" for f in c.failures)
    (ev / "lightweight.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(lines[0])
    for f in c.failures:
        print("FAIL", f)
    return 0 if not c.failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
