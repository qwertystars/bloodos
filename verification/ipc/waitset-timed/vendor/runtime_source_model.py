"""Host transliteration of the frozen and fixed staged Blood scheduler/clock sources.

`tick_mode="frozen"` mirrors the pre-fix staged `scheduler.blood` (tick prevalidates with
`DeadlineQueue.due_count` over all due entries). `tick_mode="fixed"` mirrors the integrated
fix (tick prevalidates with the count of due deadlines attached to Blocked tasks).

This is a direct source-derived Python transliteration for comparison only: it is not a
Blood compiler, type checker, VM, or runtime result. Mutating methods mirror the staged
implementation's explicit prevalidation order; hidden near-U64_MAX state is injected by
callers and is not reachable through the public API in bounded tests.
"""
from __future__ import annotations

U64_MAX = (1 << 64) - 1
MAX_TASKS = 16
MAX_DEADLINES = 32
VR_SCALE = 1024
VR_FACTOR = 1048576
NICE_MIN = -20
NICE_MAX = 19
WEIGHTS = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916,
    9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277,
    1024, 820, 655, 526, 423, 335, 272, 215, 172, 137,
    110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
]
_DEFAULTS = {
    "max_tasks": 16, "base_slice": 4, "wakeup_credit": 2,
    "starvation_threshold": 16, "max_deadlines": 16, "ns_per_tick": 1,
}


class SrcError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _h(slot: int, generation: int) -> dict:
    return {"slot": slot, "generation": generation}


class MonotonicClock:
    def __init__(self, now_ns: int = 0):
        self.now_ns = now_ns

    def deadline_after(self, delay_ns: int) -> int:
        if delay_ns > U64_MAX - self.now_ns:
            raise SrcError("ClockOverflow")
        return self.now_ns + delay_ns

    def advance_ns(self, delta_ns: int) -> int:
        if delta_ns > U64_MAX - self.now_ns:
            raise SrcError("ClockOverflow")
        self.now_ns += delta_ns
        return self.now_ns


class _Slot:
    __slots__ = ("occupied", "generation", "state", "wait_key", "nice", "weight",
                 "vruntime", "executed_ticks", "wait_ticks", "slice_remaining",
                 "order", "deadline")

    def __init__(self):
        self.occupied = False
        self.generation = 0
        self.state = "Runnable"
        self.wait_key = None
        self.nice = 0
        self.weight = 1024
        self.vruntime = 0
        self.executed_ticks = 0
        self.wait_ticks = 0
        self.slice_remaining = 0
        self.order = 0
        self.deadline = None


class _QSlot:
    __slots__ = ("occupied", "generation", "deadline_ns", "tag", "order")

    def __init__(self):
        self.occupied = False
        self.generation = 0
        self.deadline_ns = 0
        self.tag = 0
        self.order = 0


class DeadlineQueue:
    def __init__(self, max_deadlines: int):
        if max_deadlines == 0 or max_deadlines > MAX_DEADLINES:
            raise SrcError("InvalidConfig")
        self.max_deadlines = max_deadlines
        self.slots = [_QSlot() for _ in range(MAX_DEADLINES)]
        self.next_order = 1

    def len(self) -> int:
        return sum(1 for i in range(self.max_deadlines) if self.slots[i].occupied)

    @staticmethod
    def _order_can(q, count: int) -> bool:
        return count == 0 or q.next_order <= U64_MAX - count

    def _free(self):
        for i in range(self.max_deadlines):
            if not self.slots[i].occupied:
                return i
        return None

    def schedule(self, deadline_ns: int, tag: int) -> dict:
        idx = self._free()
        if idx is None:
            raise SrcError("CapacityExhausted")
        rec = self.slots[idx]
        if rec.generation == U64_MAX:
            raise SrcError("CounterOverflow")
        if not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        rec.generation += 1
        order = self.next_order
        self.next_order += 1
        rec.occupied = True
        rec.deadline_ns = deadline_ns
        rec.tag = tag
        rec.order = order
        return _h(idx, rec.generation)

    def _live(self, id_):
        if id_["slot"] >= self.max_deadlines or id_["slot"] >= MAX_DEADLINES:
            return None
        rec = self.slots[id_["slot"]]
        if not rec.occupied or rec.generation != id_["generation"]:
            return None
        return rec

    def cancel(self, id_) -> None:
        rec = self._live(id_)
        if rec is None:
            raise SrcError("StaleHandle")
        rec.occupied = False

    def deadline(self, id_):
        rec = self._live(id_)
        if rec is None:
            return None
        return {"id": dict(id_), "deadline_ns": rec.deadline_ns,
                "tag": rec.tag, "order": rec.order}

    def is_live(self, id_) -> bool:
        return self._live(id_) is not None

    def _best(self, now_ns=None):
        found = None
        best = 0
        for i in range(self.max_deadlines):
            rec = self.slots[i]
            eligible = rec.occupied and (now_ns is None or rec.deadline_ns <= now_ns)
            if not eligible:
                continue
            if found is None:
                found = i
                best = i
            else:
                b = self.slots[best]
                if (rec.deadline_ns < b.deadline_ns
                        or (rec.deadline_ns == b.deadline_ns
                            and (rec.order < b.order
                                 or (rec.order == b.order and i < best)))):
                    best = i
        return None if found is None else best

    def next_deadline_ns(self):
        i = self._best(None)
        return None if i is None else self.slots[i].deadline_ns

    def peek_due(self, now_ns: int):
        i = self._best(now_ns)
        if i is None:
            return None
        rec = self.slots[i]
        return {"id": _h(i, rec.generation), "deadline_ns": rec.deadline_ns,
                "tag": rec.tag, "order": rec.order}

    def due_count(self, now_ns: int) -> int:
        count = 0
        for i in range(self.max_deadlines):
            rec = self.slots[i]
            if rec.occupied and rec.deadline_ns <= now_ns:
                count += 1
        return count

    def pop_due(self, now_ns: int):
        i = self._best(now_ns)
        if i is None:
            return None
        rec = self.slots[i]
        rec.occupied = False
        return {"id": _h(i, rec.generation), "deadline_ns": rec.deadline_ns, "tag": rec.tag}

    def audit_ok(self) -> bool:
        if self.max_deadlines == 0 or self.max_deadlines > MAX_DEADLINES:
            return False
        if self.next_order == 0:
            return False
        for i in range(self.max_deadlines):
            rec = self.slots[i]
            if rec.occupied and (rec.generation == 0 or rec.order == 0):
                return False
        return True


class Scheduler:
    def __init__(self, cfg: dict | None = None, tick_mode: str = "fixed"):
        if tick_mode not in ("frozen", "fixed"):
            raise ValueError("tick_mode must be frozen or fixed")
        cfg = dict(cfg or {})
        c = {k: cfg.get(k, v) for k, v in _DEFAULTS.items()}
        if not (1 <= c["max_tasks"] <= MAX_TASKS):
            raise SrcError("InvalidConfig")
        if c["base_slice"] == 0 or c["starvation_threshold"] == 0:
            raise SrcError("InvalidConfig")
        if c["wakeup_credit"] > U64_MAX // VR_SCALE:
            raise SrcError("InvalidConfig")
        if not (1 <= c["max_deadlines"] <= MAX_DEADLINES):
            raise SrcError("InvalidConfig")
        if c["ns_per_tick"] == 0:
            raise SrcError("InvalidConfig")
        self._tick_mode = tick_mode
        self.config = c
        self.slots = [_Slot() for _ in range(MAX_TASKS)]
        self.current = None
        self.now_ticks = 0
        self.min_vruntime = 0
        self.next_order = 1
        self.mono = MonotonicClock()
        self.deadlines = DeadlineQueue(c["max_deadlines"])

    @staticmethod
    def _map(kind: str) -> str:
        return "ClockOverflow" if kind == "NonMonotonic" else kind

    @staticmethod
    def _order_can(s, count: int) -> bool:
        return count == 0 or s.next_order <= U64_MAX - count

    def _require_live(self, id_) -> int:
        if id_["slot"] >= MAX_TASKS:
            raise SrcError("StaleHandle")
        rec = self.slots[id_["slot"]]
        if not rec.occupied or rec.generation != id_["generation"]:
            raise SrcError("StaleHandle")
        return id_["slot"]

    def _refresh_min(self):
        have = False
        best = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.state in ("Runnable", "Running"):
                if not have or rec.vruntime < best:
                    have = True
                    best = rec.vruntime
        if have and best > self.min_vruntime:
            self.min_vruntime = best

    def _find_free(self):
        for i in range(self.config["max_tasks"]):
            if not self.slots[i].occupied:
                return i
        return None

    def _nice_weight(self, nice: int) -> int:
        if nice < NICE_MIN or nice > NICE_MAX:
            raise SrcError("InvalidNice")
        return WEIGHTS[nice + 20]

    def _waiting_count(self, key: int) -> int:
        count = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.state == "Blocked" and rec.wait_key == key:
                count += 1
        return count

    def _wake_candidate(self, key: int):
        found = False
        best = 0
        best_order = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.state == "Blocked" and rec.wait_key == key:
                if (not found) or rec.order < best_order or (rec.order == best_order and i < best):
                    found = True
                    best = i
                    best_order = rec.order
        return best if found else None

    def _find_owner(self, id_):
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.state == "Blocked" and rec.deadline is not None:
                held = rec.deadline
                if held["slot"] == id_["slot"] and held["generation"] == id_["generation"]:
                    return i
        return None

    def _require_cancellable(self, idx: int):
        did = self.slots[idx].deadline
        if did is not None and not self.deadlines.is_live(did):
            raise SrcError("StaleHandle")

    def _release(self, idx: int):
        did = self.slots[idx].deadline
        if did is not None:
            try:
                self.deadlines.cancel(did)
            except SrcError as exc:
                raise SrcError(self._map(exc.kind)) from None
            self.slots[idx].deadline = None

    def _due_wake_count(self, now_ns: int) -> int:
        count = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.state == "Blocked" and rec.deadline is not None:
                info = self.deadlines.deadline(rec.deadline)
                if info is not None and info["deadline_ns"] <= now_ns:
                    count += 1
        return count

    def _wake_slot(self, idx: int):
        rec = self.slots[idx]
        order = self.next_order
        self.next_order += 1
        credit = self.config["wakeup_credit"] * VR_SCALE
        floor = self.min_vruntime - credit if self.min_vruntime > credit else 0
        if rec.vruntime < floor:
            rec.vruntime = floor
        rec.state = "Runnable"
        rec.wait_key = None
        rec.wait_ticks = 0
        rec.slice_remaining = 0
        rec.order = order
        rec.deadline = None

    def _expire_due(self):
        now = self.mono.now_ns
        while True:
            expired = self.deadlines.pop_due(now)
            if expired is None:
                break
            idx = self._find_owner(expired["id"])
            if idx is not None:
                self.slots[idx].deadline = None
                self._wake_slot(idx)

    @staticmethod
    def _sat(a: int, b: int) -> int:
        return U64_MAX if a > U64_MAX - b else a + b

    @staticmethod
    def _weighted_delta(ticks: int, weight: int) -> int:
        q = ticks // weight
        r = ticks % weight
        if q > U64_MAX // VR_FACTOR:
            raise SrcError("AccountingOverflow")
        base = q * VR_FACTOR
        rem = (r * VR_FACTOR) // weight
        if base > U64_MAX - rem:
            raise SrcError("AccountingOverflow")
        return base + rem

    def _tick_span(self, delta: int) -> int:
        if self.config["ns_per_tick"] == 0:
            raise SrcError("InvalidConfig")
        if delta > U64_MAX // self.config["ns_per_tick"]:
            raise SrcError("ClockOverflow")
        return delta * self.config["ns_per_tick"]

    # --- read-only ---
    def now(self) -> int:
        return self.now_ticks

    def now_ns(self) -> int:
        return self.mono.now_ns

    def monotonic_ns(self) -> int:
        return self.mono.now_ns

    def min_vruntime(self) -> int:
        return self.min_vruntime

    def current_id(self):
        return None if self.current is None else dict(self.current)

    def deadline_count(self) -> int:
        return self.deadlines.len()

    def next_deadline_ns(self):
        return self.deadlines.next_deadline_ns()

    def peek_due_deadline(self):
        return self.deadlines.peek_due(self.mono.now_ns)

    def deadline(self, id_):
        return self.deadlines.deadline(id_)

    def task_deadline(self, id_):
        if self.task(id_) is None:
            return None
        did = self.slots[id_["slot"]].deadline
        return None if did is None else dict(did)

    def task(self, id_):
        if id_["slot"] >= MAX_TASKS:
            return None
        rec = self.slots[id_["slot"]]
        if not rec.occupied or rec.generation != id_["generation"]:
            return None
        return {"id": dict(id_), "state": rec.state, "nice": rec.nice,
                "weight": rec.weight, "vruntime": rec.vruntime,
                "executed_ticks": rec.executed_ticks, "wait_ticks": rec.wait_ticks,
                "slice_remaining": rec.slice_remaining}

    def task_state(self, id_):
        info = self.task(id_)
        return None if info is None else info["state"]

    def is_live(self, id_) -> bool:
        return self.task(id_) is not None

    def active_count(self) -> int:
        return sum(1 for i in range(self.config["max_tasks"]) if self.slots[i].occupied)

    def runnable_count(self) -> int:
        return sum(1 for i in range(self.config["max_tasks"])
                   if self.slots[i].occupied and self.slots[i].state == "Runnable")

    def blocked_count(self) -> int:
        return sum(1 for i in range(self.config["max_tasks"])
                   if self.slots[i].occupied and self.slots[i].state == "Blocked")

    def waiter_count(self, key: int) -> int:
        return self._waiting_count(key)

    def first_violation(self):
        occupied_count = 0
        running_count = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if not rec.occupied:
                continue
            occupied_count += 1
            if rec.generation == 0:
                return "GenerationZero"
            if rec.weight == 0 or rec.nice < NICE_MIN or rec.nice > NICE_MAX:
                return "InvalidSlotState"
            if rec.order == 0:
                return "OrderViolation"
            if rec.state == "Running":
                running_count += 1
                if rec.slice_remaining == 0 or rec.slice_remaining > self.config["base_slice"]:
                    return "SliceInvariant"
                if rec.wait_ticks != 0:
                    return "RunningWaitTicks"
            elif rec.state in ("Runnable", "Blocked"):
                if rec.slice_remaining != 0:
                    return "SliceInvariant"
            else:
                return "InvalidSlotState"
        if occupied_count > self.config["max_tasks"]:
            return "CapacityExceeded"
        if not self.deadlines.audit_ok():
            return "DeadlineInvariant"
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.deadline is not None:
                if rec.state != "Blocked" or not self.deadlines.is_live(rec.deadline):
                    return "DeadlineInvariant"
        if self.current is not None:
            if self.current["slot"] >= MAX_TASKS:
                return "CurrentMismatch"
            rec = self.slots[self.current["slot"]]
            if (not rec.occupied or rec.generation != self.current["generation"]
                    or rec.state != "Running"):
                return "CurrentMismatch"
            if running_count != 1:
                return "CurrentMismatch"
        elif running_count != 0:
            return "CurrentMismatch"
        return None

    def audit_ok(self) -> bool:
        return self.first_violation() is None

    # --- mutating API ---
    def schedule_deadline(self, deadline_ns: int, tag: int) -> dict:
        try:
            return self.deadlines.schedule(deadline_ns, tag)
        except SrcError as exc:
            raise SrcError(self._map(exc.kind)) from None

    def schedule_after(self, delay_ns: int, tag: int) -> dict:
        try:
            deadline_ns = self.mono.deadline_after(delay_ns)
        except SrcError:
            raise SrcError("DeadlineOverflow") from None
        try:
            return self.deadlines.schedule(deadline_ns, tag)
        except SrcError as exc:
            raise SrcError(self._map(exc.kind)) from None

    def cancel_deadline(self, id_) -> None:
        try:
            self.deadlines.cancel(id_)
        except SrcError as exc:
            raise SrcError(self._map(exc.kind)) from None
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.deadline is not None:
                held = rec.deadline
                if held["slot"] == id_["slot"] and held["generation"] == id_["generation"]:
                    rec.deadline = None

    def expire_next_deadline(self):
        now = self.mono.now_ns
        due = self.deadlines.peek_due(now)
        if due is None:
            return None
        owner = self._find_owner(due["id"])
        if owner is not None and not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        expired = self.deadlines.pop_due(now)
        if expired is None:
            return None
        owner = self._find_owner(expired["id"])
        if owner is not None:
            self.slots[owner].deadline = None
            self._wake_slot(owner)
        return expired

    def spawn(self, nice: int) -> dict:
        weight = self._nice_weight(nice)
        idx = self._find_free()
        if idx is None:
            raise SrcError("CapacityExhausted")
        rec = self.slots[idx]
        if rec.generation == U64_MAX:
            raise SrcError("CounterOverflow")
        if not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        order = self.next_order
        self.next_order += 1
        rec.generation += 1
        rec.occupied = True
        rec.state = "Runnable"
        rec.wait_key = None
        rec.nice = nice
        rec.weight = weight
        rec.vruntime = self.min_vruntime
        rec.executed_ticks = 0
        rec.wait_ticks = 0
        rec.slice_remaining = 0
        rec.order = order
        rec.deadline = None
        return _h(idx, rec.generation)

    def pick_next(self):
        if self.current is not None:
            raise SrcError("Busy")
        have_any = False
        best_any = 0
        any_vr = 0
        any_order = 0
        have_starved = False
        best_starved = 0
        starved_wait = 0
        starved_vr = 0
        starved_order = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if not rec.occupied or rec.state != "Runnable":
                continue
            better_any = False
            if not have_any:
                better_any = True
            elif rec.vruntime < any_vr:
                better_any = True
            elif rec.vruntime == any_vr:
                if rec.order < any_order or (rec.order == any_order and i < best_any):
                    better_any = True
            if better_any:
                have_any = True
                best_any = i
                any_vr = rec.vruntime
                any_order = rec.order
            if rec.wait_ticks >= self.config["starvation_threshold"]:
                better_starved = False
                if not have_starved:
                    better_starved = True
                elif rec.wait_ticks > starved_wait:
                    better_starved = True
                elif rec.wait_ticks == starved_wait:
                    if rec.vruntime < starved_vr:
                        better_starved = True
                    elif rec.vruntime == starved_vr:
                        if (rec.order < starved_order
                                or (rec.order == starved_order and i < best_starved)):
                            better_starved = True
                if better_starved:
                    have_starved = True
                    best_starved = i
                    starved_wait = rec.wait_ticks
                    starved_vr = rec.vruntime
                    starved_order = rec.order
        chosen = best_starved if have_starved else (best_any if have_any else None)
        if chosen is None:
            return None
        rec = self.slots[chosen]
        id_ = _h(chosen, rec.generation)
        rec.state = "Running"
        rec.slice_remaining = self.config["base_slice"]
        rec.wait_ticks = 0
        self.current = id_
        return dict(id_)

    def tick(self, delta: int):
        if delta > U64_MAX - self.now_ticks:
            raise SrcError("ClockOverflow")
        delta_ns = self._tick_span(delta)
        now_ns = self.mono.now_ns
        if delta_ns > U64_MAX - now_ns:
            raise SrcError("ClockOverflow")
        next_ns = now_ns + delta_ns
        if self._tick_mode == "fixed":
            due = self._due_wake_count(next_ns)
        else:
            due = self.deadlines.due_count(next_ns)
        if not self._order_can(self, due):
            raise SrcError("CounterOverflow")
        if self.current is not None:
            idx = self._require_live(self.current)
            rec = self.slots[idx]
            delta_vr = self._weighted_delta(delta, rec.weight)
            if rec.vruntime > U64_MAX - delta_vr:
                raise SrcError("AccountingOverflow")
            if rec.executed_ticks > U64_MAX - delta:
                raise SrcError("AccountingOverflow")
            preempt = delta >= rec.slice_remaining
            id_ = _h(idx, rec.generation)
            self.now_ticks += delta
            rec.vruntime += delta_vr
            rec.executed_ticks += delta
            for i in range(self.config["max_tasks"]):
                other = self.slots[i]
                if i != idx and other.occupied and other.state == "Runnable":
                    other.wait_ticks = self._sat(other.wait_ticks, delta)
            if preempt:
                rec.slice_remaining = 0
                rec.state = "Runnable"
                rec.wait_ticks = 0
                self.current = None
                self._refresh_min()
                result = {"kind": "SliceExpired", "id": id_}
            else:
                rec.slice_remaining -= delta
                self._refresh_min()
                result = {"kind": "Charged", "id": id_}
        else:
            self.now_ticks += delta
            for i in range(self.config["max_tasks"]):
                other = self.slots[i]
                if other.occupied and other.state == "Runnable":
                    other.wait_ticks = self._sat(other.wait_ticks, delta)
            result = {"kind": "Idle"}
        if delta_ns > U64_MAX - self.mono.now_ns:
            raise SrcError("ClockOverflow")
        self.mono.now_ns += delta_ns
        self._expire_due()
        return result

    def yield_current(self) -> dict:
        if self.current is None:
            raise SrcError("NoRunningTask")
        idx = self._require_live(self.current)
        if not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        rec = self.slots[idx]
        rec.state = "Runnable"
        rec.wait_ticks = 0
        rec.slice_remaining = 0
        rec.order = self.next_order
        self.next_order += 1
        rec.deadline = None
        self.current = None
        return _h(idx, rec.generation)

    def block_current(self, wait_key: int) -> dict:
        if self.current is None:
            raise SrcError("NoRunningTask")
        idx = self._require_live(self.current)
        if not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        rec = self.slots[idx]
        rec.state = "Blocked"
        rec.wait_key = wait_key
        rec.wait_ticks = 0
        rec.slice_remaining = 0
        rec.order = self.next_order
        self.next_order += 1
        rec.deadline = None
        self.current = None
        self._refresh_min()
        return _h(idx, rec.generation)

    def block_current_until(self, wait_key: int, deadline_ns: int) -> dict:
        if self.current is None:
            raise SrcError("NoRunningTask")
        idx = self._require_live(self.current)
        if not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        try:
            did = self.deadlines.schedule(deadline_ns, wait_key)
        except SrcError as exc:
            raise SrcError(self._map(exc.kind)) from None
        rec = self.slots[idx]
        rec.state = "Blocked"
        rec.wait_key = wait_key
        rec.wait_ticks = 0
        rec.slice_remaining = 0
        rec.order = self.next_order
        self.next_order += 1
        rec.deadline = did
        self.current = None
        self._refresh_min()
        return _h(idx, rec.generation)

    def block_current_for(self, wait_key: int, delay_ns: int) -> dict:
        try:
            deadline_ns = self.mono.deadline_after(delay_ns)
        except SrcError:
            raise SrcError("DeadlineOverflow") from None
        return self.block_current_until(wait_key, deadline_ns)

    def wake_one(self, wait_key: int):
        idx = self._wake_candidate(wait_key)
        if idx is None:
            return None
        if not self._order_can(self, 1):
            raise SrcError("CounterOverflow")
        self._require_cancellable(idx)
        self._release(idx)
        self._wake_slot(idx)
        return _h(idx, self.slots[idx].generation)

    def wake_all(self, wait_key: int) -> int:
        count = self._waiting_count(wait_key)
        if count == 0:
            return 0
        if not self._order_can(self, count):
            raise SrcError("CounterOverflow")
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if rec.occupied and rec.state == "Blocked" and rec.wait_key == wait_key:
                self._require_cancellable(i)
        woken = 0
        while woken < count:
            idx = self._wake_candidate(wait_key)
            if idx is None:
                break
            self._release(idx)
            self._wake_slot(idx)
            woken += 1
        return woken

    def cancel(self, id_) -> None:
        idx = self._require_live(id_)
        self._require_cancellable(idx)
        self._release(idx)
        if self.current is not None:
            cur = self.current
            if cur["slot"] == id_["slot"] and cur["generation"] == id_["generation"]:
                self.current = None
        rec = self.slots[idx]
        rec.occupied = False
        rec.state = "Runnable"
        rec.slice_remaining = 0
        rec.deadline = None
        self._refresh_min()

    def exit_current(self) -> dict:
        if self.current is None:
            raise SrcError("NoRunningTask")
        cur = self.current
        idx = self._require_live(cur)
        self._require_cancellable(idx)
        self._release(idx)
        rec = self.slots[idx]
        rec.occupied = False
        rec.state = "Runnable"
        rec.slice_remaining = 0
        rec.deadline = None
        self.current = None
        self._refresh_min()
        return dict(cur)


def snapshot(m) -> dict:
    return {
        "config": dict(m.config),
        "now_ticks": m.now_ticks,
        "now_ns": m.mono.now_ns,
        "min_vruntime": m.min_vruntime,
        "next_order": m.next_order,
        "current": None if m.current is None else dict(m.current),
        "slots": [
            None if not rec.occupied else {
                "generation": rec.generation,
                "state": rec.state,
                "wait_key": rec.wait_key,
                "nice": rec.nice,
                "weight": rec.weight,
                "vruntime": rec.vruntime,
                "executed_ticks": rec.executed_ticks,
                "wait_ticks": rec.wait_ticks,
                "slice_remaining": rec.slice_remaining,
                "order": rec.order,
                "deadline": None if rec.deadline is None else dict(rec.deadline),
            }
            for rec in m.slots
        ],
        "queue_max": m.deadlines.max_deadlines,
        "queue_next_order": m.deadlines.next_order,
        "queue_slots": [
            None if not rec.occupied else {
                "generation": rec.generation,
                "deadline_ns": rec.deadline_ns,
                "tag": rec.tag,
                "order": rec.order,
            }
            for rec in m.deadlines.slots
        ],
    }
