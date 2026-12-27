"""Independent transactional reference model for the scheduler clock/deadline contract.

Written from the documented public contract and FIFO allocation invariant, not as a copy of
any staged Blood implementation. Mutating operations run against a clone and commit only on
success, so contract-level atomicity is intrinsic to this model. Host Python only; no Blood
compiler or runtime is involved.
"""
from __future__ import annotations

import copy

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
    "max_tasks": 16,
    "base_slice": 4,
    "wakeup_credit": 2,
    "starvation_threshold": 16,
    "max_deadlines": 16,
    "ns_per_tick": 1,
}


class RefError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _h(slot: int, generation: int) -> dict:
    return {"slot": slot, "generation": generation}


def _same_id(a, b) -> bool:
    return a is not None and b is not None and a["slot"] == b["slot"] and a["generation"] == b["generation"]


def _map_clock(kind: str) -> str:
    return "ClockOverflow" if kind == "NonMonotonic" else kind


def snapshot(m) -> dict:
    return {
        "config": dict(m.config),
        "now_ticks": m.now_ticks,
        "now_ns": m.mono_ns,
        "min_vruntime": m.min_vruntime,
        "next_order": m.next_order,
        "current": None if m.current is None else dict(m.current),
        "slots": [
            None if not rec["occupied"] else {
                "generation": rec["generation"],
                "state": rec["state"],
                "wait_key": rec["wait_key"],
                "nice": rec["nice"],
                "weight": rec["weight"],
                "vruntime": rec["vruntime"],
                "executed_ticks": rec["executed_ticks"],
                "wait_ticks": rec["wait_ticks"],
                "slice_remaining": rec["slice_remaining"],
                "order": rec["order"],
                "deadline": None if rec["deadline"] is None else dict(rec["deadline"]),
            }
            for rec in m.slots
        ],
        "queue_max": m.queue_max,
        "queue_next_order": m.q_next_order,
        "queue_slots": [
            None if not rec["occupied"] else {
                "generation": rec["generation"],
                "deadline_ns": rec["deadline_ns"],
                "tag": rec["tag"],
                "order": rec["order"],
            }
            for rec in m.qslots
        ],
    }


class Scheduler:
    def __init__(self, cfg: dict | None = None):
        cfg = dict(cfg or {})
        config = {k: cfg.get(k, v) for k, v in _DEFAULTS.items()}
        if not (1 <= config["max_tasks"] <= MAX_TASKS):
            raise RefError("InvalidConfig")
        if config["base_slice"] == 0 or config["starvation_threshold"] == 0:
            raise RefError("InvalidConfig")
        if config["wakeup_credit"] > U64_MAX // VR_SCALE:
            raise RefError("InvalidConfig")
        if not (1 <= config["max_deadlines"] <= MAX_DEADLINES):
            raise RefError("InvalidConfig")
        if config["ns_per_tick"] == 0:
            raise RefError("InvalidConfig")
        self.config = config
        self.slots = [self._empty_task() for _ in range(MAX_TASKS)]
        self.current = None
        self.now_ticks = 0
        self.min_vruntime = 0
        self.next_order = 1
        self.mono_ns = 0
        self.queue_max = config["max_deadlines"]
        self.qslots = [self._empty_queue_slot() for _ in range(MAX_DEADLINES)]
        self.q_next_order = 1

    @staticmethod
    def _empty_task() -> dict:
        return {
            "occupied": False, "generation": 0, "state": "Runnable", "wait_key": None,
            "nice": 0, "weight": 1024, "vruntime": 0, "executed_ticks": 0,
            "wait_ticks": 0, "slice_remaining": 0, "order": 0, "deadline": None,
        }

    @staticmethod
    def _empty_queue_slot() -> dict:
        return {"occupied": False, "generation": 0, "deadline_ns": 0, "tag": 0, "order": 0}

    # --- transaction wrapper for mutating methods ---
    def _apply(self, fn, *args):
        work = copy.deepcopy(self)
        result = fn(work, *args)
        self.__dict__.clear()
        self.__dict__.update(work.__dict__)
        return result

    # --- read-only API ---
    def now(self) -> int:
        return self.now_ticks

    def now_ns(self) -> int:
        return self.mono_ns

    def monotonic_ns(self) -> int:
        return self.mono_ns

    def min_vruntime(self) -> int:
        return self.min_vruntime

    def current_id(self):
        return None if self.current is None else dict(self.current)

    def deadline_count(self) -> int:
        return sum(1 for i in range(self.queue_max) if self.qslots[i]["occupied"])

    def next_deadline_ns(self):
        best = None
        for i in range(self.queue_max):
            rec = self.qslots[i]
            if not rec["occupied"]:
                continue
            key = (rec["deadline_ns"], rec["order"], i)
            if best is None or key < best[0]:
                best = (key, rec["deadline_ns"])
        return None if best is None else best[1]

    def peek_due_deadline(self):
        due = self._earliest_due(self.mono_ns)
        if due is None:
            return None
        idx, rec = due
        return {"id": _h(idx, rec["generation"]), "deadline_ns": rec["deadline_ns"],
                "tag": rec["tag"], "order": rec["order"]}

    def _q_live(self, id_):
        slot = id_.get("slot")
        if not isinstance(slot, int) or slot < 0 or slot >= self.queue_max or slot >= MAX_DEADLINES:
            return None
        rec = self.qslots[slot]
        if not rec["occupied"] or rec["generation"] != id_.get("generation"):
            return None
        return rec

    def deadline(self, id_):
        rec = self._q_live(id_)
        if rec is None:
            return None
        return {"id": dict(id_), "deadline_ns": rec["deadline_ns"],
                "tag": rec["tag"], "order": rec["order"]}

    def task(self, id_):
        if id_["slot"] >= MAX_TASKS:
            return None
        rec = self.slots[id_["slot"]]
        if not rec["occupied"] or rec["generation"] != id_["generation"]:
            return None
        return {
            "id": dict(id_), "state": rec["state"], "nice": rec["nice"],
            "weight": rec["weight"], "vruntime": rec["vruntime"],
            "executed_ticks": rec["executed_ticks"], "wait_ticks": rec["wait_ticks"],
            "slice_remaining": rec["slice_remaining"],
        }

    def task_state(self, id_):
        info = self.task(id_)
        return None if info is None else info["state"]

    def is_live(self, id_) -> bool:
        return self.task(id_) is not None

    def task_deadline(self, id_):
        if self.task(id_) is None:
            return None
        did = self.slots[id_["slot"]]["deadline"]
        return None if did is None else dict(did)

    def active_count(self) -> int:
        return sum(1 for i in range(self.config["max_tasks"]) if self.slots[i]["occupied"])

    def runnable_count(self) -> int:
        return sum(1 for i in range(self.config["max_tasks"])
                   if self.slots[i]["occupied"] and self.slots[i]["state"] == "Runnable")

    def blocked_count(self) -> int:
        return sum(1 for i in range(self.config["max_tasks"])
                   if self.slots[i]["occupied"] and self.slots[i]["state"] == "Blocked")

    def waiter_count(self, wait_key: int) -> int:
        return sum(1 for i in range(self.config["max_tasks"])
                   if self.slots[i]["occupied"] and self.slots[i]["state"] == "Blocked"
                   and self.slots[i]["wait_key"] == wait_key)

    def audit_ok(self) -> bool:
        return self.first_violation() is None

    def first_violation(self):
        if self.queue_max == 0 or self.queue_max > MAX_DEADLINES:
            return "DeadlineInvariant"
        if self.q_next_order == 0:
            return "DeadlineInvariant"
        for i in range(self.queue_max):
            rec = self.qslots[i]
            if rec["occupied"] and (rec["generation"] == 0 or rec["order"] == 0):
                return "DeadlineInvariant"
        occupied = 0
        running = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if not rec["occupied"]:
                continue
            occupied += 1
            if rec["generation"] == 0:
                return "GenerationZero"
            if rec["weight"] == 0 or rec["nice"] < NICE_MIN or rec["nice"] > NICE_MAX:
                return "InvalidSlotState"
            if rec["order"] == 0:
                return "OrderViolation"
            if rec["state"] == "Running":
                running += 1
                if rec["slice_remaining"] == 0 or rec["slice_remaining"] > self.config["base_slice"]:
                    return "SliceInvariant"
                if rec["wait_ticks"] != 0:
                    return "RunningWaitTicks"
            elif rec["state"] in ("Runnable", "Blocked"):
                if rec["slice_remaining"] != 0:
                    return "SliceInvariant"
            else:
                return "InvalidSlotState"
            if rec["deadline"] is not None:
                if rec["state"] != "Blocked" or self._q_live(rec["deadline"]) is None:
                    return "DeadlineInvariant"
        if occupied > self.config["max_tasks"]:
            return "CapacityExceeded"
        if self.current is not None:
            if self.current["slot"] >= MAX_TASKS:
                return "CurrentMismatch"
            rec = self.slots[self.current["slot"]]
            if (not rec["occupied"] or rec["generation"] != self.current["generation"]
                    or rec["state"] != "Running"):
                return "CurrentMismatch"
            if running != 1:
                return "CurrentMismatch"
        elif running != 0:
            return "CurrentMismatch"
        return None

    # --- queue helpers ---
    def _earliest_due(self, now_ns: int):
        best = None
        for i in range(self.queue_max):
            rec = self.qslots[i]
            if not rec["occupied"] or rec["deadline_ns"] > now_ns:
                continue
            key = (rec["deadline_ns"], rec["order"], i)
            if best is None or key < best[0]:
                best = (key, i, rec)
        if best is None:
            return None
        return best[1], best[2]

    def _q_schedule(self, deadline_ns: int, tag: int):
        idx = None
        for i in range(self.queue_max):
            if not self.qslots[i]["occupied"]:
                idx = i
                break
        if idx is None:
            raise RefError("CapacityExhausted")
        rec = self.qslots[idx]
        if rec["generation"] == U64_MAX or self.q_next_order > U64_MAX - 1:
            raise RefError("CounterOverflow")
        rec["generation"] += 1
        rec["occupied"] = True
        rec["deadline_ns"] = deadline_ns
        rec["tag"] = tag
        rec["order"] = self.q_next_order
        self.q_next_order += 1
        return _h(idx, rec["generation"])

    def _q_cancel(self, id_):
        rec = self._q_live(id_)
        if rec is None:
            raise RefError("StaleHandle")
        rec["occupied"] = False

    def _q_pop_due(self, now_ns: int):
        due = self._earliest_due(now_ns)
        if due is None:
            return None
        idx, rec = due
        rec["occupied"] = False
        return {"id": _h(idx, rec["generation"]), "deadline_ns": rec["deadline_ns"],
                "tag": rec["tag"]}

    # --- scheduler helpers ---
    def _order_can(self, count: int) -> bool:
        return count == 0 or self.next_order <= U64_MAX - count

    def _live_slot(self, id_) -> int:
        slot = id_["slot"]
        if slot >= MAX_TASKS:
            raise RefError("StaleHandle")
        rec = self.slots[slot]
        if not rec["occupied"] or rec["generation"] != id_["generation"]:
            raise RefError("StaleHandle")
        return slot

    def _weight(self, nice: int) -> int:
        if nice < NICE_MIN or nice > NICE_MAX:
            raise RefError("InvalidNice")
        return WEIGHTS[nice + 20]

    def _find_free_task(self):
        for i in range(self.config["max_tasks"]):
            if not self.slots[i]["occupied"]:
                return i
        return None

    def _refresh_min(self):
        active = [self.slots[i]["vruntime"] for i in range(self.config["max_tasks"])
                  if self.slots[i]["occupied"] and self.slots[i]["state"] in ("Runnable", "Running")]
        if active:
            self.min_vruntime = max(self.min_vruntime, min(active))

    def _owner(self, id_):
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if (rec["occupied"] and rec["state"] == "Blocked"
                    and _same_id(rec["deadline"], id_)):
                return i
        return None

    def _wake_slot(self, idx: int):
        rec = self.slots[idx]
        rec["order"] = self.next_order
        self.next_order += 1
        floor = max(0, self.min_vruntime - self.config["wakeup_credit"] * VR_SCALE)
        rec["vruntime"] = max(rec["vruntime"], floor)
        rec["state"] = "Runnable"
        rec["wait_key"] = None
        rec["wait_ticks"] = 0
        rec["slice_remaining"] = 0
        rec["deadline"] = None

    def _require_cancellable(self, idx: int):
        did = self.slots[idx]["deadline"]
        if did is not None and self._q_live(did) is None:
            raise RefError("StaleHandle")

    def _release_deadline(self, idx: int):
        did = self.slots[idx]["deadline"]
        if did is None:
            return
        try:
            self._q_cancel(did)
        except RefError as exc:
            raise RefError(_map_clock(exc.kind)) from None
        self.slots[idx]["deadline"] = None

    def _due_wakes(self, now_ns: int) -> int:
        count = 0
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if not rec["occupied"] or rec["state"] != "Blocked" or rec["deadline"] is None:
                continue
            live = self._q_live(rec["deadline"])
            if live is not None and live["deadline_ns"] <= now_ns:
                count += 1
        return count

    def _all_due_count(self, now_ns: int) -> int:
        return sum(1 for i in range(self.queue_max)
                   if self.qslots[i]["occupied"] and self.qslots[i]["deadline_ns"] <= now_ns)

    @staticmethod
    def _weighted_delta(ticks: int, weight: int) -> int:
        q, r = divmod(ticks, weight)
        if q > U64_MAX // VR_FACTOR:
            raise RefError("AccountingOverflow")
        base = q * VR_FACTOR
        rem = (r * VR_FACTOR) // weight
        if base > U64_MAX - rem:
            raise RefError("AccountingOverflow")
        return base + rem

    @staticmethod
    def _sat(a: int, b: int) -> int:
        return U64_MAX if a > U64_MAX - b else a + b

    # --- mutating API ---
    def schedule_deadline(self, deadline_ns: int, tag: int):
        return self._apply(lambda m: m._q_schedule(deadline_ns, tag))

    def schedule_after(self, delay_ns: int, tag: int):
        def run(m):
            if delay_ns > U64_MAX - m.mono_ns:
                raise RefError("DeadlineOverflow")
            try:
                return m._q_schedule(m.mono_ns + delay_ns, tag)
            except RefError as exc:
                raise RefError(_map_clock(exc.kind)) from None
        return self._apply(run)

    def cancel_deadline(self, id_):
        def run(m):
            try:
                m._q_cancel(id_)
            except RefError as exc:
                raise RefError(_map_clock(exc.kind)) from None
            for i in range(m.config["max_tasks"]):
                rec = m.slots[i]
                if rec["occupied"] and _same_id(rec["deadline"], id_):
                    rec["deadline"] = None
        return self._apply(run)

    def spawn(self, nice: int):
        def run(m):
            weight = m._weight(nice)
            idx = m._find_free_task()
            if idx is None:
                raise RefError("CapacityExhausted")
            rec = m.slots[idx]
            if rec["generation"] == U64_MAX or not m._order_can(1):
                raise RefError("CounterOverflow")
            rec["generation"] += 1
            rec["occupied"] = True
            rec["state"] = "Runnable"
            rec["wait_key"] = None
            rec["nice"] = nice
            rec["weight"] = weight
            rec["vruntime"] = m.min_vruntime
            rec["executed_ticks"] = 0
            rec["wait_ticks"] = 0
            rec["slice_remaining"] = 0
            rec["order"] = m.next_order
            rec["deadline"] = None
            m.next_order += 1
            return _h(idx, rec["generation"])
        return self._apply(run)

    def pick_next(self):
        def run(m):
            if m.current is not None:
                raise RefError("Busy")
            best = None
            best_idx = None
            for i in range(m.config["max_tasks"]):
                rec = m.slots[i]
                if not rec["occupied"] or rec["state"] != "Runnable":
                    continue
                starved = rec["wait_ticks"] >= m.config["starvation_threshold"]
                key = (0 if starved else 1,
                       -rec["wait_ticks"] if starved else 0,
                       rec["vruntime"], rec["order"], i)
                if best is None or key < best:
                    best = key
                    best_idx = i
            if best_idx is None:
                return None
            rec = m.slots[best_idx]
            rec["state"] = "Running"
            rec["slice_remaining"] = m.config["base_slice"]
            rec["wait_ticks"] = 0
            id_ = _h(best_idx, rec["generation"])
            m.current = id_
            return dict(id_)
        return self._apply(run)

    def tick(self, delta: int):
        def run(m):
            if delta > U64_MAX - m.now_ticks:
                raise RefError("ClockOverflow")
            nspt = m.config["ns_per_tick"]
            if nspt == 0:
                raise RefError("InvalidConfig")
            if delta > U64_MAX // nspt:
                raise RefError("ClockOverflow")
            delta_ns = delta * nspt
            if delta_ns > U64_MAX - m.mono_ns:
                raise RefError("ClockOverflow")
            next_ns = m.mono_ns + delta_ns
            if not m._order_can(m._due_wakes(next_ns)):
                raise RefError("CounterOverflow")
            if m.current is not None:
                idx = m._live_slot(m.current)
                rec = m.slots[idx]
                delta_vr = m._weighted_delta(delta, rec["weight"])
                if rec["vruntime"] > U64_MAX - delta_vr:
                    raise RefError("AccountingOverflow")
                if rec["executed_ticks"] > U64_MAX - delta:
                    raise RefError("AccountingOverflow")
                preempt = delta >= rec["slice_remaining"]
                id_ = _h(idx, rec["generation"])
                m.now_ticks += delta
                rec["vruntime"] += delta_vr
                rec["executed_ticks"] += delta
                for i in range(m.config["max_tasks"]):
                    other = m.slots[i]
                    if i != idx and other["occupied"] and other["state"] == "Runnable":
                        other["wait_ticks"] = m._sat(other["wait_ticks"], delta)
                if preempt:
                    rec["slice_remaining"] = 0
                    rec["state"] = "Runnable"
                    rec["wait_ticks"] = 0
                    m.current = None
                    m._refresh_min()
                    result = {"kind": "SliceExpired", "id": id_}
                else:
                    rec["slice_remaining"] -= delta
                    m._refresh_min()
                    result = {"kind": "Charged", "id": id_}
            else:
                m.now_ticks += delta
                for i in range(m.config["max_tasks"]):
                    other = m.slots[i]
                    if other["occupied"] and other["state"] == "Runnable":
                        other["wait_ticks"] = m._sat(other["wait_ticks"], delta)
                result = {"kind": "Idle"}
            m.mono_ns = next_ns
            while True:
                expired = m._q_pop_due(m.mono_ns)
                if expired is None:
                    break
                owner = m._owner(expired["id"])
                if owner is not None:
                    m.slots[owner]["deadline"] = None
                    m._wake_slot(owner)
            return result
        return self._apply(run)

    def yield_current(self):
        def run(m):
            if m.current is None:
                raise RefError("NoRunningTask")
            idx = m._live_slot(m.current)
            if not m._order_can(1):
                raise RefError("CounterOverflow")
            rec = m.slots[idx]
            rec["state"] = "Runnable"
            rec["wait_ticks"] = 0
            rec["slice_remaining"] = 0
            rec["order"] = m.next_order
            m.next_order += 1
            rec["deadline"] = None
            m.current = None
            return _h(idx, rec["generation"])
        return self._apply(run)

    def block_current(self, wait_key: int):
        def run(m):
            if m.current is None:
                raise RefError("NoRunningTask")
            idx = m._live_slot(m.current)
            if not m._order_can(1):
                raise RefError("CounterOverflow")
            rec = m.slots[idx]
            rec["state"] = "Blocked"
            rec["wait_key"] = wait_key
            rec["wait_ticks"] = 0
            rec["slice_remaining"] = 0
            rec["order"] = m.next_order
            m.next_order += 1
            rec["deadline"] = None
            m.current = None
            m._refresh_min()
            return _h(idx, rec["generation"])
        return self._apply(run)

    def _block_until(self, wait_key: int, deadline_ns: int):
        if self.current is None:
            raise RefError("NoRunningTask")
        idx = self._live_slot(self.current)
        if not self._order_can(1):
            raise RefError("CounterOverflow")
        try:
            did = self._q_schedule(deadline_ns, wait_key)
        except RefError as exc:
            raise RefError(_map_clock(exc.kind)) from None
        rec = self.slots[idx]
        rec["state"] = "Blocked"
        rec["wait_key"] = wait_key
        rec["wait_ticks"] = 0
        rec["slice_remaining"] = 0
        rec["order"] = self.next_order
        self.next_order += 1
        rec["deadline"] = did
        self.current = None
        self._refresh_min()
        return _h(idx, rec["generation"])

    def block_current_until(self, wait_key: int, deadline_ns: int):
        return self._apply(lambda m: m._block_until(wait_key, deadline_ns))

    def block_current_for(self, wait_key: int, delay_ns: int):
        def run(m):
            if delay_ns > U64_MAX - m.mono_ns:
                raise RefError("DeadlineOverflow")
            return m._block_until(wait_key, m.mono_ns + delay_ns)
        return self._apply(run)

    def wake_one(self, wait_key: int):
        def run(m):
            candidates = [(m.slots[i]["order"], i) for i in range(m.config["max_tasks"])
                          if m.slots[i]["occupied"] and m.slots[i]["state"] == "Blocked"
                          and m.slots[i]["wait_key"] == wait_key]
            if not candidates:
                return None
            idx = min(candidates)[1]
            if not m._order_can(1):
                raise RefError("CounterOverflow")
            m._require_cancellable(idx)
            m._release_deadline(idx)
            m._wake_slot(idx)
            return _h(idx, m.slots[idx]["generation"])
        return self._apply(run)

    def wake_all(self, wait_key: int):
        def run(m):
            candidates = [(m.slots[i]["order"], i) for i in range(m.config["max_tasks"])
                          if m.slots[i]["occupied"] and m.slots[i]["state"] == "Blocked"
                          and m.slots[i]["wait_key"] == wait_key]
            if not candidates:
                return 0
            if not m._order_can(len(candidates)):
                raise RefError("CounterOverflow")
            candidates.sort()
            for _, idx in candidates:
                m._require_cancellable(idx)
            for _, idx in candidates:
                m._release_deadline(idx)
                m._wake_slot(idx)
            return len(candidates)
        return self._apply(run)

    def cancel(self, id_):
        def run(m):
            idx = m._live_slot(id_)
            m._require_cancellable(idx)
            m._release_deadline(idx)
            if m.current is not None and _same_id(m.current, id_):
                m.current = None
            rec = m.slots[idx]
            rec["occupied"] = False
            rec["state"] = "Runnable"
            rec["slice_remaining"] = 0
            rec["deadline"] = None
            m._refresh_min()
        return self._apply(run)

    def exit_current(self):
        def run(m):
            if m.current is None:
                raise RefError("NoRunningTask")
            idx = m._live_slot(m.current)
            m._require_cancellable(idx)
            m._release_deadline(idx)
            handle = dict(m.current)
            rec = m.slots[idx]
            rec["occupied"] = False
            rec["state"] = "Runnable"
            rec["slice_remaining"] = 0
            rec["deadline"] = None
            m.current = None
            m._refresh_min()
            return handle
        return self._apply(run)

    def expire_next_deadline(self):
        def run(m):
            now = m.mono_ns
            due = m._earliest_due(now)
            if due is None:
                return None
            idx, rec = due
            due_id = _h(idx, rec["generation"])
            owner = m._owner(due_id)
            if owner is not None and not m._order_can(1):
                raise RefError("CounterOverflow")
            expired = m._q_pop_due(now)
            if expired is None:
                return None
            owner = m._owner(expired["id"])
            if owner is not None:
                m.slots[owner]["deadline"] = None
                m._wake_slot(owner)
            return expired
        return self._apply(run)
