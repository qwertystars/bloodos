#!/usr/bin/env python3
"""Deterministic reference model for the guest scheduler + IPC scenario.

The model is a small independent Python semantics oracle for the operations the
guest performs.  It loads the actual published `scheduler.blood` and `ipc.blood`
sources (read-only) to extract bounds/constants and checks semantic source
anchors, and loads the actual guest `main.blood` to extract the guest configs.
It is not a Blood compiler/interpreter; it exists so event ordering, wakeup,
revocation and teardown can be verified without compiling or booting.
"""
import re
from pathlib import Path

U64_MAX = (1 << 64) - 1


class SourceError(ValueError):
    pass


class ModelError(Exception):
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class GuestAssertionError(Exception):
    def __init__(self, code):
        super().__init__(f"guest assertion {code}")
        self.code = code


def parse_scheduler_source(path: Path):
    text = path.read_text()
    def const(name):
        m = re.search(rf"pub const {name}: u64 = (\d+)u64;", text)
        if not m:
            raise SourceError(f"scheduler constant missing: {name}")
        return int(m.group(1))
    weights_m = re.search(r"NICE_WEIGHTS: \[u64; 40\] = \[(.*?)\];", text, re.S)
    if not weights_m:
        raise SourceError("scheduler NICE_WEIGHTS missing")
    weights = [int(x) for x in re.findall(r"(\d+)u64", weights_m.group(1))]
    if len(weights) != 40:
        raise SourceError("scheduler NICE_WEIGHTS length mismatch")
    anchors = [
        "pub fn Scheduler.pick_next(mut s: Scheduler)",
        "let preempt = delta >= rec.slice_remaining",
        "pub fn Scheduler.block_current(",
        "rec.wait_ticks >= s.config.starvation_threshold",
        "let credit_vr = s.config.wakeup_credit * VR_SCALE",
        "s.min_vruntime - credit_vr",
        "fail SchedulerError.StaleHandle",
        "pub fn Scheduler.cancel(mut s: Scheduler, id: TaskId)",
        "pub fn Scheduler.exit_current(mut s: Scheduler) -> TaskId",
    ]
    for anchor in anchors:
        if anchor not in text:
            raise SourceError(f"scheduler semantic anchor missing: {anchor}")
    return {
        "MAX_TASKS": const("MAX_TASKS"),
        "NICE0_WEIGHT": const("NICE0_WEIGHT"),
        "VR_SCALE": const("VR_SCALE"),
        "NICE_WEIGHTS": weights,
        "text": text,
    }


def parse_ipc_source(path: Path):
    text = path.read_text()
    def const(name):
        m = re.search(rf"pub const {name}: u64 = (\d+)u64;", text)
        if not m:
            raise SourceError(f"ipc constant missing: {name}")
        return int(m.group(1))
    anchors = [
        "pub fn Realm.revoke(mut r: Realm, actor: TaskId, handle: HandleId) -> u64",
        "r.handles[i].state = HandleState.Revoked",
        "cancel_dead_waits(mut r)",
        "pub fn Realm.send(",
        "pub fn Realm.receive(",
        "pub fn Realm.wait(",
        "pub fn Realm.cancel_wait(",
        "pub fn Realm.close_endpoint(",
        "r.fail_close_once = Option.None",
        "fail Failure.TeardownIncomplete",
    ]
    for anchor in anchors:
        if anchor not in text:
            raise SourceError(f"ipc semantic anchor missing: {anchor}")
    return {
        "MAX_ENDPOINTS": const("MAX_ENDPOINTS"),
        "MAX_HANDLES": const("MAX_HANDLES"),
        "MAX_MESSAGES": const("MAX_MESSAGES"),
        "MAX_WAITERS": const("MAX_WAITERS"),
        "MAX_QUEUE_DEPTH": const("MAX_QUEUE_DEPTH"),
        "MAX_MESSAGE_WORDS": const("MAX_MESSAGE_WORDS"),
        "MAX_WORD_BUDGET": const("MAX_WORD_BUDGET"),
        "text": text,
    }


def parse_guest_configs(main_text: str):
    def config_block(type_name):
        m = re.search(rf"{re.escape(type_name)} \{{(.*?)\}}", main_text, re.S)
        if not m:
            raise SourceError(f"guest config missing: {type_name}")
        vals = {}
        for key, value in re.findall(r"(\w+):\s*(\d+)u64", m.group(1)):
            vals[key] = int(value)
        return vals
    ipc = config_block("ipc.Config")
    sched = config_block("scheduler.Config")
    expected_ipc = {
        "max_endpoints": 2, "max_handles": 8, "max_messages": 4,
        "max_waiters": 4, "word_budget": 12, "max_queue_depth": 2,
        "max_message_words": 3,
    }
    expected_sched = {
        "max_tasks": 4, "base_slice": 2, "wakeup_credit": 1,
        "starvation_threshold": 32,
    }
    if ipc != expected_ipc or sched != expected_sched:
        raise SourceError(f"guest config drift: ipc={ipc} sched={sched}")
    anchors = [
        "namespace guest.tasks;",
        "let a = cells[0].sched.spawn(0i64)?",
        "let created = cells[0].realm.create_endpoint(actor_of(a), 2u64)?",
        "let send_b = cells[0].realm.grant(actor_of(a), root, actor_of(b), ipc.Rights.send_only())?",
        "let recv_c = cells[0].realm.grant(actor_of(a), root, actor_of(c), ipc.Rights.receive_only())?",
        "cells[0].sched.block_current(77u64)?",
        "cells[0].realm.wait(actor_of(c), recv_c, ipc.WaitKind.Receive)?",
        "cells[0].sched.wake_one(77u64)?",
        "cells[0].realm.cancel_wait(actor_of(c), token)?",
        "cells[0].realm.revoke(actor_of(a), st.send_b)? == 1u64",
        "cells[0].sched.block_current(88u64)?",
        "cells[0].realm.fail_next_close_once(st.ep)",
        "err is ipc.Failure.TeardownIncomplete",
        "let report = cells[0].realm.close_endpoint(actor_of(a), st.root)?",
        "report.dropped_messages == 1u64 && report.dropped_words == 1u64",
        "report.revoked_handles == 2u64 && report.cancelled_waits == 0u64",
        "err is scheduler.SchedulerError.Busy",
        "err is scheduler.SchedulerError.StaleHandle",
        "err is ipc.Failure.RevokedHandle",
        "err is ipc.Failure.AlreadyCancelled",
        "STACK_LOW: u64 = 0x2001000u64",
        "STACK_TOP: u64 = 0x2004ff0u64",
        "GUEST_BUF_ADDR: u64 = 0x2008000u64",
    ]
    for anchor in anchors:
        if anchor not in main_text:
            raise SourceError(f"guest scenario anchor missing: {anchor}")
    return ipc, sched


class SchedulerModel:
    def __init__(self, config, constants):
        self.config = dict(config)
        self.const = constants
        max_tasks = constants["MAX_TASKS"]
        if not (1 <= config["max_tasks"] <= max_tasks):
            raise ModelError("InvalidConfig")
        if config["base_slice"] == 0 or config["starvation_threshold"] == 0:
            raise ModelError("InvalidConfig")
        if config["wakeup_credit"] > U64_MAX // constants["VR_SCALE"]:
            raise ModelError("InvalidConfig")
        self.slots = [
            {
                "occupied": False, "generation": 0, "state": "Runnable", "nice": 0,
                "weight": constants["NICE0_WEIGHT"], "vruntime": 0,
                "executed_ticks": 0, "wait_ticks": 0, "slice_remaining": 0, "order": 0,
            }
            for _ in range(max_tasks)
        ]
        self.current = None
        self.now_ticks = 0
        self.min_vruntime = 0
        self.next_order = 1

    def _weight(self, nice):
        if nice < -20 or nice > 19:
            raise ModelError("InvalidNice")
        return self.const["NICE_WEIGHTS"][nice + 20]

    def _order_can_advance(self, count):
        return count == 0 or self.next_order <= U64_MAX - count

    def _require_live(self, tid):
        slot, gen = tid
        if slot >= self.const["MAX_TASKS"] or slot < 0:
            raise ModelError("StaleHandle")
        rec = self.slots[slot]
        if not rec["occupied"] or rec["generation"] != gen:
            raise ModelError("StaleHandle")
        return slot

    def _refresh_min_vruntime(self):
        counted = [r["vruntime"] for r in self.slots
                   if r["occupied"] and r["state"] in ("Runnable", "Running")]
        if counted:
            best = min(counted)
            if best > self.min_vruntime:
                self.min_vruntime = best

    def _weighted_delta(self, ticks, weight):
        q, r = divmod(ticks, weight)
        factor = self.const["NICE0_WEIGHT"] * self.const["VR_SCALE"]
        if q > U64_MAX // factor:
            raise ModelError("AccountingOverflow")
        base = q * factor
        rem = (r * factor) // weight
        if base > U64_MAX - rem:
            raise ModelError("AccountingOverflow")
        return base + rem

    def spawn(self, nice):
        weight = self._weight(nice)
        idx = None
        for i in range(self.config["max_tasks"]):
            if not self.slots[i]["occupied"]:
                idx = i
                break
        if idx is None:
            raise ModelError("CapacityExhausted")
        rec = self.slots[idx]
        if rec["generation"] == U64_MAX:
            raise ModelError("CounterOverflow")
        if not self._order_can_advance(1):
            raise ModelError("CounterOverflow")
        gen = rec["generation"] + 1
        order = self.next_order
        self.next_order += 1
        rec.update(occupied=True, generation=gen, state="Runnable", nice=nice,
                   weight=weight, vruntime=self.min_vruntime, executed_ticks=0,
                   wait_ticks=0, slice_remaining=0, order=order)
        return (idx, gen)

    def pick_next(self):
        if self.current is not None:
            raise ModelError("Busy")
        best_any = None
        best_starved = None
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if not rec["occupied"] or rec["state"] != "Runnable":
                continue
            key_any = (rec["vruntime"], rec["order"], i)
            if best_any is None or key_any < best_any[0]:
                best_any = (key_any, i)
            if rec["wait_ticks"] >= self.config["starvation_threshold"]:
                key_starved = (-rec["wait_ticks"], rec["vruntime"], rec["order"], i)
                if best_starved is None or key_starved < best_starved[0]:
                    best_starved = (key_starved, i)
        chosen = best_starved[1] if best_starved is not None else (
            best_any[1] if best_any is not None else None)
        if chosen is None:
            return None
        rec = self.slots[chosen]
        tid = (chosen, rec["generation"])
        rec["state"] = "Running"
        rec["slice_remaining"] = self.config["base_slice"]
        rec["wait_ticks"] = 0
        self.current = tid
        return tid

    def _sat_add(self, a, b):
        return U64_MAX if a > U64_MAX - b else a + b

    def tick(self, delta):
        if delta > U64_MAX - self.now_ticks:
            raise ModelError("ClockOverflow")
        if self.current is None:
            self.now_ticks += delta
            for rec in self.slots:
                if rec["occupied"] and rec["state"] == "Runnable":
                    rec["wait_ticks"] = self._sat_add(rec["wait_ticks"], delta)
            return ("Idle", None)
        idx = self._require_live(self.current)
        rec = self.slots[idx]
        delta_vr = self._weighted_delta(delta, rec["weight"])
        if rec["vruntime"] > U64_MAX - delta_vr:
            raise ModelError("AccountingOverflow")
        if rec["executed_ticks"] > U64_MAX - delta:
            raise ModelError("AccountingOverflow")
        preempt = delta >= rec["slice_remaining"]
        tid = (idx, rec["generation"])
        self.now_ticks += delta
        rec["vruntime"] += delta_vr
        rec["executed_ticks"] += delta
        for i, other in enumerate(self.slots):
            if i != idx and other["occupied"] and other["state"] == "Runnable":
                other["wait_ticks"] = self._sat_add(other["wait_ticks"], delta)
        if preempt:
            rec["slice_remaining"] = 0
            rec["state"] = "Runnable"
            rec["wait_ticks"] = 0
            self.current = None
            self._refresh_min_vruntime()
            return ("SliceExpired", tid)
        rec["slice_remaining"] -= delta
        self._refresh_min_vruntime()
        return ("Charged", tid)

    def yield_current(self):
        if self.current is None:
            raise ModelError("NoRunningTask")
        idx = self._require_live(self.current)
        if not self._order_can_advance(1):
            raise ModelError("CounterOverflow")
        order = self.next_order
        self.next_order += 1
        rec = self.slots[idx]
        rec["state"] = "Runnable"
        rec["wait_ticks"] = 0
        rec["slice_remaining"] = 0
        rec["order"] = order
        cur = self.current
        self.current = None
        return cur

    def block_current(self, wait_key):
        if self.current is None:
            raise ModelError("NoRunningTask")
        idx = self._require_live(self.current)
        if not self._order_can_advance(1):
            raise ModelError("CounterOverflow")
        order = self.next_order
        self.next_order += 1
        rec = self.slots[idx]
        rec["state"] = ("Blocked", wait_key)
        rec["wait_ticks"] = 0
        rec["slice_remaining"] = 0
        rec["order"] = order
        cur = self.current
        self.current = None
        self._refresh_min_vruntime()
        return cur

    def _find_wake(self, key):
        best = None
        for i, rec in enumerate(self.slots):
            if rec["occupied"] and isinstance(rec["state"], tuple) and rec["state"][1] == key:
                cand = (rec["order"], i)
                if best is None or cand < best[0]:
                    best = (cand, i)
        return best[1] if best is not None else None

    def _wake_slot(self, idx):
        order = self.next_order
        self.next_order += 1
        rec = self.slots[idx]
        credit = self.config["wakeup_credit"] * self.const["VR_SCALE"]
        floor = self.min_vruntime - credit if self.min_vruntime > credit else 0
        if rec["vruntime"] < floor:
            rec["vruntime"] = floor
        rec["state"] = "Runnable"
        rec["wait_ticks"] = 0
        rec["slice_remaining"] = 0
        rec["order"] = order

    def wake_one(self, key):
        idx = self._find_wake(key)
        if idx is None:
            return None
        if not self._order_can_advance(1):
            raise ModelError("CounterOverflow")
        self._wake_slot(idx)
        return (idx, self.slots[idx]["generation"])

    def cancel(self, tid):
        idx = self._require_live(tid)
        if self.current == tid:
            self.current = None
        rec = self.slots[idx]
        rec["occupied"] = False
        rec["state"] = "Runnable"
        rec["slice_remaining"] = 0
        self._refresh_min_vruntime()

    def exit_current(self):
        if self.current is None:
            raise ModelError("NoRunningTask")
        idx = self._require_live(self.current)
        rec = self.slots[idx]
        cur = self.current
        rec["occupied"] = False
        rec["state"] = "Runnable"
        rec["slice_remaining"] = 0
        self.current = None
        self._refresh_min_vruntime()
        return cur

    def active_count(self):
        return sum(1 for r in self.slots[:self.config["max_tasks"]] if r["occupied"])

    def waiter_count(self, key):
        return sum(1 for r in self.slots[:self.config["max_tasks"]]
                   if r["occupied"] and isinstance(r["state"], tuple) and r["state"][1] == key)

    def blocked_count(self):
        return sum(1 for r in self.slots[:self.config["max_tasks"]]
                   if r["occupied"] and isinstance(r["state"], tuple))

    def is_live(self, tid):
        try:
            self._require_live(tid)
            return True
        except ModelError:
            return False

    def state_of(self, tid):
        idx = self._require_live(tid)
        rec = self.slots[idx]
        return rec["state"]

    def task_info(self, tid):
        idx = self._require_live(tid)
        return dict(id=tid, **{k: self.slots[idx][k] for k in (
            "state", "nice", "weight", "vruntime", "executed_ticks",
            "wait_ticks", "slice_remaining")})

    def audit_ok(self):
        occupied = 0
        running = 0
        for rec in self.slots[self.config["max_tasks"]:]:
            pass
        for i in range(self.config["max_tasks"]):
            rec = self.slots[i]
            if not rec["occupied"]:
                continue
            occupied += 1
            if rec["generation"] == 0 or rec["weight"] == 0 or rec["order"] == 0:
                return False
            if rec["state"] == "Running":
                running += 1
                if not (0 < rec["slice_remaining"] <= self.config["base_slice"]):
                    return False
                if rec["wait_ticks"] != 0:
                    return False
            else:
                if rec["slice_remaining"] != 0:
                    return False
        if occupied > self.config["max_tasks"]:
            return False
        if self.current is None:
            return running == 0
        slot, gen = self.current
        if slot >= self.const["MAX_TASKS"]:
            return False
        rec = self.slots[slot]
        if not rec["occupied"] or rec["generation"] != gen or rec["state"] != "Running":
            return False
        return running == 1


class IpcModel:
    def __init__(self, config, constants):
        self.config = dict(config)
        self.const = constants
        for key, max_key in [
            ("max_endpoints", "MAX_ENDPOINTS"), ("max_handles", "MAX_HANDLES"),
            ("max_messages", "MAX_MESSAGES"), ("max_waiters", "MAX_WAITERS"),
            ("max_queue_depth", "MAX_QUEUE_DEPTH"),
            ("max_message_words", "MAX_MESSAGE_WORDS"),
            ("word_budget", "MAX_WORD_BUDGET"),
        ]:
            if not (1 <= config[key] <= constants[max_key]):
                raise ModelError("InvalidConfig")
        self.endpoints = [
            {"generation": 0, "state": "Free", "owner": 0, "capacity": 0, "queued": 0}
            for _ in range(constants["MAX_ENDPOINTS"])
        ]
        self.handles = [
            {"generation": 0, "state": "Free", "holder": 0, "endpoint": (0, 0),
             "rights": set(), "parent": None}
            for _ in range(constants["MAX_HANDLES"])
        ]
        self.messages = [
            {"generation": 0, "used": False, "endpoint": (0, 0), "sender": 0,
             "sequence": 0, "payload": ([0, 0, 0, 0], 0)}
            for _ in range(constants["MAX_MESSAGES"])
        ]
        self.waits = [
            {"generation": 0, "state": "Free", "holder": 0, "handle": (0, 0),
             "endpoint": (0, 0), "kind": None}
            for _ in range(constants["MAX_WAITERS"])
        ]
        self.endpoint_count = 0
        self.handle_count = 0
        self.message_count = 0
        self.word_count = 0
        self.waiting_count = 0
        self.next_sequence = 1
        self.fail_close_once = None

    @staticmethod
    def _valid_payload(payload_words, length):
        words = tuple(payload_words) + (0,) * (4 - len(payload_words))
        if len(payload_words) > 4 or length > 4:
            return False
        if any(words[length:]):
            return False
        return True

    def counts(self):
        return {
            "endpoints": self.endpoint_count, "handles": self.handle_count,
            "messages": self.message_count, "words": self.word_count,
            "waiters": self.waiting_count,
        }

    def _find_live_endpoint(self, ep):
        ep_id, ep_gen = ep
        if ep_id == 0 or ep_id > self.const["MAX_ENDPOINTS"]:
            return None
        rec = self.endpoints[ep_id - 1]
        if rec["generation"] != ep_gen or rec["state"] != "Live":
            return None
        return ep_id - 1

    def _find_any_handle(self, handle):
        hid, hgen = handle
        if hid == 0 or hid > self.const["MAX_HANDLES"]:
            return None
        rec = self.handles[hid - 1]
        if rec["generation"] != hgen or rec["state"] == "Free":
            return None
        return hid - 1

    def _find_live_handle(self, handle):
        idx = self._find_any_handle(handle)
        if idx is None or self.handles[idx]["state"] != "Live":
            return None
        return idx

    def _lineage_live(self, handle):
        cur = handle
        for _ in range(self.const["MAX_HANDLES"] + 1):
            idx = self._find_live_handle(cur)
            if idx is None:
                return False
            parent = self.handles[idx]["parent"]
            if parent is None:
                return True
            cur = parent
        return False

    def _require_handle(self, actor, handle, right):
        if actor == 0:
            raise ModelError("InvalidActor")
        hid, hgen = handle
        if hid == 0 or hid > self.const["MAX_HANDLES"]:
            raise ModelError("StaleHandle")
        idx = hid - 1
        rec = self.handles[idx]
        if rec["generation"] != hgen:
            raise ModelError("StaleHandle")
        if rec["state"] == "Free":
            raise ModelError("StaleHandle")
        if rec["state"] == "Revoked":
            raise ModelError("RevokedHandle")
        if rec["holder"] != actor:
            raise ModelError("WrongHolder")
        if self._find_live_endpoint(rec["endpoint"]) is None:
            raise ModelError("StaleEndpoint")
        if right not in rec["rights"]:
            raise ModelError("RightMissing")
        if not self._lineage_live(handle):
            raise ModelError("RevokedHandle")
        return idx

    def _next_generation(self, current):
        if current == U64_MAX:
            raise ModelError("GenerationExhausted")
        return current + 1

    def _find_reusable(self, table, wanted_states):
        for i, rec in enumerate(table):
            if rec["state"] in wanted_states:
                return i
        return None

    def create_endpoint(self, actor, capacity):
        if actor == 0:
            raise ModelError("InvalidActor")
        if capacity == 0 or capacity > self.config["max_queue_depth"] or capacity > self.const["MAX_QUEUE_DEPTH"]:
            raise ModelError("InvalidCapacity")
        if self.endpoint_count >= self.config["max_endpoints"]:
            raise ModelError("EndpointLimit")
        if self.handle_count >= self.config["max_handles"]:
            raise ModelError("HandleLimit")
        ep_idx = self._find_reusable(self.endpoints, {"Free"})
        h_idx = self._find_reusable(self.handles, {"Free", "Revoked"})
        if ep_idx is None:
            raise ModelError("EndpointLimit")
        if h_idx is None:
            raise ModelError("HandleLimit")
        ep_gen = self._next_generation(self.endpoints[ep_idx]["generation"])
        h_gen = self._next_generation(self.handles[h_idx]["generation"])
        ep = (ep_idx + 1, ep_gen)
        h = (h_idx + 1, h_gen)
        self.endpoints[ep_idx].update(
            generation=ep_gen, state="Live", owner=actor, capacity=capacity, queued=0)
        self.handles[h_idx].update(
            generation=h_gen, state="Live", holder=actor, endpoint=ep,
            rights={"Send", "Receive", "Manage"}, parent=None)
        self.endpoint_count += 1
        self.handle_count += 1
        return ep, h

    def grant(self, actor, parent, holder, rights):
        if actor == 0 or holder == 0:
            raise ModelError("InvalidActor")
        p_idx = self._require_handle(actor, parent, "Manage")
        p_rec = dict(self.handles[p_idx])
        rights = set(rights)
        if not rights:
            raise ModelError("InvalidRights")
        if not rights <= p_rec["rights"]:
            raise ModelError("RightsEscalation")
        if self.handle_count >= self.config["max_handles"]:
            raise ModelError("HandleLimit")
        h_idx = self._find_reusable(self.handles, {"Free", "Revoked"})
        if h_idx is None:
            raise ModelError("HandleLimit")
        h_gen = self._next_generation(self.handles[h_idx]["generation"])
        h = (h_idx + 1, h_gen)
        self.handles[h_idx].update(
            generation=h_gen, state="Live", holder=holder,
            endpoint=p_rec["endpoint"], rights=rights, parent=parent)
        self.handle_count += 1
        return h

    def _cancel_dead_waits(self):
        for w in self.waits:
            if w["state"] == "Waiting" and self._find_live_handle(w["handle"]) is None:
                w["state"] = "Cancelled"
                self.waiting_count -= 1

    def revoke(self, actor, handle):
        if actor == 0:
            raise ModelError("InvalidActor")
        hid, hgen = handle
        if hid == 0 or hid > self.const["MAX_HANDLES"]:
            raise ModelError("StaleHandle")
        idx = hid - 1
        target = self.handles[idx]
        if target["generation"] != hgen:
            raise ModelError("StaleHandle")
        if target["state"] == "Free":
            raise ModelError("StaleHandle")
        if target["state"] == "Revoked":
            raise ModelError("RevokedHandle")
        if self._find_live_endpoint(target["endpoint"]) is None:
            raise ModelError("StaleEndpoint")
        if target["holder"] != actor:
            # Manage ancestor check
            authorized = False
            cur = target
            for _ in range(self.const["MAX_HANDLES"] + 1):
                parent = cur["parent"]
                if parent is None:
                    break
                pi = self._find_live_handle(parent)
                if pi is None:
                    break
                p = self.handles[pi]
                if (p["holder"] == actor and "Manage" in p["rights"]
                        and p["endpoint"] == target["endpoint"]):
                    authorized = True
                    break
                cur = p
            if not authorized:
                raise ModelError("NotAuthorized")
        def is_target_or_desc(cand_idx):
            cur = (cand_idx + 1, self.handles[cand_idx]["generation"])
            for _ in range(self.const["MAX_HANDLES"] + 1):
                if cur == handle:
                    return True
                ci = self._find_any_handle(cur)
                if ci is None:
                    return False
                parent = self.handles[ci]["parent"]
                if parent is None:
                    return False
                cur = parent
            return False
        mark = [False] * self.const["MAX_HANDLES"]
        for i, rec in enumerate(self.handles):
            if rec["state"] == "Live" and is_target_or_desc(i):
                mark[i] = True
        revoked = 0
        for i, flag in enumerate(mark):
            if flag:
                self.handles[i]["state"] = "Revoked"
                revoked += 1
        self.handle_count -= revoked
        self._cancel_dead_waits()
        return revoked

    def send(self, actor, handle, words, length):
        if actor == 0:
            raise ModelError("InvalidActor")
        if length > self.config["max_message_words"]:
            raise ModelError("MessageTooLarge")
        if not self._valid_payload(words, length):
            raise ModelError("InvalidPayload")
        h_idx = self._require_handle(actor, handle, "Send")
        h_rec = dict(self.handles[h_idx])
        ep_idx = self._find_live_endpoint(h_rec["endpoint"])
        if ep_idx is None:
            raise ModelError("StaleEndpoint")
        ep = self.endpoints[ep_idx]
        if ep["queued"] >= ep["capacity"]:
            raise ModelError("Backpressure")
        if self.message_count >= self.config["max_messages"]:
            raise ModelError("QuotaExceeded")
        if self.word_count > self.config["word_budget"] or length > self.config["word_budget"] - self.word_count:
            raise ModelError("QuotaExceeded")
        if self.next_sequence == U64_MAX:
            raise ModelError("SequenceOverflow")
        m_idx = next((i for i, m in enumerate(self.messages) if not m["used"]), None)
        if m_idx is None:
            raise ModelError("QuotaExceeded")
        m_gen = self._next_generation(self.messages[m_idx]["generation"])
        padded = tuple(words) + (0,) * (4 - len(words))
        self.messages[m_idx].update(
            generation=m_gen, used=True, endpoint=h_rec["endpoint"], sender=actor,
            sequence=self.next_sequence, payload=(padded, length))
        mid = (m_idx + 1, m_gen)
        self.next_sequence += 1
        self.message_count += 1
        self.word_count += length
        ep["queued"] += 1
        return mid

    def receive(self, actor, handle):
        if actor == 0:
            raise ModelError("InvalidActor")
        h_idx = self._require_handle(actor, handle, "Receive")
        h_rec = dict(self.handles[h_idx])
        ep_idx = self._find_live_endpoint(h_rec["endpoint"])
        if ep_idx is None:
            raise ModelError("StaleEndpoint")
        best = None
        for i, m in enumerate(self.messages):
            if m["used"] and m["endpoint"] == h_rec["endpoint"]:
                cand = (m["sequence"], i)
                if best is None or cand < best[0]:
                    best = (cand, i)
        if best is None:
            raise ModelError("WouldBlock")
        m_idx = best[1]
        slot = dict(self.messages[m_idx])
        msg = {
            "id": (m_idx + 1, slot["generation"]),
            "sender": slot["sender"],
            "payload": slot["payload"],
        }
        self.messages[m_idx]["used"] = False
        self.message_count -= 1
        self.word_count -= slot["payload"][1]
        self.endpoints[ep_idx]["queued"] -= 1
        return msg

    def _wait_ready(self, ep_idx, kind):
        ep = self.endpoints[ep_idx]
        if kind == "Receive":
            return ep["queued"] > 0
        return (ep["queued"] < ep["capacity"]
                and self.message_count < self.config["max_messages"]
                and self.next_sequence != U64_MAX)

    def wait(self, actor, handle, kind):
        if actor == 0:
            raise ModelError("InvalidActor")
        right = {"Send": "Send", "Receive": "Receive"}[kind]
        h_idx = self._require_handle(actor, handle, right)
        h_rec = dict(self.handles[h_idx])
        ep_idx = self._find_live_endpoint(h_rec["endpoint"])
        if ep_idx is None:
            raise ModelError("StaleEndpoint")
        if self._wait_ready(ep_idx, kind):
            return ("Ready", None)
        if self.waiting_count >= self.config["max_waiters"]:
            raise ModelError("WaitLimit")
        w_idx = self._find_reusable(self.waits, {"Free", "Cancelled"})
        if w_idx is None:
            raise ModelError("WaitLimit")
        w_gen = self._next_generation(self.waits[w_idx]["generation"])
        token = (w_idx + 1, w_gen)
        self.waits[w_idx].update(
            generation=w_gen, state="Waiting", holder=actor, handle=handle,
            endpoint=h_rec["endpoint"], kind=kind)
        self.waiting_count += 1
        return ("Waiting", token)

    def _wait_index(self, token):
        wid, wgen = token
        if wid == 0 or wid > self.const["MAX_WAITERS"]:
            raise ModelError("StaleWait")
        idx = wid - 1
        w = self.waits[idx]
        if w["generation"] != wgen or w["state"] == "Free":
            raise ModelError("StaleWait")
        return idx

    def wait_status(self, actor, token):
        if actor == 0:
            raise ModelError("InvalidActor")
        w_idx = self._wait_index(token)
        w = self.waits[w_idx]
        if w["holder"] != actor:
            raise ModelError("NotAuthorized")
        if w["state"] == "Cancelled":
            return "Cancelled"
        if w["state"] == "Free":
            return "Stale"
        if w["state"] == "Waiting":
            h_idx = self._find_live_handle(w["handle"])
            if h_idx is None:
                return "Cancelled"
            h_rec = self.handles[h_idx]
            if h_rec["holder"] != actor or h_rec["endpoint"] != w["endpoint"]:
                return "Cancelled"
            ep_idx = self._find_live_endpoint(w["endpoint"])
            if ep_idx is None:
                return "Cancelled"
            return "Ready" if self._wait_ready(ep_idx, w["kind"]) else "Waiting"
        raise ModelError("InvalidWaitState")

    def cancel_wait(self, actor, token):
        if actor == 0:
            raise ModelError("InvalidActor")
        w_idx = self._wait_index(token)
        w = self.waits[w_idx]
        if w["holder"] != actor:
            raise ModelError("NotAuthorized")
        if w["state"] == "Waiting":
            w["state"] = "Cancelled"
            self.waiting_count -= 1
        elif w["state"] == "Cancelled":
            raise ModelError("AlreadyCancelled")
        elif w["state"] == "Free":
            raise ModelError("StaleWait")

    def fail_next_close_once(self, endpoint):
        self.fail_close_once = endpoint

    def close_endpoint(self, actor, handle):
        if actor == 0:
            raise ModelError("InvalidActor")
        h_idx = self._require_handle(actor, handle, "Manage")
        h_rec = dict(self.handles[h_idx])
        endpoint = h_rec["endpoint"]
        ep_idx = self._find_live_endpoint(endpoint)
        if ep_idx is None:
            raise ModelError("StaleEndpoint")
        if self.fail_close_once == endpoint:
            self.fail_close_once = None
            raise ModelError("TeardownIncomplete")
        dropped_messages = 0
        dropped_words = 0
        for m in self.messages:
            if m["used"] and m["endpoint"] == endpoint:
                m["used"] = False
                dropped_messages += 1
                dropped_words += m["payload"][1]
        revoked_handles = 0
        for rec in self.handles:
            if rec["state"] == "Live" and rec["endpoint"] == endpoint:
                rec["state"] = "Revoked"
                revoked_handles += 1
        cancelled_waits = 0
        for w in self.waits:
            if w["state"] == "Waiting" and w["endpoint"] == endpoint:
                w["state"] = "Cancelled"
                cancelled_waits += 1
        self.message_count -= dropped_messages
        self.word_count -= dropped_words
        self.handle_count -= revoked_handles
        self.waiting_count -= cancelled_waits
        self.endpoints[ep_idx].update(generation=self.endpoints[ep_idx]["generation"],
                                      state="Free", owner=0, capacity=0, queued=0)
        self.endpoint_count -= 1
        return {
            "dropped_messages": dropped_messages,
            "dropped_words": dropped_words,
            "revoked_handles": revoked_handles,
            "cancelled_waits": cancelled_waits,
        }

    def audit(self):
        bad = 0
        live_eps = 0
        for i, rec in enumerate(self.endpoints):
            if rec["state"] == "Live":
                live_eps += 1
                if (rec["generation"] == 0 or rec["owner"] == 0 or rec["capacity"] == 0
                        or rec["capacity"] > self.config["max_queue_depth"]
                        or rec["queued"] > rec["capacity"]):
                    bad += 1
                ep = (i + 1, rec["generation"])
                actual = sum(1 for m in self.messages if m["used"] and m["endpoint"] == ep)
                if actual != rec["queued"]:
                    bad += 1
            elif rec["owner"] != 0 or rec["capacity"] != 0 or rec["queued"] != 0:
                bad += 1
        if live_eps != self.endpoint_count:
            bad += 1
        live_handles = 0
        for i, rec in enumerate(self.handles):
            if rec["state"] == "Live":
                live_handles += 1
                if (rec["generation"] == 0 or rec["holder"] == 0 or not rec["rights"]
                        or self._find_live_endpoint(rec["endpoint"]) is None):
                    bad += 1
                if rec["parent"] is not None:
                    pi = self._find_live_handle(rec["parent"])
                    if pi is None:
                        bad += 1
                    else:
                        p_rec = self.handles[pi]
                        if p_rec["endpoint"] != rec["endpoint"] or not (rec["rights"] <= p_rec["rights"]):
                            bad += 1
                    if not self._lineage_live((i + 1, rec["generation"])):
                        bad += 1
        if live_handles != self.handle_count:
            bad += 1
        used_messages = 0
        used_words = 0
        for i, slot in enumerate(self.messages):
            if slot["used"]:
                used_messages += 1
                used_words += slot["payload"][1]
                words, length = slot["payload"]
                if (slot["generation"] == 0 or slot["sender"] == 0 or slot["sequence"] == 0
                        or slot["sequence"] >= self.next_sequence
                        or not self._valid_payload(words, length)
                        or length > self.config["max_message_words"]):
                    bad += 1
                if self._find_live_endpoint(slot["endpoint"]) is None:
                    bad += 1
                for j in range(i + 1, len(self.messages)):
                    if (self.messages[j]["used"]
                            and self.messages[j]["sequence"] == slot["sequence"]):
                        bad += 1
        if used_messages != self.message_count:
            bad += 1
        if used_words != self.word_count:
            bad += 1
        waiting = 0
        for w in self.waits:
            if w["state"] == "Waiting":
                waiting += 1
                if w["generation"] == 0 or w["holder"] == 0:
                    bad += 1
                if self._find_live_endpoint(w["endpoint"]) is None:
                    bad += 1
                hi = self._find_live_handle(w["handle"])
                if hi is None:
                    bad += 1
                else:
                    h_rec = self.handles[hi]
                    right = w["kind"]
                    if (h_rec["holder"] != w["holder"] or h_rec["endpoint"] != w["endpoint"]
                            or right not in h_rec["rights"]):
                        bad += 1
        if waiting != self.waiting_count:
            bad += 1
        return bad


def actor_of(tid):
    slot, generation = tid
    return (generation << 8) | (slot + 1)


def same_task(a, b):
    return a == b


def run_scenario(sched_const, ipc_const, ipc_config, sched_config):
    """Execute the deterministic guest scenario and return (events, assertions)."""
    events = []
    assertions = []

    def ev(*item):
        events.append(item)

    def need(ok, code):
        if not ok:
            raise GuestAssertionError(code)
        assertions.append(code)

    s = SchedulerModel(sched_config, sched_const)
    r = IpcModel(ipc_config, ipc_const)
    ev("init", "sched", sched_config["max_tasks"], sched_config["base_slice"],
       sched_config["wakeup_credit"], sched_config["starvation_threshold"])
    ev("init", "ipc", ipc_config["max_endpoints"], ipc_config["max_handles"],
       ipc_config["max_messages"], ipc_config["max_waiters"], ipc_config["word_budget"],
       ipc_config["max_queue_depth"], ipc_config["max_message_words"])
    need(s.audit_ok(), 1)
    need(r.audit() == 0, 2)

    a = s.spawn(0)
    ev("spawn", a[0], a[1])
    b = s.spawn(0)
    ev("spawn", b[0], b[1])
    c = s.spawn(0)
    ev("spawn", c[0], c[1])
    need(a == (0, 1), 3)
    need(b == (1, 1), 4)
    need(c == (2, 1), 5)
    need(s.active_count() == 3, 6)

    first = s.pick_next()
    ev("pick", first[0], first[1])
    need(same_task(first, a), 8)
    created = r.create_endpoint(actor_of(a), 2)
    ev("create_endpoint", created[0][0], created[0][1], created[1][0], created[1][1])
    ep, root = created
    send_b = r.grant(actor_of(a), root, actor_of(b), {"Send"})
    ev("grant", "send", send_b[0], send_b[1], actor_of(b))
    recv_c = r.grant(actor_of(a), root, actor_of(c), {"Receive"})
    ev("grant", "receive", recv_c[0], recv_c[1], actor_of(c))
    need(r.counts()["endpoints"] == 1, 9)
    need(r.counts()["handles"] == 3, 10)
    need(r.counts()["messages"] == 0 and r.counts()["waiters"] == 0, 11)
    need(r.audit() == 0, 12)
    ep_status = r.endpoints[ep[0] - 1]
    need(ep_status["state"] == "Live" and ep_status["owner"] == actor_of(a), 13)
    need(ep_status["capacity"] == 2 and ep_status["queued"] == 0, 14)

    tick1 = s.tick(1)
    ev("tick", tick1[0], tick1[1][0], tick1[1][1])
    need(tick1 == ("Charged", a), 16)
    ai = s.task_info(a)
    need(ai["executed_ticks"] == 1 and ai["vruntime"] == 1024, 19)
    need(ai["slice_remaining"] == 1, 20)
    ev("yield", s.yield_current()[0])
    need(s.current is None, 22)

    second = s.pick_next()
    ev("pick", second[0], second[1])
    need(same_task(second, b), 24)
    ev("yield", s.yield_current()[0])
    third = s.pick_next()
    ev("pick", third[0], third[1])
    need(same_task(third, c), 27)
    outcome = r.wait(actor_of(c), recv_c, "Receive")
    need(outcome[0] == "Waiting", 28)
    token = outcome[1]
    ev("wait", "receive", token[0], token[1])
    need(r.wait_status(actor_of(c), token) == "Waiting", 29)
    ev("wait_status", "Waiting")
    ev("block", s.block_current(77)[0], 77)
    need(s.waiter_count(77) == 1 and s.blocked_count() == 1, 31)
    need(s.state_of(c) == ("Blocked", 77), 32)
    need(s.current is None, 34)

    fourth = s.pick_next()
    ev("pick", fourth[0], fourth[1])
    need(same_task(fourth, b), 36)
    msg1 = r.send(actor_of(b), send_b, (0x1111, 0x2222), 2)
    ev("send", "msg", msg1[0], msg1[1], msg1[0] != 0, 2)
    need(msg1[0] != 0, 37)
    need(r.counts()["messages"] == 1 and r.counts()["words"] == 2, 38)
    need(r.wait_status(actor_of(c), token) == "Ready", 39)
    ev("wait_status", "Ready")
    woke = s.wake_one(77)
    ev("wake", woke[0], woke[1], 77)
    need(woke == c, 40)
    need(s.waiter_count(77) == 0, 42)
    need(s.state_of(c) == "Runnable", 43)
    ev("yield", s.yield_current()[0])

    fifth = s.pick_next()
    ev("pick", fifth[0], fifth[1])
    need(same_task(fifth, c), 46)
    msg = r.receive(actor_of(c), recv_c)
    ev("receive", msg["sender"], msg["payload"][1], msg["payload"][0][0], msg["payload"][0][1])
    need(msg["sender"] == actor_of(b), 47)
    need(msg["payload"][1] == 2 and msg["payload"][0][0] == 0x1111
         and msg["payload"][0][1] == 0x2222, 48)
    need(r.counts()["messages"] == 0 and r.counts()["words"] == 0, 49)
    need(r.counts()["waiters"] == 1, 50)
    need(r.wait_status(actor_of(c), token) == "Waiting", 51)
    r.cancel_wait(actor_of(c), token)
    ev("cancel_wait", token[0], token[1])
    need(r.counts()["waiters"] == 0, 52)
    need(r.wait_status(actor_of(c), token) == "Cancelled", 53)
    try:
        r.cancel_wait(actor_of(c), token)
        need(False, 54)
    except ModelError as err:
        need(err.kind == "AlreadyCancelled", 55)
    ev("cancel_wait_error", "AlreadyCancelled")

    tick_c = s.tick(1)
    ev("tick", tick_c[0], tick_c[1][0], tick_c[1][1])
    need(tick_c == ("Charged", c), 55)
    exited = s.exit_current()
    ev("exit", exited[0], exited[1])
    need(exited == c, 57)
    need(not s.is_live(c) and s.current is None, 58)
    need(s.active_count() == 2, 59)

    sixth = s.pick_next()
    ev("pick", sixth[0], sixth[1])
    need(same_task(sixth, b), 61)
    tick_b = s.tick(2)
    ev("tick", tick_b[0], tick_b[1][0], tick_b[1][1])
    need(tick_b == ("SliceExpired", b), 62)
    seventh = s.pick_next()
    ev("pick", seventh[0], seventh[1])
    need(same_task(seventh, a), 2)
    revoked = r.revoke(actor_of(a), send_b)
    ev("revoke", send_b[0], send_b[1], revoked)
    need(revoked == 1, 3)
    need(r.counts()["handles"] == 2 and r.audit() == 0, 4)
    tick_a = s.tick(1)
    ev("tick", tick_a[0], tick_a[1][0], tick_a[1][1])
    need(tick_a == ("Charged", a), 5)
    ev("yield", s.yield_current()[0])

    eighth = s.pick_next()
    ev("pick", eighth[0], eighth[1])
    need(same_task(eighth, b), 9)
    try:
        r.send(actor_of(b), send_b, (), 0)
        need(False, 10)
    except ModelError as err:
        need(err.kind == "RevokedHandle", 11)
    ev("send_error", "RevokedHandle")
    ev("block", s.block_current(88)[0], 88)
    need(s.waiter_count(88) == 1 and s.blocked_count() == 1, 13)

    ninth = s.pick_next()
    ev("pick", ninth[0], ninth[1])
    need(same_task(ninth, a), 15)
    s.cancel(b)
    ev("cancel", b[0], b[1])
    need(s.waiter_count(88) == 0 and s.blocked_count() == 0, 16)
    need(s.active_count() == 1 and s.is_live(a) and not s.is_live(b), 17)
    need(s.audit_ok(), 18)
    try:
        s.cancel(b)
        need(False, 19)
    except ModelError as err:
        need(err.kind == "StaleHandle", 20)
    ev("cancel_error", "StaleHandle")

    d = s.spawn(0)
    ev("spawn", d[0], d[1])
    need(d[0] == b[0] and d[1] == b[1] + 1, 21)
    need(actor_of(d) != actor_of(b), 22)
    need(s.active_count() == 2 and s.is_live(d) and not s.is_live(b), 23)
    try:
        s.cancel(b)
        need(False, 24)
    except ModelError as err:
        need(err.kind == "StaleHandle", 25)
    ev("cancel_error", "StaleHandle")
    try:
        s.pick_next()
        need(False, 26)
    except ModelError as err:
        need(err.kind == "Busy", 27)
    ev("pick_error", "Busy")
    need(s.audit_ok() and r.audit() == 0, 28)

    root_send = r.send(actor_of(a), root, (0x3333,), 1)
    ev("send", "msg", root_send[0], root_send[1], root_send[0] != 0, 1)
    need(root_send[0] != 0, 29)
    need(r.counts()["messages"] == 1 and r.counts()["words"] == 1, 30)
    r.fail_next_close_once(ep)
    try:
        r.close_endpoint(actor_of(a), root)
        need(False, 31)
    except ModelError as err:
        need(err.kind == "TeardownIncomplete", 32)
    ev("close_error", "TeardownIncomplete")
    need(r.counts()["messages"] == 1 and r.counts()["words"] == 1
         and r.counts()["handles"] == 2 and r.counts()["endpoints"] == 1, 33)
    report = r.close_endpoint(actor_of(a), root)
    ev("close", report["dropped_messages"], report["dropped_words"],
       report["revoked_handles"], report["cancelled_waits"])
    need(report["dropped_messages"] == 1 and report["dropped_words"] == 1, 34)
    need(report["revoked_handles"] == 2 and report["cancelled_waits"] == 0, 35)
    empty = r.counts()
    need(empty == {"endpoints": 0, "handles": 0, "messages": 0, "words": 0, "waiters": 0}, 36)
    need(r.audit() == 0, 37)

    exited_a = s.exit_current()
    ev("exit", exited_a[0], exited_a[1])
    need(same_task(exited_a, a), 38)
    need(s.active_count() == 1 and s.current is None, 39)
    tenth = s.pick_next()
    ev("pick", tenth[0], tenth[1])
    need(same_task(tenth, d), 41)
    exited_d = s.exit_current()
    ev("exit", exited_d[0], exited_d[1])
    need(same_task(exited_d, d), 42)
    need(s.active_count() == 0 and s.current is None, 43)
    need(s.audit_ok() and r.audit() == 0, 44)
    ev("audit", "clean")
    return events, assertions


EXPECTED_EVENTS = [
    ("init", "sched", 4, 2, 1, 32),
    ("init", "ipc", 2, 8, 4, 4, 12, 2, 3),
    ("spawn", 0, 1),
    ("spawn", 1, 1),
    ("spawn", 2, 1),
    ("pick", 0, 1),
    ("create_endpoint", 1, 1, 1, 1),
    ("grant", "send", 2, 1, 258),
    ("grant", "receive", 3, 1, 259),
    ("tick", "Charged", 0, 1),
    ("yield", 0),
    ("pick", 1, 1),
    ("yield", 1),
    ("pick", 2, 1),
    ("wait", "receive", 1, 1),
    ("wait_status", "Waiting"),
    ("block", 2, 77),
    ("pick", 1, 1),
    ("send", "msg", 1, 1, True, 2),
    ("wait_status", "Ready"),
    ("wake", 2, 1, 77),
    ("yield", 1),
    ("pick", 2, 1),
    ("receive", 258, 2, 0x1111, 0x2222),
    ("cancel_wait", 1, 1),
    ("cancel_wait_error", "AlreadyCancelled"),
    ("tick", "Charged", 2, 1),
    ("exit", 2, 1),
    ("pick", 1, 1),
    ("tick", "SliceExpired", 1, 1),
    ("pick", 0, 1),
    ("revoke", 2, 1, 1),
    ("tick", "Charged", 0, 1),
    ("yield", 0),
    ("pick", 1, 1),
    ("send_error", "RevokedHandle"),
    ("block", 1, 88),
    ("pick", 0, 1),
    ("cancel", 1, 1),
    ("cancel_error", "StaleHandle"),
    ("spawn", 1, 2),
    ("cancel_error", "StaleHandle"),
    ("pick_error", "Busy"),
    ("send", "msg", 1, 2, True, 1),
    ("close_error", "TeardownIncomplete"),
    ("close", 1, 1, 2, 0),
    ("exit", 0, 1),
    ("pick", 1, 2),
    ("exit", 1, 2),
    ("audit", "clean"),
]


def verify_trace(expected, actual):
    if list(expected) != list(actual):
        for i, (e, a) in enumerate(zip(expected, actual)):
            if e != a:
                raise AssertionError(f"event order mismatch at {i}: expected {e} actual {a}")
        raise AssertionError(
            f"event trace length mismatch: expected {len(expected)} actual {len(actual)}")
    return True


def run_actual_sources(repo_root: Path, guest_source_dir: Path):
    sched_path = repo_root / "components/scheduler/scheduler.blood"
    ipc_path = repo_root / "components/ipc/ipc.blood"
    guest_dir = Path(guest_source_dir)
    main_path = guest_dir / "main.blood"
    sched_const = parse_scheduler_source(sched_path)
    ipc_const = parse_ipc_source(ipc_path)
    ipc_cfg, sched_cfg = parse_guest_configs(main_path.read_text())
    events, assertions = run_scenario(sched_const, ipc_const, ipc_cfg, sched_cfg)
    verify_trace(EXPECTED_EVENTS, events)
    return {
        "events": len(events),
        "assertions": len(assertions),
        "trace": [list(x) for x in events],
        "scheduler_anchors": 9,
        "ipc_anchors": 10,
        "guest_anchors": 20,
    }
