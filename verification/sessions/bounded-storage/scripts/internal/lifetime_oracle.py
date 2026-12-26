#!/usr/bin/env python3
"""Independent lightweight oracle for BloodOS session-authority lifetime policies.

Compares three source families:
  * published host sessions (components/sessions/sessions.blood)
  * ready packaged Blood deltas session policy/storage (reconciled shared policy,
    bounded guest one-record reclamation, no revocation tombstones)
  * quota_release packaged Blood deltas policy/storage (bounded guest compaction,
    revoked-only reclamation, 8-entry revocation tombstones, typed generation
    exhaustion, retained expired-unrevoked records)

This is a hand-written Python mirror of the static Blood sources. It is not a
Blood compiler/interpreter result, not VM/native evidence, and not a QEMU/guest
claim. It writes deterministic transcripts and expectation files under this
lane's evidence/ directory only. Run with python3 -B from any directory.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path

WORK = Path(__file__).resolve().parents[2]
ROOT = WORK.parents[2]
EVIDENCE = WORK / "evidence"
FIXTURES = WORK / "fixtures"

U64_MAX = (1 << 64) - 1
GUEST_MAX_SESSIONS = 8
GUEST_MAX_DISPLAYS = 5
GUEST_MAX_CAPABILITIES = 16
GUEST_MAX_REVOCATION_HISTORY = 8

PUBLISHED = ROOT / "components" / "sessions" / "sessions.blood"
READY_POLICY = WORK / "inputs" / "deltas" / "ready"
QUOTA_POLICY = WORK / "inputs" / "deltas" / "quota_release"

VARIANTS = [
    "published_host",
    "ready_host",
    "ready_guest",
    "quota_host",
    "quota_guest",
]


@dataclass(frozen=True)
class Config:
    max_sessions: int = 64
    max_displays: int = 40
    main_display: int = 99
    first_agent_display: int = 101
    display_memory_units: int = 6
    memory_budget_units: int = 240
    max_delegation_depth: int = 2
    max_capabilities: int = 128
    max_ttl_ticks: int = 1000
    initial_display_generation: int = 0


@dataclass(frozen=True)
class Display:
    number: int
    generation: int


@dataclass(frozen=True)
class Session:
    id: int
    kind: str
    state: str  # Live | Failed | Closed
    reason: str | None
    display: Display | None
    memory_units: int


@dataclass(frozen=True)
class Capability:
    id: int
    parent: int | None
    issuer: int
    holder: int
    display: Display
    rights: frozenset[str]
    depth: int
    created_at: int
    expires_at: int
    revoked: bool


@dataclass(frozen=True)
class DisplayRecord:
    number: int
    generation: int
    state: str  # Free | Owned | Held
    owner: int | None


class Failure(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def fail(kind: str):
    raise Failure(kind)


def to_jsonable(value):
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, Config):
        return {
            "max_sessions": value.max_sessions,
            "max_displays": value.max_displays,
            "main_display": value.main_display,
            "first_agent_display": value.first_agent_display,
            "display_memory_units": value.display_memory_units,
            "memory_budget_units": value.memory_budget_units,
            "max_delegation_depth": value.max_delegation_depth,
            "max_capabilities": value.max_capabilities,
            "max_ttl_ticks": value.max_ttl_ticks,
            "initial_display_generation": value.initial_display_generation,
        }
    if isinstance(value, Display):
        return {"number": value.number, "generation": value.generation}
    if isinstance(value, DisplayRecord):
        return {
            "number": value.number,
            "generation": value.generation,
            "state": value.state,
            "owner": value.owner,
        }
    if isinstance(value, Session):
        return {
            "id": value.id,
            "kind": value.kind,
            "state": value.state,
            "reason": value.reason,
            "display": to_jsonable(value.display),
            "memory_units": value.memory_units,
        }
    if isinstance(value, Capability):
        return {
            "id": value.id,
            "parent": value.parent,
            "issuer": value.issuer,
            "holder": value.holder,
            "display": to_jsonable(value.display),
            "rights": sorted(value.rights),
            "depth": value.depth,
            "created_at": value.created_at,
            "expires_at": value.expires_at,
            "revoked": value.revoked,
        }
    if isinstance(value, frozenset):
        return sorted(value)
    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    raise TypeError(f"unsupported value {value!r}")


def state_label(session: Session) -> str:
    if session.state == "Failed":
        return f"Failed({session.reason})"
    return session.state


class Store:
    """Source-faithful model for one variant.

    Naming follows the Blood PolicyStore hooks enough to make the selected
    reclamation/tombstone policy explicit. No wall clock, randomness, or host
    state is consulted.
    """

    def __init__(self, config: Config, variant: str):
        assert variant in VARIANTS, variant
        self.config = config
        self.variant = variant
        self.host = variant.endswith("_host")
        self.quota = variant.startswith("quota_")
        self.coord = variant.startswith("ready_guest") or variant.startswith("quota_guest")
        self.clock = 0
        self.next_session = 1
        self.next_cap = 1
        self.sessions: list[Session] = []
        self.displays: list[DisplayRecord] = []
        self.caps: list[Capability] = []
        self.memory_used = 0
        self.fail_start_once: int | None = None
        self.fail_teardown_once: int | None = None
        self.tombstones: list[tuple[int, int]] = []
        self._init_storage()

    def _init_storage(self):
        cfg = self.config
        if cfg.max_ttl_ticks == 0 or cfg.display_memory_units == 0:
            fail("InvalidConfig")
        if cfg.first_agent_display <= cfg.main_display:
            fail("InvalidConfig")
        if cfg.max_displays > 0 and cfg.first_agent_display > U64_MAX - (cfg.max_displays - 1):
            fail("InvalidConfig")
        if cfg.initial_display_generation != 0 and not self.quota:
            raise ValueError("initial_display_generation is a quota-review-only API extension")
        if not self.host:
            if (
                cfg.max_sessions > GUEST_MAX_SESSIONS
                or cfg.max_displays > 4
                or cfg.max_capabilities > GUEST_MAX_CAPABILITIES
            ):
                fail("InvalidConfig")
            if cfg.max_displays > GUEST_MAX_DISPLAYS - 1:
                fail("InvalidConfig")
        gen = cfg.initial_display_generation if self.quota else 0
        self.displays.append(DisplayRecord(cfg.main_display, gen, "Free", None))
        for offset in range(cfg.max_displays):
            self.displays.append(
                DisplayRecord(cfg.first_agent_display + offset, gen, "Free", None)
            )

    # --- capacities -------------------------------------------------------
    @property
    def session_capacity(self) -> int:
        return U64_MAX if self.host else GUEST_MAX_SESSIONS

    @property
    def display_capacity(self) -> int:
        return U64_MAX if self.host else GUEST_MAX_DISPLAYS

    @property
    def cap_capacity(self) -> int:
        return U64_MAX if self.host else GUEST_MAX_CAPABILITIES

    # --- storage hooks ----------------------------------------------------
    def reclaimed_session_closed(self, sid: int) -> bool:
        if self.variant == "ready_guest":
            return sid != 0 and sid < self.next_session
        return False

    def session_was_issued(self, sid: int) -> bool:
        if self.quota:
            return sid >= 1 and sid < self.next_session
        return False

    def session_absent_closed(self, sid: int) -> bool:
        if self.variant == "ready_guest":
            return self.reclaimed_session_closed(sid)
        if self.quota:
            return self.session_was_issued(sid)
        return False

    def reclaim_session(self) -> bool:
        if self.variant != "ready_guest":
            return False
        for i, s in enumerate(self.sessions):
            if s.state == "Closed":
                del self.sessions[i]
                return True
        return False

    def reclaim_sessions_all(self):
        if self.variant != "quota_guest":
            return
        self.sessions[:] = [s for s in self.sessions if s.state != "Closed"]

    def reclaim_capability(self, now: int) -> bool:
        if self.variant != "ready_guest":
            return False
        for i, c in enumerate(list(self.caps)):
            if c.revoked or now >= c.expires_at:
                referenced = any(
                    j != i and other.parent == c.id
                    for j, other in enumerate(self.caps)
                )
                if not referenced:
                    del self.caps[i]
                    return True
        return False

    def reclaim_caps(self, now: int):
        if self.variant != "quota_guest":
            return
        del now  # quota-review intentionally ignores now; expired-unrevoked is retained
        read = len(self.caps)
        while read > 0:
            read -= 1
            c = self.caps[read]
            if c.revoked and len(self.tombstones) < GUEST_MAX_REVOCATION_HISTORY:
                self.tombstones.append((c.id, c.holder))
                del self.caps[read]

    def revocation_tombstone(self, cid: int) -> int | None:
        if self.variant != "quota_guest":
            return None
        for item_id, holder in self.tombstones:
            if item_id == cid:
                return holder
        return None

    # --- basic helpers ----------------------------------------------------
    def find_session(self, sid: int) -> int | None:
        for i, s in enumerate(self.sessions):
            if s.id == sid:
                return i
        return None

    def find_display(self, number: int) -> int | None:
        for i, d in enumerate(self.displays):
            if d.number == number:
                return i
        return None

    def find_cap(self, cid: int) -> int | None:
        for i, c in enumerate(self.caps):
            if c.id == cid:
                return i
        return None

    def find_cap_by_parent(self, pid: int) -> int | None:
        return self.find_cap(pid)

    def session_state(self, sid: int):
        idx = self.find_session(sid)
        if idx is not None:
            return self.sessions[idx].state
        if self.session_absent_closed(sid):
            return "Closed"
        return None

    def session(self, sid: int) -> Session | None:
        idx = self.find_session(sid)
        return self.sessions[idx] if idx is not None else None

    def capability(self, cid: int) -> Capability | None:
        idx = self.find_cap(cid)
        return self.caps[idx] if idx is not None else None

    def display_of(self, sid: int) -> Display | None:
        s = self.session(sid)
        return s.display if s is not None else None

    def display_status(self, display: Display) -> str:
        di = self.find_display(display.number)
        if di is None:
            return "Stale"
        rec = self.displays[di]
        if rec.generation != display.generation:
            return "Stale"
        if rec.state == "Free":
            return "Free"
        return f"{rec.state}:{rec.owner}"

    def active_sessions(self) -> int:
        return sum(1 for s in self.sessions if s.state != "Closed")

    def active_agent_displays(self) -> int:
        return sum(
            1
            for d in self.displays
            if d.number != self.config.main_display and d.state in ("Owned", "Held")
        )

    def active_capabilities(self) -> int:
        return sum(1 for c in self.caps if not c.revoked and self.clock < c.expires_at)

    def session_was_issued_any(self, sid: int) -> bool:
        if self.variant in ("ready_guest", "quota_guest"):
            return sid != 0 and sid < self.next_session
        if self.quota:
            return sid >= 1 and sid < self.next_session
        return False

    def require_live_session(self, sid: int) -> int:
        idx = self.find_session(sid)
        if idx is None:
            if self.session_absent_closed(sid):
                fail("SessionClosed")
            fail("SessionNotFound")
        state = self.sessions[idx].state
        if state == "Live":
            return idx
        if state == "Closed":
            fail("SessionClosed")
        fail("SessionFailed")

    def display_record_for_handle(self, display: Display) -> int | None:
        di = self.find_display(display.number)
        if di is None or self.displays[di].generation != display.generation:
            return None
        return di

    def validated_display_owner(self, owner: int, display: Display) -> int:
        di = self.find_display(display.number)
        if di is None:
            fail("DisplayNotFound")
        rec = self.displays[di]
        if rec.generation != display.generation:
            fail("StaleDisplay")
        if rec.state == "Free":
            fail("StaleDisplay")
        if rec.state == "Owned":
            if rec.owner != owner:
                fail("NotDisplayOwner")
            return di
        fail("NotDisplayOwner")

    def checked_expiry(self, ttl: int) -> int:
        if ttl == 0 or ttl > self.config.max_ttl_ticks:
            fail("InvalidTtl")
        if self.clock > U64_MAX - ttl:
            fail("ExpiryOverflow")
        return self.clock + ttl

    def validate_cap_record(self, c: Capability):
        if c.revoked:
            fail("Revoked")
        if self.clock >= c.expires_at:
            fail("Expired")
        if c.depth == 0 or not c.rights:
            fail("CapabilityNotFound")

    def validate_cap_lineage(self, c: Capability):
        current = c
        while True:
            self.validate_cap_record(current)
            self.require_live_session(current.holder)
            self.require_live_session(current.issuer)
            if current.parent is None:
                return
            pi = self.find_cap(current.parent)
            if pi is None:
                fail("CapabilityNotFound")
            current = self.caps[pi]

    def authorize_cap(self, c: Capability, right: str) -> Display:
        self.validate_cap_lineage(c)
        if right not in c.rights:
            fail("RightMissing")
        di = self.display_record_for_handle(c.display)
        if di is None:
            fail("StaleDisplay")
        rec = self.displays[di]
        if rec.state == "Owned":
            if c.parent is None and rec.owner != c.issuer:
                fail("NotDisplayOwner")
            return c.display
        fail("StaleDisplay")

    def cap_is_revoked(self, cid: int) -> bool:
        idx = self.find_cap(cid)
        if idx is None:
            return True
        return self.caps[idx].revoked

    def is_display_owner_actor(self, actor: int, display: Display) -> bool:
        di = self.display_record_for_handle(display)
        if di is None:
            return False
        rec = self.displays[di]
        return rec.state in ("Owned", "Held") and rec.owner == actor

    def missing_cap_failure(self, actor: int, cid: int) -> Failure:
        if self.quota:
            holder = self.revocation_tombstone(cid)
            if holder is None:
                return Failure("CapabilityNotFound")
            return Failure("WrongHolder" if holder != actor else "Revoked")
        return Failure("CapabilityNotFound")

    def missing_revoke_failure(self, cid: int) -> Failure:
        if self.quota:
            if self.revocation_tombstone(cid) is not None:
                return Failure("AlreadyRevoked")
        return Failure("CapabilityNotFound")

    def revoke_session_capabilities(self, sid: int, display: Display | None):
        for i, c in enumerate(list(self.caps)):
            targets_display = display is not None and c.display == display
            if c.holder == sid or c.issuer == sid or targets_display:
                if not c.revoked:
                    self.caps[i] = replace(c, revoked=True)
        changed = True
        while changed:
            changed = False
            for j, rec in enumerate(list(self.caps)):
                if not rec.revoked and rec.parent is not None:
                    if self.cap_is_revoked(rec.parent):
                        self.caps[j] = replace(rec, revoked=True)
                        changed = True

    def mark_session_failed(self, idx: int, display: Display | None, reason: str):
        sid = self.sessions[idx].id
        self.revoke_session_capabilities(sid, display)
        self.sessions[idx] = replace(
            self.sessions[idx], state="Failed", reason=reason
        )

    # --- public operations ------------------------------------------------
    def tick(self):
        if self.clock == U64_MAX:
            fail("ClockOverflow")
        self.clock += 1

    def advance(self, ticks: int):
        if ticks > U64_MAX - self.clock:
            fail("ClockOverflow")
        self.clock += ticks

    def fail_next_display_start(self, sid: int):
        self.fail_start_once = sid

    def fail_next_teardown(self, sid: int):
        self.fail_teardown_once = sid

    def create_session(self, kind: str) -> int:
        cfg = self.config
        if self.active_sessions() >= cfg.max_sessions:
            fail("SessionLimit")
        if self.quota and self.next_session == U64_MAX:
            fail("GenerationExhausted")
        main_di = None
        if kind == "Human":
            di = self.find_display(cfg.main_display)
            if di is None:
                fail("DisplayNotFound")
            state = self.displays[di].state
            if state == "Free":
                if self.quota and self.displays[di].generation == U64_MAX:
                    fail("GenerationExhausted")
                main_di = di
            elif state == "Owned":
                fail("MainDisplayInUse")
            else:
                fail("MainDisplayInUse")
        if len(self.sessions) >= self.session_capacity:
            if self.variant == "ready_guest":
                if not self.reclaim_session():
                    fail("SessionLimit")
            elif self.variant == "quota_guest":
                self.reclaim_sessions_all()
        if len(self.sessions) >= self.session_capacity:
            fail("SessionLimit")
        sid = self.next_session
        display = None
        if main_di is not None:
            rec = self.displays[main_di]
            if self.quota:
                if rec.generation == U64_MAX:
                    fail("GenerationExhausted")
                generation = rec.generation + 1
            else:
                generation = (rec.generation + 1) & U64_MAX
            rec = replace(
                rec, generation=generation, state="Owned", owner=sid
            )
            self.displays[main_di] = rec
            display = Display(rec.number, generation)
        if self.quota:
            self.next_session += 1
        else:
            self.next_session = (self.next_session + 1) & U64_MAX
        self.sessions.append(
            Session(sid, kind, "Live", None, display, 0)
        )
        return sid

    def open_display(self, sid: int) -> Display:
        si = self.require_live_session(sid)
        if self.sessions[si].display is not None:
            fail("DisplayAlreadyOpen")
        free_di = None
        for offset in range(self.config.max_displays):
            number = self.config.first_agent_display + offset
            di = self.find_display(number)
            if di is None:
                continue
            if self.displays[di].state == "Free" and free_di is None:
                free_di = di
        if free_di is None:
            fail("DisplayLimit")
        cost = self.config.display_memory_units
        if (
            self.memory_used > self.config.memory_budget_units
            or cost > self.config.memory_budget_units - self.memory_used
        ):
            fail("MemoryBudgetExceeded")
        if self.quota and self.displays[free_di].generation == U64_MAX:
            fail("GenerationExhausted")
        faulted = False
        if self.fail_start_once is not None:
            if self.fail_start_once == sid:
                faulted = True
                self.fail_start_once = None
        if faulted:
            self.mark_session_failed(si, None, "DisplayStartFailed")
            fail("DisplayStartFailed")
        rec = self.displays[free_di]
        if self.quota:
            if rec.generation == U64_MAX:
                fail("GenerationExhausted")
            generation = rec.generation + 1
        else:
            generation = (rec.generation + 1) & U64_MAX
        rec = replace(rec, generation=generation, state="Owned", owner=sid)
        self.displays[free_di] = rec
        self.memory_used += cost
        display = Display(rec.number, generation)
        sess = self.sessions[si]
        self.sessions[si] = replace(
            sess, display=display, memory_units=cost
        )
        return display

    def close_session(self, actor: int, target: int):
        ti = self.find_session(target)
        if ti is None:
            if self.session_absent_closed(target):
                fail("AlreadyClosed")
            fail("SessionNotFound")
        state = self.sessions[ti].state
        if state == "Closed":
            fail("AlreadyClosed")
        if actor != target:
            ai = self.require_live_session(actor)
            if self.sessions[ai].kind != "Human":
                fail("NotAuthorized")
            if self.sessions[ti].kind == "Human":
                fail("NotAuthorized")
        display = self.sessions[ti].display
        di = None
        if display is not None:
            di = self.find_display(display.number)
            if di is None:
                fail("DisplayNotFound")
        self.revoke_session_capabilities(target, display)
        if display is not None:
            faulted = False
            if self.fail_teardown_once is not None:
                if self.fail_teardown_once == target:
                    faulted = True
                    self.fail_teardown_once = None
            if faulted:
                rec = self.displays[di]
                self.displays[di] = replace(rec, state="Held", owner=target)
                sess = self.sessions[ti]
                self.sessions[ti] = replace(
                    sess, state="Failed", reason="TeardownIncomplete"
                )
                fail("TeardownIncomplete")
            if display.number != self.config.main_display:
                sess = self.sessions[ti]
                units = sess.memory_units
                if self.memory_used >= units:
                    self.memory_used -= units
                else:
                    self.memory_used = 0
                self.sessions[ti] = replace(sess, memory_units=0)
            rec = self.displays[di]
            self.displays[di] = replace(rec, state="Free", owner=None)
            sess = self.sessions[ti]
            self.sessions[ti] = replace(sess, display=None)
        sess = self.sessions[ti]
        self.sessions[ti] = replace(sess, state="Closed", reason=None)

    def grant(
        self,
        owner: int,
        target: int,
        display: Display,
        rights: frozenset[str],
        ttl: int,
    ) -> int:
        self.require_live_session(owner)
        self.validated_display_owner(owner, display)
        self.require_live_session(target)
        if target == owner:
            fail("InvalidTarget")
        if not rights:
            fail("InvalidRights")
        expires_at = self.checked_expiry(ttl)
        if self.config.max_delegation_depth == 0:
            fail("DelegationDepthExceeded")
        if self.active_capabilities() >= self.config.max_capabilities:
            fail("CapabilityLimit")
        if self.quota and self.next_cap == U64_MAX:
            fail("GenerationExhausted")
        if len(self.caps) >= self.cap_capacity:
            if self.variant == "ready_guest":
                if not self.reclaim_capability(self.clock):
                    fail("CapabilityLimit")
            elif self.variant == "quota_guest":
                self.reclaim_caps(self.clock)
        if len(self.caps) >= self.cap_capacity:
            fail("CapabilityLimit")
        cid = self.next_cap
        if self.quota:
            self.next_cap += 1
        else:
            self.next_cap = (self.next_cap + 1) & U64_MAX
        self.caps.append(
            Capability(
                cid,
                None,
                owner,
                target,
                display,
                rights,
                1,
                self.clock,
                expires_at,
                False,
            )
        )
        return cid

    def delegate(
        self,
        actor: int,
        parent: int,
        target: int,
        rights: frozenset[str],
        ttl: int,
    ) -> int:
        self.require_live_session(actor)
        pi = self.find_cap(parent)
        if pi is None:
            raise self.missing_cap_failure(actor, parent)
        pcap = self.caps[pi]
        if pcap.holder != actor:
            fail("WrongHolder")
        self.authorize_cap(pcap, "Delegate")
        self.require_live_session(target)
        if target == actor:
            fail("InvalidTarget")
        if not rights:
            fail("InvalidRights")
        if not rights.issubset(pcap.rights):
            fail("RightsEscalation")
        if pcap.depth >= self.config.max_delegation_depth:
            fail("DelegationDepthExceeded")
        depth = pcap.depth + 1
        requested = self.checked_expiry(ttl)
        expires_at = min(requested, pcap.expires_at)
        if self.active_capabilities() >= self.config.max_capabilities:
            fail("CapabilityLimit")
        if self.quota and self.next_cap == U64_MAX:
            fail("GenerationExhausted")
        if len(self.caps) >= self.cap_capacity:
            if self.variant == "ready_guest":
                if not self.reclaim_capability(self.clock):
                    fail("CapabilityLimit")
            elif self.variant == "quota_guest":
                self.reclaim_caps(self.clock)
        if len(self.caps) >= self.cap_capacity:
            fail("CapabilityLimit")
        cid = self.next_cap
        if self.quota:
            self.next_cap += 1
        else:
            self.next_cap = (self.next_cap + 1) & U64_MAX
        self.caps.append(
            Capability(
                cid,
                parent,
                actor,
                target,
                pcap.display,
                rights,
                depth,
                self.clock,
                expires_at,
                False,
            )
        )
        return cid

    def revoke(self, actor: int, cid: int) -> int:
        self.require_live_session(actor)
        ci = self.find_cap(cid)
        if ci is None:
            raise self.missing_revoke_failure(cid)
        c = self.caps[ci]
        if c.revoked:
            fail("AlreadyRevoked")
        authorized = (
            actor == c.holder
            or actor == c.issuer
            or self.is_display_owner_actor(actor, c.display)
        )
        if not authorized:
            fail("NotAuthorized")
        self.caps[ci] = replace(c, revoked=True)
        total = 1
        changed = True
        while changed:
            changed = False
            for j, rec in enumerate(list(self.caps)):
                if not rec.revoked and rec.parent is not None:
                    if self.cap_is_revoked(rec.parent):
                        self.caps[j] = replace(rec, revoked=True)
                        total += 1
                        changed = True
        return total

    def check(self, actor: int, display: Display, right: str):
        self.require_live_session(actor)
        di = self.find_display(display.number)
        if di is None:
            fail("DisplayNotFound")
        rec = self.displays[di]
        if rec.generation != display.generation:
            fail("StaleDisplay")
        if rec.state == "Free":
            fail("StaleDisplay")
        if rec.state == "Owned" and rec.owner == actor:
            return None
        first_error = None
        for c in self.caps:
            if c.holder == actor and c.display == display:
                try:
                    self.authorize_cap(c, right)
                    return None
                except Failure as err:
                    if first_error is None:
                        first_error = err
        if first_error is not None:
            raise first_error
        fail("AccessDenied")

    def use_capability(self, actor: int, cid: int, right: str) -> Display:
        self.require_live_session(actor)
        ci = self.find_cap(cid)
        if ci is None:
            raise self.missing_cap_failure(actor, cid)
        c = self.caps[ci]
        if c.holder != actor:
            fail("WrongHolder")
        return self.authorize_cap(c, right)

    def display_current(self, number: int) -> DisplayRecord:
        di = self.find_display(number)
        assert di is not None
        return self.displays[di]

    # --- audit ------------------------------------------------------------
    def audit(self) -> list[str]:
        issues: list[str] = []
        cfg = self.config

        for i in range(len(self.sessions)):
            for j in range(i + 1, len(self.sessions)):
                if self.sessions[i].id == self.sessions[j].id:
                    issues.append("DuplicateSessionId")
        if self.active_sessions() > cfg.max_sessions:
            issues.append("SessionCapacityExceeded")
        if len(self.sessions) > self.session_capacity:
            issues.append("SessionCapacityExceeded")

        for i in range(len(self.displays)):
            for j in range(i + 1, len(self.displays)):
                if self.displays[i].number == self.displays[j].number:
                    issues.append("DuplicateDisplayNumber")
        if self.active_agent_displays() > cfg.max_displays:
            issues.append("DisplayCapacityExceeded")
        if len(self.displays) > self.display_capacity:
            issues.append("DisplayCapacityExceeded")

        expected_memory = sum(
            cfg.display_memory_units
            for d in self.displays
            if d.number != cfg.main_display and d.state in ("Owned", "Held")
        )
        if (
            expected_memory != self.memory_used
            or self.memory_used > cfg.memory_budget_units
        ):
            issues.append("MemoryAccounting")

        for sess in self.sessions:
            expected_session_memory = (
                cfg.display_memory_units
                if sess.display is not None
                and sess.display.number != cfg.main_display
                else 0
            )
            if sess.memory_units != expected_session_memory:
                issues.append("MemoryAccounting")
            if sess.state == "Closed":
                if sess.display is not None:
                    issues.append("SessionDisplayMismatch")
            elif sess.state == "Failed":
                if sess.reason == "DisplayStartFailed" and sess.display is not None:
                    issues.append("SessionDisplayMismatch")
                if sess.reason == "TeardownIncomplete" and sess.display is None:
                    issues.append("HeldDisplayStateMismatch")
            elif sess.state == "Live" and sess.kind == "Human":
                if sess.display is None or sess.display.number != cfg.main_display:
                    issues.append("SessionDisplayMismatch")
            if sess.display is not None:
                di = self.display_record_for_handle(sess.display)
                if di is None:
                    issues.append("SessionDisplayMismatch")
                else:
                    rec = self.displays[di]
                    if sess.state == "Live":
                        if rec.state == "Owned":
                            if rec.owner != sess.id:
                                issues.append("DisplayOwnerMismatch")
                        elif rec.state == "Free":
                            issues.append("SessionDisplayMismatch")
                        else:
                            issues.append("DisplayOwnerMismatch")
                    elif sess.state == "Failed":
                        if sess.reason == "TeardownIncomplete":
                            if rec.state == "Held":
                                if rec.owner != sess.id:
                                    issues.append("DisplayOwnerMismatch")
                            else:
                                issues.append("HeldDisplayStateMismatch")
                        elif sess.reason == "DisplayStartFailed":
                            issues.append("SessionDisplayMismatch")
                    else:
                        issues.append("SessionDisplayMismatch")

        for rec in self.displays:
            handle = Display(rec.number, rec.generation)
            if rec.state == "Free":
                continue
            if rec.state == "Owned":
                si = self.find_session(rec.owner)
                if si is None:
                    issues.append("DisplayOwnerMismatch")
                    continue
                sess = self.sessions[si]
                if sess.state != "Live" or sess.display != handle:
                    issues.append("DisplayOwnerMismatch")
                if sess.kind == "Human" and rec.number != cfg.main_display:
                    issues.append("DisplayOwnerMismatch")
                if sess.kind == "HeadlessAgent" and rec.number == cfg.main_display:
                    issues.append("DisplayOwnerMismatch")
            elif rec.state == "Held":
                si = self.find_session(rec.owner)
                if si is None:
                    issues.append("HeldDisplayStateMismatch")
                    continue
                sess = self.sessions[si]
                teardown_failed = (
                    sess.state == "Failed" and sess.reason == "TeardownIncomplete"
                )
                if not teardown_failed or sess.display != handle:
                    issues.append("HeldDisplayStateMismatch")

        for i in range(len(self.caps)):
            for j in range(i + 1, len(self.caps)):
                if self.caps[i].id == self.caps[j].id:
                    issues.append("DuplicateCapabilityId")
        if self.active_capabilities() > cfg.max_capabilities:
            issues.append("CapabilityLimitExceeded")
        if len(self.caps) > self.cap_capacity:
            issues.append("CapabilityLimitExceeded")
        for c in self.caps:
            if (
                c.depth == 0
                or c.depth > cfg.max_delegation_depth
                or not c.rights
                or c.expires_at <= c.created_at
            ):
                issues.append("CapabilityShape")
            if c.parent is not None:
                pi = self.find_cap(c.parent)
                if pi is None:
                    issues.append("CapabilityLineage")
                else:
                    p = self.caps[pi]
                    if (
                        c.depth != p.depth + 1
                        or c.display != p.display
                        or c.issuer != p.holder
                    ):
                        issues.append("CapabilityLineage")
                    if not c.rights.issubset(p.rights):
                        issues.append("CapabilityRightsEscalation")
                    if c.expires_at > p.expires_at:
                        issues.append("CapabilityExpiryEscalation")
                    if p.revoked and not c.revoked:
                        issues.append("CapabilityRevokedAncestor")
            elif c.depth != 1:
                issues.append("CapabilityLineage")
            if not c.revoked:
                hi = self.find_session(c.holder)
                if hi is None or self.sessions[hi].state != "Live":
                    issues.append("CapabilityDeadHolder")
                ii = self.find_session(c.issuer)
                if ii is None or self.sessions[ii].state != "Live":
                    issues.append("CapabilityDeadIssuer")
                di = self.display_record_for_handle(c.display)
                if di is None:
                    issues.append("CapabilityStaleDisplay")
                else:
                    rec = self.displays[di]
                    if rec.state == "Owned":
                        if c.parent is None and rec.owner != c.issuer:
                            issues.append("CapabilityLineage")
                    elif rec.state == "Free":
                        issues.append("CapabilityStaleDisplay")
                    else:
                        issues.append("CapabilityHeldDisplay")
        return issues

    def summary(self) -> dict:
        return {
            "next_session": self.next_session,
            "next_cap": self.next_cap,
            "session_records": len(self.sessions),
            "cap_records": len(self.caps),
            "tombstones": len(self.tombstones),
            "active_sessions": self.active_sessions(),
            "active_capabilities": self.active_capabilities(),
            "memory_used": self.memory_used,
            "clock": self.clock,
            "fail_start_once": self.fail_start_once,
            "fail_teardown_once": self.fail_teardown_once,
        }


class Recorder:
    def __init__(self, variant: str):
        self.variant = variant
        self.steps: list[dict] = []

    def act(self, label: str, fn):
        assert ":" not in label, label
        assert label not in [s.get("label") for s in self.steps], label
        try:
            raw = fn()
        except Failure as err:
            self.steps.append(
                {"label": label, "ok": False, "error": err.kind}
            )
            return None, err.kind
        else:
            self.steps.append(
                {"label": label, "ok": True, "result": to_jsonable(raw)}
            )
            return raw, None

    def see(self, label: str, fn):
        assert label not in [s.get("label") for s in self.steps], label
        try:
            raw = fn()
        except Failure as err:
            self.steps.append(
                {"label": label, "observe": True, "error": err.kind}
            )
            return None, err.kind
        else:
            self.steps.append(
                {"label": label, "observe": True, "result": to_jsonable(raw)}
            )
            return raw, None


def need(raw, err, label=""):
    assert err is None, f"{label}: unexpected {err}"
    return raw


VIEW = frozenset({"View"})


# --- deterministic scenarios ------------------------------------------------

def scenario_long_lived_grants(m: Store, r: Recorder):
    h = need(*r.act("create_human", lambda: m.create_session("Human")))
    a = need(*r.act("create_agent_a", lambda: m.create_session("HeadlessAgent")))
    b = need(*r.act("create_agent_b", lambda: m.create_session("HeadlessAgent")))
    c = need(*r.act("create_agent_c", lambda: m.create_session("HeadlessAgent")))
    main = need(*r.see("main_display", lambda: m.display_of(h)))
    long_cap = need(
        *r.act("grant_long_lived", lambda: m.grant(h, a, main, VIEW, 100))
    )
    for cid in range(2, 17):
        tag = f"{cid:02d}"
        need(
            *r.act(
                f"grant_short_{tag}",
                lambda cid=cid: m.grant(h, b, main, VIEW, 10),
            )
        )
        need(
            *r.act(
                f"revoke_short_{tag}",
                lambda cid=cid: m.revoke(h, cid),
            )
        )
    r.see("capability_long", lambda: m.capability(long_cap))
    r.act("use_long_live", lambda: m.use_capability(a, long_cap, "View"))
    r.act("check_long_ambient", lambda: m.check(a, main, "View"))
    pressure = r.act(
        "pressure_grant", lambda: m.grant(h, c, main, VIEW, 10)
    )
    r.see("capability_long_after_pressure", lambda: m.capability(long_cap))
    r.act("use_long_after_pressure", lambda: m.use_capability(a, long_cap, "View"))
    r.see("capability_2", lambda: m.capability(2))
    r.act("use_b_cap2", lambda: m.use_capability(b, 2, "View"))
    r.act("revoke_b_cap2", lambda: m.revoke(h, 2))
    r.act("check_b_ambient", lambda: m.check(b, main, "View"))
    r.see("capability_17", lambda: m.capability(17))
    if pressure[1] is None:
        r.act("use_c_cap17", lambda: m.use_capability(c, 17, "View"))
        r.act("use_a_cap17_wrong_holder", lambda: m.use_capability(a, 17, "View"))
    r.act("check_c_ambient", lambda: m.check(c, main, "View"))


def scenario_close_retry(m: Store, r: Recorder):
    h = need(*r.act("create_human", lambda: m.create_session("Human")))
    a = need(*r.act("create_agent_a", lambda: m.create_session("HeadlessAgent")))
    b = need(*r.act("create_agent_b", lambda: m.create_session("HeadlessAgent")))
    c = need(*r.act("create_agent_c", lambda: m.create_session("HeadlessAgent")))
    need(*r.see("human_display", lambda: m.display_of(h)))
    da = need(*r.act("open_a_display", lambda: m.open_display(a)))
    cap1 = need(*r.act("grant_a_to_b", lambda: m.grant(a, b, da, VIEW, 20)))
    r.act("arm_a_teardown_fault", lambda: m.fail_next_teardown(a))
    r.act("close_a_faulted", lambda: m.close_session(a, a))
    r.see("state_a_faulted", lambda: state_label(m.session(a)))
    r.see("snapshot_a_faulted", lambda: m.session(a))
    r.see("display_a_faulted", lambda: m.display_status(da))
    r.see("memory_faulted", lambda: m.memory_used)
    r.see("cap1_faulted", lambda: m.capability(cap1))
    r.act("use_cap1_faulted", lambda: m.use_capability(b, cap1, "View"))
    r.act("close_a_retry", lambda: m.close_session(a, a))
    r.see("state_a_closed", lambda: state_label(m.session(a)))
    r.see("snapshot_a_closed", lambda: m.session(a))
    r.see("display_a_after_retry", lambda: m.display_status(da))
    r.see("memory_after_retry", lambda: m.memory_used)
    r.act("close_a_again", lambda: m.close_session(a, a))
    r.act("close_never_issued", lambda: m.close_session(99, 99))
    r.act("open_display_closed_a", lambda: m.open_display(a))
    da2 = need(*r.act("open_b_display_reuse", lambda: m.open_display(b)))
    r.see("old_display_handle", lambda: m.display_status(da))
    r.see("new_display_handle", lambda: m.display_status(da2))
    # Close remaining non-human sessions, fill fixed 8-record table.
    for sid, tag in [(b, "b"), (c, "c")]:
        need(*r.act(f"close_{tag}", lambda sid=sid: m.close_session(sid, sid)))
    for sid, tag in [(5, "d"), (6, "e"), (7, "f"), (8, "g")]:
        need(
            *r.act(
                f"create_{tag}",
                lambda sid=sid: m.create_session("HeadlessAgent"),
            )
        )
        need(
            *r.act(f"close_{tag}", lambda sid=sid: m.close_session(sid, sid))
        )
    r.see("sessions_before_pressure", lambda: len(m.sessions))
    new_s = need(*r.act("create_i_at_full", lambda: m.create_session("HeadlessAgent")))
    r.see("sessions_after_pressure", lambda: len(m.sessions))
    r.see("snapshot_session_2", lambda: m.session(2))
    r.see("snapshot_session_3", lambda: m.session(3))
    r.see("snapshot_session_8", lambda: m.session(8))
    r.see("state_session_2", lambda: m.session_state(2))
    r.see("state_session_3", lambda: m.session_state(3))
    r.see("close_session_2", lambda: m.close_session(2, 2))
    r.see("open_display_session_2", lambda: m.open_display(2))
    r.see("display_b_closed", lambda: m.display_status(da2))
    r.see("snapshot_new_session", lambda: m.session(new_s))
    r.see("active_sessions", lambda: m.active_sessions())


def scenario_epoch_expiry(m: Store, r: Recorder):
    h = need(*r.act("create_human", lambda: m.create_session("Human")))
    a = need(*r.act("create_agent_a", lambda: m.create_session("HeadlessAgent")))
    b = need(*r.act("create_agent_b", lambda: m.create_session("HeadlessAgent")))
    c = need(*r.act("create_agent_c", lambda: m.create_session("HeadlessAgent")))
    main = need(*r.see("main_display", lambda: m.display_of(h)))
    cap1 = need(*r.act("grant_cap1_ttl4", lambda: m.grant(h, a, main, VIEW, 4)))
    cap2 = need(*r.act("grant_cap2_ttl5", lambda: m.grant(h, b, main, VIEW, 5)))
    r.act("advance_3", lambda: m.advance(3))
    r.act("use_cap1_before_epoch", lambda: m.use_capability(a, cap1, "View"))
    r.act("check_a_before_epoch", lambda: m.check(a, main, "View"))
    r.act("use_cap2_before_epoch", lambda: m.use_capability(b, cap2, "View"))
    r.act("advance_to_epoch_4", lambda: m.advance(1))
    r.act("use_cap1_at_epoch", lambda: m.use_capability(a, cap1, "View"))
    r.act("check_a_at_epoch", lambda: m.check(a, main, "View"))
    r.see("cap1_at_epoch", lambda: m.capability(cap1))
    r.act("advance_to_epoch_5", lambda: m.advance(1))
    r.act("use_cap2_at_epoch", lambda: m.use_capability(b, cap2, "View"))
    r.act("check_b_at_epoch", lambda: m.check(b, main, "View"))
    r.see("cap2_at_epoch", lambda: m.capability(cap2))
    for cid in range(3, 17):
        r.act(
            f"grant_live_{cid:02d}",
            lambda cid=cid: m.grant(h, c, main, VIEW, 20),
        )
    r.act("pressure_grant", lambda: m.grant(h, c, main, VIEW, 20))
    r.see("cap1_after_pressure", lambda: m.capability(cap1))
    r.see("cap2_after_pressure", lambda: m.capability(cap2))
    r.act("use_a_cap1_after_pressure", lambda: m.use_capability(a, cap1, "View"))
    r.act("check_a_after_pressure", lambda: m.check(a, main, "View"))
    r.act("use_b_cap2_after_pressure", lambda: m.use_capability(b, cap2, "View"))
    r.act("check_b_after_pressure", lambda: m.check(b, main, "View"))
    r.act("revoke_cap1", lambda: m.revoke(h, cap1))
    r.act("revoke_cap2", lambda: m.revoke(h, cap2))
    r.act("retry_grant", lambda: m.grant(h, c, main, VIEW, 20))
    r.see("cap1_final", lambda: m.capability(cap1))
    r.see("cap2_final", lambda: m.capability(cap2))
    r.act("use_a_cap1_final", lambda: m.use_capability(a, cap1, "View"))
    r.act("check_a_final", lambda: m.check(a, main, "View"))
    r.act("revoke_cap1_final", lambda: m.revoke(h, cap1))
    r.see("cap17_final", lambda: m.capability(17))
    r.see("cap18_final", lambda: m.capability(18))
    r.act("use_c_cap17_final", lambda: m.use_capability(c, 17, "View"))
    r.act("check_c_final", lambda: m.check(c, main, "View"))


def scenario_slot_reuse(m: Store, r: Recorder):
    h = need(*r.act("create_human", lambda: m.create_session("Human")))
    a = need(*r.act("create_agent_a", lambda: m.create_session("HeadlessAgent")))
    b = need(*r.act("create_agent_b", lambda: m.create_session("HeadlessAgent")))
    c = need(*r.act("create_agent_c", lambda: m.create_session("HeadlessAgent")))
    d = need(*r.act("create_agent_d", lambda: m.create_session("HeadlessAgent")))
    e = need(*r.act("create_agent_e", lambda: m.create_session("HeadlessAgent")))
    f = need(*r.act("create_agent_f", lambda: m.create_session("HeadlessAgent")))
    g = need(*r.act("create_agent_g", lambda: m.create_session("HeadlessAgent")))
    main = need(*r.see("main_display", lambda: m.display_of(h)))
    for cid in range(1, 17):
        r.act(
            f"grant_revoked_{cid:02d}",
            lambda cid=cid: m.grant(h, a, main, VIEW, 20),
        )
        r.act(
            f"revoke_revoked_{cid:02d}",
            lambda cid=cid: m.revoke(h, cid),
        )
    r.see("caps_before_session_reclaim", lambda: len(m.caps))
    for sid, tag in [(b, "b"), (c, "c"), (d, "d"), (e, "e"), (f, "f"), (g, "g")]:
        need(*r.act(f"close_{tag}", lambda sid=sid: m.close_session(sid, sid)))
    r.see("sessions_before_reclaim", lambda: len(m.sessions))
    new_s = need(*r.act("create_i", lambda: m.create_session("HeadlessAgent")))
    r.see("sessions_after_reclaim", lambda: len(m.sessions))
    r.see("snapshot_session_3", lambda: m.session(3))
    r.see("snapshot_session_4", lambda: m.session(4))
    r.see("state_session_3", lambda: m.session_state(3))
    r.see("close_session_3", lambda: m.close_session(3, 3))
    r.see("open_display_session_3", lambda: m.open_display(3))
    new_cap = need(*r.act("grant_17_pressure", lambda: m.grant(h, new_s, main, VIEW, 20)))
    r.see("caps_after_reclaim", lambda: len(m.caps))
    r.see("capability_1", lambda: m.capability(1))
    r.see("capability_2", lambda: m.capability(2))
    r.see("capability_9", lambda: m.capability(9))
    r.see("capability_17", lambda: m.capability(new_cap))
    r.act("use_a_cap1", lambda: m.use_capability(a, 1, "View"))
    r.act("revoke_cap1", lambda: m.revoke(h, 1))
    r.act("use_a_cap9", lambda: m.use_capability(a, 9, "View"))
    r.act("revoke_cap9", lambda: m.revoke(h, 9))
    r.act("check_a_ambient", lambda: m.check(a, main, "View"))
    r.act("use_new_cap_holder", lambda: m.use_capability(new_s, new_cap, "View"))
    r.act("use_a_new_cap_wrong_holder", lambda: m.use_capability(a, new_cap, "View"))


def scenario_tombstone_eviction(m: Store, r: Recorder):
    h = need(*r.act("create_human", lambda: m.create_session("Human")))
    a = need(*r.act("create_agent_a", lambda: m.create_session("HeadlessAgent")))
    b = need(*r.act("create_agent_b", lambda: m.create_session("HeadlessAgent")))
    c = need(*r.act("create_agent_c", lambda: m.create_session("HeadlessAgent")))
    main = need(*r.see("main_display", lambda: m.display_of(h)))
    for cid in range(1, 25):
        if cid <= 8:
            target = c
        elif cid <= 16:
            target = a
        else:
            target = b
        r.act(
            f"grant_cycle_{cid:02d}",
            lambda cid=cid, target=target: m.grant(h, target, main, VIEW, 20),
        )
        r.act(
            f"revoke_cycle_{cid:02d}",
            lambda cid=cid: m.revoke(h, cid),
        )
    r.see("capability_1_after_24", lambda: m.capability(1))
    r.see("capability_9_after_24", lambda: m.capability(9))
    r.see("capability_17_after_24", lambda: m.capability(17))
    r.act("use_c_cap1", lambda: m.use_capability(c, 1, "View"))
    r.act("use_a_cap9", lambda: m.use_capability(a, 9, "View"))
    r.act("check_c_ambient", lambda: m.check(c, main, "View"))
    r.act("check_a_ambient", lambda: m.check(a, main, "View"))
    r.act("revoke_cap9", lambda: m.revoke(h, 9))
    r.act("grant_attempt_25", lambda: m.grant(h, a, main, VIEW, 20))
    r.act("grant_attempt_26", lambda: m.grant(h, a, main, VIEW, 20))
    r.see("capability_9_final", lambda: m.capability(9))
    r.see("capability_25_final", lambda: m.capability(25))
    r.see("capability_26_final", lambda: m.capability(26))
    r.act("use_a_cap9_final", lambda: m.use_capability(a, 9, "View"))
    r.act("revoke_cap9_final", lambda: m.revoke(h, 9))
    r.act("check_a_final", lambda: m.check(a, main, "View"))
    r.act("check_b_final", lambda: m.check(b, main, "View"))


SCENARIOS = [
    (
        "long_lived_grants",
        "Long-lived live grant survives revoked-neighbor churn and table pressure; "
        "policy divergence appears only in reclamation of the revoked neighbors.",
        Config(
            max_sessions=4,
            max_displays=2,
            display_memory_units=6,
            memory_budget_units=12,
            max_delegation_depth=3,
            max_ttl_ticks=100,
            max_capabilities=16,
        ),
        scenario_long_lived_grants,
    ),
    (
        "close_retry",
        "Failed teardown holds display/memory and retries once; display generation "
        "reuses; closed-session compaction differs between ready (one) and quota (all).",
        Config(
            max_sessions=8,
            max_displays=2,
            display_memory_units=6,
            memory_budget_units=12,
            max_delegation_depth=3,
            max_ttl_ticks=40,
            max_capabilities=16,
        ),
        scenario_close_retry,
    ),
    (
        "epoch_expiry",
        "TTL expiry at logical clock epoch boundary; ready reclaims expired-unrevoked "
        "leaf under pressure, quota retains it and fails explicit CapabilityLimit "
        "until revoked, host retains everything.",
        Config(
            max_sessions=4,
            max_displays=2,
            display_memory_units=6,
            memory_budget_units=12,
            max_delegation_depth=3,
            max_ttl_ticks=30,
            max_capabilities=16,
        ),
        scenario_epoch_expiry,
    ),
    (
        "slot_reuse",
        "Fixed-table removal shifts remaining records; monotonic IDs reuse storage "
        "slots without reusing identifiers. Ready evicts oldest dead leaf, quota "
        "tombstones newest revoked batch; session compaction differs.",
        Config(
            max_sessions=8,
            max_displays=2,
            display_memory_units=6,
            memory_budget_units=12,
            max_delegation_depth=3,
            max_ttl_ticks=30,
            max_capabilities=16,
        ),
        scenario_slot_reuse,
    ),
    (
        "tombstone_eviction",
        "After 24 lifetime revoked capabilities, ready (oldest removed) and quota "
        "(newest batch tombstoned) deny different holders; quota exposes 8 tombstones, "
        "16 retained revoked records, no silent tombstone eviction, and typed "
        "CapabilityLimit on the 25th/26th grant pre-mutation.",
        Config(
            max_sessions=4,
            max_displays=1,
            display_memory_units=6,
            memory_budget_units=6,
            max_delegation_depth=3,
            max_ttl_ticks=30,
            max_capabilities=16,
        ),
        scenario_tombstone_eviction,
    ),
]


def run_scenarios() -> dict:
    out = {}
    for name, description, cfg, script in SCENARIOS:
        runs = {}
        for variant in VARIANTS:
            model = Store(cfg, variant)
            rec = Recorder(variant)
            script(model, rec)
            audit = model.audit()
            assert audit == [], f"{name}/{variant} audit: {audit}"
            runs[variant] = {
                "config": to_jsonable(cfg),
                "steps": rec.steps,
                "final_audit": audit,
                "summary": model.summary(),
            }
        out[name] = {
            "description": description,
            "runs": runs,
        }
    return out


def find_label(steps: list[dict], label: str, where: str) -> dict:
    for step in steps:
        if step["label"] == label:
            return step
    raise AssertionError(f"missing {where}/{label}")


def find_step(transcripts: dict, scenario: str, variant: str, label: str) -> dict:
    return find_label(
        transcripts[scenario]["runs"][variant]["steps"],
        label,
        f"{scenario}/{variant}",
    )


def find_generation_step(generation: dict, variant: str, label: str) -> dict:
    return find_label(generation[variant]["steps"], label, f"generation/{variant}")


def find_probe_step(exhaustion: dict, probe: str, variant: str, label: str) -> dict:
    return find_label(
        exhaustion[probe][variant]["steps"], label, f"{probe}/{variant}"
    )


def expect_ok(transcripts, scenario, variant, label, result=None):
    step = find_step(transcripts, scenario, variant, label)
    assert step.get("ok") is True or (
        step.get("observe") is True and "error" not in step
    ), (scenario, variant, label, step)
    if result is not None:
        assert step.get("result") == result, (scenario, variant, label, step, result)


def expect_err(transcripts, scenario, variant, label, kind):
    step = find_step(transcripts, scenario, variant, label)
    if step.get("ok") is True or (step.get("observe") and "error" not in step):
        raise AssertionError((scenario, variant, label, step, kind))
    assert step.get("error") == kind, (scenario, variant, label, step, kind)


def expect_generation_err(generation, variant, label, kind):
    step = find_generation_step(generation, variant, label)
    assert step.get("ok") is False or "error" in step, (variant, label, step, kind)
    assert step.get("error") == kind, (variant, label, step, kind)


def expect_probe_err(exhaustion, probe, variant, label, kind):
    step = find_probe_step(exhaustion, probe, variant, label)
    assert step.get("ok") is False or "error" in step, (probe, variant, label, step, kind)
    assert step.get("error") == kind, (probe, variant, label, step, kind)


# --- quota-only generation boundary and exhaustion probes -------------------

def generation_exhaustion_runs() -> dict:
    cfg = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=12,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=8,
        initial_display_generation=U64_MAX - 1,
    )
    runs = {}
    for variant in ["quota_host", "quota_guest"]:
        m = Store(cfg, variant)
        r = Recorder(variant)
        h = need(*r.act("create_human_seeded", lambda: m.create_session("Human")))
        main = need(*r.see("main_display_seeded", lambda: m.display_of(h)))
        r.act("close_human", lambda: m.close_session(h, h))
        for i in range(3):
            r.act(
                f"create_human_exhausted_{i}",
                lambda: m.create_session("Human"),
            )
        r.see("display_seeded", lambda: m.display_status(main))
        r.see("summary_after_human_denials", lambda: m.summary())
        a = need(*r.act("create_agent_a", lambda: m.create_session("HeadlessAgent")))
        da = need(*r.act("open_a_display", lambda: m.open_display(a)))
        r.act("close_a", lambda: m.close_session(a, a))
        b = need(*r.act("create_agent_b", lambda: m.create_session("HeadlessAgent")))
        r.act("arm_b_display_fault", lambda: m.fail_next_display_start(b))
        for i in range(3):
            r.act(
                f"open_b_exhausted_{i}",
                lambda: m.open_display(b),
            )
        r.see("state_b", lambda: state_label(m.session(b)))
        r.see("display_b", lambda: m.display_of(b))
        r.see("memory_after_denials", lambda: m.memory_used)
        r.see("summary_after_display_denials", lambda: m.summary())
        audit = m.audit()
        assert audit == [], (variant, audit)
        runs[variant] = {
            "config": to_jsonable(cfg),
            "steps": r.steps,
            "final_audit": audit,
            "summary": m.summary(),
        }
    runs["published_host"] = {"unsupported": "no initial_display_generation/GenerationExhausted API; unchecked increment in source"}
    runs["ready_host"] = {"unsupported": "no initial_display_generation/GenerationExhausted API; unchecked increment in source"}
    runs["ready_guest"] = {"unsupported": "no initial_display_generation/GenerationExhausted API; unchecked increment in source"}
    return runs


def id_exhaustion_probe() -> dict:
    """Oracle-only internal seed proof for quota next_session/next_cap checks.

    No public Config seam seeds these counters; this is labelled model-only and
    does not imply Blood execution or reachability without 2^64 operations.
    """
    out = {}
    cfg = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=12,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=8,
    )
    for variant in ["quota_host", "quota_guest"]:
        m = Store(cfg, variant)
        h = m.create_session("Human")
        a = m.create_session("HeadlessAgent")
        main = m.display_of(h)
        m.next_session = U64_MAX
        before_session = m.summary()
        try:
            m.create_session("HeadlessAgent")
            session_result = {"unexpected": "Ok"}
        except Failure as err:
            session_result = {"error": err.kind}
        after_session = m.summary()
        m.next_cap = U64_MAX
        before_cap = m.summary()
        try:
            m.grant(h, a, main, VIEW, 10)
            cap_result = {"unexpected": "Ok"}
        except Failure as err:
            cap_result = {"error": err.kind}
        after_cap = m.summary()
        out[variant] = {
            "model_only_internal_seed": True,
            "create_session_at_next_session_max": {
                "result": session_result,
                "before": before_session,
                "after": after_session,
                "unchanged": before_session == after_session,
            },
            "grant_at_next_cap_max": {
                "result": cap_result,
                "before": before_cap,
                "after": after_cap,
                "unchanged": before_cap == after_cap,
            },
            "audit": m.audit(),
        }
    return out


def exhaustion_probes() -> dict:
    out = {}

    def run_probe(name, cfg, fn):
        per_variant = {}
        for variant in VARIANTS:
            m = Store(cfg, variant)
            rec = Recorder(variant)
            fn(m, rec)
            audit = m.audit()
            assert audit == [], (name, variant, audit)
            per_variant[variant] = {
                "steps": rec.steps,
                "summary": m.summary(),
                "audit": audit,
            }
        out[name] = per_variant

    def live_quota(m, r):
        h = need(*r.act("create_human", lambda: m.create_session("Human")))
        a = need(*r.act("create_a", lambda: m.create_session("HeadlessAgent")))
        main = need(*r.see("main", lambda: m.display_of(h)))
        r.act("grant_one", lambda: m.grant(h, a, main, VIEW, 10))
        r.act("grant_two", lambda: m.grant(h, a, main, VIEW, 10))
        r.see("summary_before", lambda: m.summary())
        r.act("grant_third_live", lambda: m.grant(h, a, main, VIEW, 10))
        r.see("summary_after", lambda: m.summary())

    run_probe(
        "live_capability_quota",
        Config(
            max_sessions=4,
            max_displays=1,
            display_memory_units=6,
            memory_budget_units=6,
            max_delegation_depth=3,
            max_ttl_ticks=10,
            max_capabilities=2,
        ),
        live_quota,
    )

    def sessions_quota(m, r):
        h = need(*r.act("create_human", lambda: m.create_session("Human")))
        a = need(*r.act("create_a", lambda: m.create_session("HeadlessAgent")))
        r.see("summary_before", lambda: m.summary())
        r.act("create_third_live", lambda: m.create_session("HeadlessAgent"))
        r.see("summary_after", lambda: m.summary())

    run_probe(
        "session_active_quota",
        Config(
            max_sessions=2,
            max_displays=1,
            display_memory_units=6,
            memory_budget_units=6,
            max_delegation_depth=3,
            max_ttl_ticks=10,
            max_capabilities=2,
        ),
        sessions_quota,
    )

    def display_quota(m, r):
        h = need(*r.act("create_human", lambda: m.create_session("Human")))
        a = need(*r.act("create_a", lambda: m.create_session("HeadlessAgent")))
        b = need(*r.act("create_b", lambda: m.create_session("HeadlessAgent")))
        need(*r.act("open_a", lambda: m.open_display(a)))
        r.see("summary_before", lambda: m.summary())
        r.act("open_b_display_limit", lambda: m.open_display(b))
        r.see("summary_after", lambda: m.summary())

    run_probe(
        "display_capacity",
        Config(
            max_sessions=4,
            max_displays=1,
            display_memory_units=6,
            memory_budget_units=6,
            max_delegation_depth=3,
            max_ttl_ticks=10,
            max_capabilities=2,
        ),
        display_quota,
    )

    def memory_quota(m, r):
        h = need(*r.act("create_human", lambda: m.create_session("Human")))
        a = need(*r.act("create_a", lambda: m.create_session("HeadlessAgent")))
        b = need(*r.act("create_b", lambda: m.create_session("HeadlessAgent")))
        need(*r.act("open_a", lambda: m.open_display(a)))
        r.see("summary_before", lambda: m.summary())
        r.act("open_b_memory_limit", lambda: m.open_display(b))
        r.see("summary_after", lambda: m.summary())

    run_probe(
        "memory_budget",
        Config(
            max_sessions=4,
            max_displays=2,
            display_memory_units=6,
            memory_budget_units=6,
            max_delegation_depth=3,
            max_ttl_ticks=10,
            max_capabilities=2,
        ),
        memory_quota,
    )

    def preflight_no_reclaim(m, r):
        # Fill guest session table with H + 7 Closed, then fail a duplicate human
        # create preflight. Preflight must reject before any reclamation mutation.
        h = need(*r.act("create_human", lambda: m.create_session("Human")))
        r.see("main", lambda: m.display_of(h))
        for i in range(7):
            sid = need(
                *r.act(f"create_{i}", lambda: m.create_session("HeadlessAgent"))
            )
            need(*r.act(f"close_{i}", lambda sid=sid: m.close_session(sid, sid)))
        r.see("summary_before", lambda: m.summary())
        r.act("create_human_main_in_use", lambda: m.create_session("Human"))
        r.see("summary_after", lambda: m.summary())
        r.see("closed_snapshot_2", lambda: m.session(2))

    run_probe(
        "preflight_reject_before_reclaim",
        Config(
            max_sessions=8,
            max_displays=1,
            display_memory_units=6,
            memory_budget_units=6,
            max_delegation_depth=3,
            max_ttl_ticks=10,
            max_capabilities=16,
        ),
        preflight_no_reclaim,
    )

    for variant in VARIANTS:
        for probe_name in [
            "live_capability_quota",
            "session_active_quota",
            "display_capacity",
            "memory_budget",
            "preflight_reject_before_reclaim",
        ]:
            assert variant in out[probe_name]
    return out


# --- golden checks ----------------------------------------------------------

def verify_golden(transcripts: dict, generation: dict, exhaustion: dict):
    """Hand-derived expectations from source; fail if the oracle drifts."""

    # 1. long-lived grant
    for variant in VARIANTS:
        expect_ok(transcripts, "long_lived_grants", variant, "use_long_live")
        expect_ok(transcripts, "long_lived_grants", variant, "use_long_after_pressure")
        expect_ok(transcripts, "long_lived_grants", variant, "pressure_grant", 17)
        expect_ok(transcripts, "long_lived_grants", variant, "capability_long_after_pressure")
    expect_ok(transcripts, "long_lived_grants", "ready_host", "capability_2")
    expect_ok(transcripts, "long_lived_grants", "quota_host", "capability_2")
    expect_ok(transcripts, "long_lived_grants", "quota_guest", "capability_2")
    assert find_step(transcripts, "long_lived_grants", "ready_guest", "capability_2")["result"] is None
    expect_err(transcripts, "long_lived_grants", "published_host", "use_b_cap2", "Revoked")
    expect_err(transcripts, "long_lived_grants", "ready_host", "use_b_cap2", "Revoked")
    expect_err(transcripts, "long_lived_grants", "quota_host", "use_b_cap2", "Revoked")
    expect_err(transcripts, "long_lived_grants", "quota_guest", "use_b_cap2", "Revoked")
    expect_err(transcripts, "long_lived_grants", "ready_guest", "use_b_cap2", "CapabilityNotFound")
    expect_err(transcripts, "long_lived_grants", "ready_guest", "revoke_b_cap2", "CapabilityNotFound")
    expect_err(transcripts, "long_lived_grants", "quota_guest", "revoke_b_cap2", "AlreadyRevoked")
    expect_err(transcripts, "long_lived_grants", "ready_host", "revoke_b_cap2", "AlreadyRevoked")
    assert transcripts["long_lived_grants"]["runs"]["ready_guest"]["summary"]["cap_records"] == 16
    assert transcripts["long_lived_grants"]["runs"]["ready_guest"]["summary"]["tombstones"] == 0
    assert transcripts["long_lived_grants"]["runs"]["quota_guest"]["summary"]["cap_records"] == 9
    assert transcripts["long_lived_grants"]["runs"]["quota_guest"]["summary"]["tombstones"] == 8

    # 2. close/retry and compaction
    for variant in VARIANTS:
        expect_err(transcripts, "close_retry", variant, "close_a_faulted", "TeardownIncomplete")
        assert find_step(transcripts, "close_retry", variant, "state_a_faulted")["result"] == "Failed(TeardownIncomplete)"
        assert find_step(transcripts, "close_retry", variant, "display_a_faulted")["result"] == "Held:2"
        assert find_step(transcripts, "close_retry", variant, "memory_faulted")["result"] == 6
        expect_ok(transcripts, "close_retry", variant, "close_a_retry")
        assert find_step(transcripts, "close_retry", variant, "state_a_closed")["result"] == "Closed"
        assert find_step(transcripts, "close_retry", variant, "display_a_after_retry")["result"] == "Free"
        assert find_step(transcripts, "close_retry", variant, "memory_after_retry")["result"] == 0
        expect_err(transcripts, "close_retry", variant, "close_a_again", "AlreadyClosed")
        expect_err(transcripts, "close_retry", variant, "close_never_issued", "SessionNotFound")
        expect_err(transcripts, "close_retry", variant, "open_display_closed_a", "SessionClosed")
        assert find_step(transcripts, "close_retry", variant, "open_b_display_reuse")["result"] == {
            "number": 101,
            "generation": 2,
        }
        assert find_step(transcripts, "close_retry", variant, "old_display_handle")["result"] == "Stale"
        assert find_step(transcripts, "close_retry", variant, "new_display_handle")["result"] == "Owned:3"
        expect_ok(transcripts, "close_retry", variant, "create_i_at_full", 9)
        expect_err(transcripts, "close_retry", variant, "close_session_2", "AlreadyClosed")
        expect_err(transcripts, "close_retry", variant, "open_display_session_2", "SessionClosed")
        assert find_step(transcripts, "close_retry", variant, "state_session_2")["result"] == "Closed"
        assert find_step(transcripts, "close_retry", variant, "state_session_3")["result"] == "Closed"
    assert find_step(transcripts, "close_retry", "ready_host", "snapshot_session_2")["result"] is not None
    assert find_step(transcripts, "close_retry", "ready_guest", "snapshot_session_2")["result"] is None
    assert find_step(transcripts, "close_retry", "ready_guest", "snapshot_session_3")["result"] is not None
    assert find_step(transcripts, "close_retry", "quota_guest", "snapshot_session_3")["result"] is None
    assert find_step(transcripts, "close_retry", "quota_guest", "snapshot_session_8")["result"] is None
    assert transcripts["close_retry"]["runs"]["published_host"]["summary"]["session_records"] == 9
    assert transcripts["close_retry"]["runs"]["ready_guest"]["summary"]["session_records"] == 8
    assert transcripts["close_retry"]["runs"]["quota_guest"]["summary"]["session_records"] == 2

    # 3. epoch expiry
    for variant in VARIANTS:
        expect_ok(transcripts, "epoch_expiry", variant, "use_cap1_before_epoch")
        expect_err(transcripts, "epoch_expiry", variant, "use_cap1_at_epoch", "Expired")
        expect_err(transcripts, "epoch_expiry", variant, "check_a_at_epoch", "Expired")
        expect_err(transcripts, "epoch_expiry", variant, "use_cap2_at_epoch", "Expired")
        expect_err(transcripts, "epoch_expiry", variant, "check_b_at_epoch", "Expired")
    expect_ok(transcripts, "epoch_expiry", "published_host", "pressure_grant", 17)
    expect_ok(transcripts, "epoch_expiry", "ready_host", "pressure_grant", 17)
    expect_ok(transcripts, "epoch_expiry", "quota_host", "pressure_grant", 17)
    expect_ok(transcripts, "epoch_expiry", "ready_guest", "pressure_grant", 17)
    expect_err(transcripts, "epoch_expiry", "quota_guest", "pressure_grant", "CapabilityLimit")
    expect_err(transcripts, "epoch_expiry", "ready_guest", "use_a_cap1_after_pressure", "CapabilityNotFound")
    expect_err(transcripts, "epoch_expiry", "ready_guest", "check_a_after_pressure", "AccessDenied")
    expect_err(transcripts, "epoch_expiry", "quota_guest", "use_a_cap1_after_pressure", "Expired")
    expect_err(transcripts, "epoch_expiry", "quota_guest", "check_a_after_pressure", "Expired")
    expect_err(transcripts, "epoch_expiry", "published_host", "use_a_cap1_after_pressure", "Expired")
    assert find_step(transcripts, "epoch_expiry", "ready_guest", "cap1_after_pressure")["result"] is None
    expect_ok(transcripts, "epoch_expiry", "quota_guest", "cap1_after_pressure")
    expect_ok(transcripts, "epoch_expiry", "quota_guest", "revoke_cap1", 1)
    expect_err(transcripts, "epoch_expiry", "ready_guest", "revoke_cap1", "CapabilityNotFound")
    expect_ok(transcripts, "epoch_expiry", "published_host", "retry_grant", 18)
    expect_ok(transcripts, "epoch_expiry", "ready_guest", "retry_grant", 18)
    expect_ok(transcripts, "epoch_expiry", "quota_guest", "retry_grant", 17)
    expect_err(transcripts, "epoch_expiry", "published_host", "use_a_cap1_final", "Revoked")
    expect_err(transcripts, "epoch_expiry", "ready_guest", "use_a_cap1_final", "CapabilityNotFound")
    expect_err(transcripts, "epoch_expiry", "quota_guest", "use_a_cap1_final", "Revoked")
    expect_err(transcripts, "epoch_expiry", "published_host", "check_a_final", "Revoked")
    expect_err(transcripts, "epoch_expiry", "ready_guest", "check_a_final", "AccessDenied")
    expect_err(transcripts, "epoch_expiry", "quota_guest", "check_a_final", "AccessDenied")
    expect_err(transcripts, "epoch_expiry", "quota_guest", "revoke_cap1_final", "AlreadyRevoked")
    assert find_step(transcripts, "epoch_expiry", "quota_guest", "cap18_final")["result"] is None
    assert find_step(transcripts, "epoch_expiry", "published_host", "cap18_final")["result"] is not None
    assert transcripts["epoch_expiry"]["runs"]["ready_guest"]["summary"]["tombstones"] == 0
    assert transcripts["epoch_expiry"]["runs"]["quota_guest"]["summary"]["tombstones"] == 2

    # 4. slot reuse
    for variant in VARIANTS:
        expect_ok(transcripts, "slot_reuse", variant, "create_i", 9)
        expect_ok(transcripts, "slot_reuse", variant, "grant_17_pressure", 17)
        expect_ok(transcripts, "slot_reuse", variant, "use_new_cap_holder")
        expect_err(
            transcripts,
            "slot_reuse",
            variant,
            "use_a_new_cap_wrong_holder",
            "WrongHolder",
        )
    assert find_step(transcripts, "slot_reuse", "published_host", "snapshot_session_3")["result"] is not None
    assert find_step(transcripts, "slot_reuse", "ready_guest", "snapshot_session_3")["result"] is None
    assert find_step(transcripts, "slot_reuse", "ready_guest", "snapshot_session_4")["result"] is not None
    assert find_step(transcripts, "slot_reuse", "quota_guest", "snapshot_session_4")["result"] is None
    assert find_step(transcripts, "slot_reuse", "published_host", "capability_1")["result"]["revoked"] is True
    assert find_step(transcripts, "slot_reuse", "ready_guest", "capability_1")["result"] is None
    assert find_step(transcripts, "slot_reuse", "quota_guest", "capability_1")["result"]["revoked"] is True
    assert find_step(transcripts, "slot_reuse", "published_host", "capability_9")["result"]["revoked"] is True
    assert find_step(transcripts, "slot_reuse", "ready_guest", "capability_9")["result"]["revoked"] is True
    assert find_step(transcripts, "slot_reuse", "quota_guest", "capability_9")["result"] is None
    expect_err(transcripts, "slot_reuse", "ready_guest", "use_a_cap1", "CapabilityNotFound")
    expect_err(transcripts, "slot_reuse", "ready_guest", "revoke_cap1", "CapabilityNotFound")
    expect_err(transcripts, "slot_reuse", "quota_guest", "use_a_cap1", "Revoked")
    expect_err(transcripts, "slot_reuse", "quota_guest", "revoke_cap1", "AlreadyRevoked")
    expect_err(transcripts, "slot_reuse", "published_host", "use_a_cap1", "Revoked")
    expect_err(transcripts, "slot_reuse", "ready_host", "use_a_cap1", "Revoked")
    expect_err(transcripts, "slot_reuse", "quota_host", "use_a_cap1", "Revoked")
    for variant in ["published_host", "ready_host", "quota_host", "ready_guest"]:
        expect_err(transcripts, "slot_reuse", variant, "use_a_cap9", "Revoked")
    expect_err(transcripts, "slot_reuse", "quota_guest", "use_a_cap9", "Revoked")
    assert transcripts["slot_reuse"]["runs"]["ready_guest"]["summary"]["tombstones"] == 0
    assert transcripts["slot_reuse"]["runs"]["quota_guest"]["summary"]["tombstones"] == 8
    assert transcripts["slot_reuse"]["runs"]["ready_guest"]["summary"]["cap_records"] == 16
    assert transcripts["slot_reuse"]["runs"]["quota_guest"]["summary"]["cap_records"] == 9
    assert transcripts["slot_reuse"]["runs"]["published_host"]["summary"]["cap_records"] == 17
    # RightMissing on the reused-slot handle is expected for grant VIEW + use VIEW? View exists;
    # check exact outcome: use new cap by its holder should succeed, wrong holder fails.

    # 5. tombstone eviction
    for variant in VARIANTS:
        expect_ok(transcripts, "tombstone_eviction", variant, "grant_cycle_24", 24)
        expect_ok(transcripts, "tombstone_eviction", variant, "revoke_cycle_24", 1)
    assert find_step(transcripts, "tombstone_eviction", "published_host", "capability_1_after_24")["result"]["revoked"] is True
    assert find_step(transcripts, "tombstone_eviction", "ready_guest", "capability_1_after_24")["result"] is None
    assert find_step(transcripts, "tombstone_eviction", "quota_guest", "capability_1_after_24")["result"]["revoked"] is True
    assert find_step(transcripts, "tombstone_eviction", "quota_guest", "capability_9_after_24")["result"] is None
    assert find_step(transcripts, "tombstone_eviction", "ready_guest", "capability_9_after_24")["result"]["revoked"] is True
    expect_err(transcripts, "tombstone_eviction", "published_host", "check_c_ambient", "Revoked")
    expect_err(transcripts, "tombstone_eviction", "ready_guest", "check_c_ambient", "AccessDenied")
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "check_c_ambient", "Revoked")
    expect_err(transcripts, "tombstone_eviction", "published_host", "check_a_ambient", "Revoked")
    expect_err(transcripts, "tombstone_eviction", "ready_guest", "check_a_ambient", "Revoked")
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "check_a_ambient", "AccessDenied")
    expect_err(transcripts, "tombstone_eviction", "ready_host", "check_c_ambient", "Revoked")
    expect_err(transcripts, "tombstone_eviction", "quota_host", "check_a_ambient", "Revoked")
    expect_ok(transcripts, "tombstone_eviction", "published_host", "grant_attempt_25", 25)
    expect_ok(transcripts, "tombstone_eviction", "ready_host", "grant_attempt_25", 25)
    expect_ok(transcripts, "tombstone_eviction", "quota_host", "grant_attempt_25", 25)
    expect_ok(transcripts, "tombstone_eviction", "ready_guest", "grant_attempt_25", 25)
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "grant_attempt_25", "CapabilityLimit")
    expect_ok(transcripts, "tombstone_eviction", "published_host", "grant_attempt_26", 26)
    expect_ok(transcripts, "tombstone_eviction", "ready_guest", "grant_attempt_26", 26)
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "grant_attempt_26", "CapabilityLimit")
    assert transcripts["tombstone_eviction"]["runs"]["quota_guest"]["summary"]["next_cap"] == 25
    assert transcripts["tombstone_eviction"]["runs"]["quota_guest"]["summary"]["tombstones"] == 8
    assert transcripts["tombstone_eviction"]["runs"]["quota_guest"]["summary"]["cap_records"] == 16
    assert transcripts["tombstone_eviction"]["runs"]["ready_guest"]["summary"]["cap_records"] == 16
    assert transcripts["tombstone_eviction"]["runs"]["ready_guest"]["summary"]["tombstones"] == 0
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "use_a_cap9_final", "Revoked")
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "revoke_cap9_final", "AlreadyRevoked")
    expect_err(transcripts, "tombstone_eviction", "ready_guest", "use_a_cap9_final", "CapabilityNotFound")
    expect_err(transcripts, "tombstone_eviction", "published_host", "use_a_cap9_final", "Revoked")
    assert find_step(transcripts, "tombstone_eviction", "quota_guest", "capability_25_final")["result"] is None
    assert find_step(transcripts, "tombstone_eviction", "quota_guest", "capability_26_final")["result"] is None

    # final ambients in tombstone scenario
    expect_err(transcripts, "tombstone_eviction", "quota_guest", "check_a_final", "AccessDenied")
    expect_ok(transcripts, "tombstone_eviction", "published_host", "check_a_final")
    expect_ok(transcripts, "tombstone_eviction", "ready_host", "check_a_final")
    expect_ok(transcripts, "tombstone_eviction", "quota_host", "check_a_final")
    expect_ok(transcripts, "tombstone_eviction", "ready_guest", "check_a_final")
    for variant in VARIANTS:
        expect_err(transcripts, "tombstone_eviction", variant, "check_b_final", "Revoked")

    # generation exhaustion (quota only, seeded public config)
    for variant in ["quota_host", "quota_guest"]:
        step = find_generation_step(generation, variant, "create_human_seeded")
        assert step.get("ok") is True and step.get("result") == 1, step
        for i in range(3):
            expect_generation_err(generation, variant, f"create_human_exhausted_{i}", "GenerationExhausted")
            expect_generation_err(generation, variant, f"open_b_exhausted_{i}", "GenerationExhausted")
        assert find_generation_step(generation, variant, "state_b")["result"] == "Live"
        assert find_generation_step(generation, variant, "display_b")["result"] is None
        assert find_generation_step(generation, variant, "memory_after_denials")["result"] == 0
        summary = generation[variant]["summary"]
        assert summary["next_session"] == 4, summary
        assert summary["next_cap"] == 1, summary
        assert summary["fail_start_once"] == 3, summary
    assert generation["published_host"]["unsupported"]

    # exhaustion probes
    for variant in VARIANTS:
        expect_probe_err(exhaustion, "live_capability_quota", variant, "grant_third_live", "CapabilityLimit")
        before = find_probe_step(exhaustion, "live_capability_quota", variant, "summary_before")["result"]
        after = find_probe_step(exhaustion, "live_capability_quota", variant, "summary_after")["result"]
        assert before == after, (variant, before, after)
        expect_probe_err(exhaustion, "session_active_quota", variant, "create_third_live", "SessionLimit")
        before = find_probe_step(exhaustion, "session_active_quota", variant, "summary_before")["result"]
        after = find_probe_step(exhaustion, "session_active_quota", variant, "summary_after")["result"]
        assert before == after, (variant, before, after)
        expect_probe_err(exhaustion, "display_capacity", variant, "open_b_display_limit", "DisplayLimit")
        expect_probe_err(exhaustion, "memory_budget", variant, "open_b_memory_limit", "MemoryBudgetExceeded")
        expect_probe_err(exhaustion, "preflight_reject_before_reclaim", variant, "create_human_main_in_use", "MainDisplayInUse")
        before = find_probe_step(exhaustion, "preflight_reject_before_reclaim", variant, "summary_before")["result"]
        after = find_probe_step(exhaustion, "preflight_reject_before_reclaim", variant, "summary_after")["result"]
        assert before == after, (variant, before, after)
        assert find_probe_step(exhaustion, "preflight_reject_before_reclaim", variant, "closed_snapshot_2")["result"] is not None
    for variant in VARIANTS:
        assert exhaustion["preflight_reject_before_reclaim"][variant]["summary"]["session_records"] == 8


def build_incompatibility_classes() -> list[dict]:
    return [
        {
            "id": "IC-1",
            "class": "snapshot_vs_state_parity",
            "severity": "visible_api_difference",
            "variants": ["ready_guest", "quota_guest"],
            "host": "session(id) retains Some(Closed) snapshot; capability(id) retains full revoked/expired record",
            "guest": "reclaimed Closed session snapshot is None while session_state=Closed and close=AlreadyClosed; reclaimed/tombstoned capability snapshot may be None",
            "security": "fail-closed; no stale authorization",
            "evidence": ["close_retry.snapshot_session_*", "slot_reuse.capability_*"],
        },
        {
            "id": "IC-2",
            "class": "revocation_history_identity_and_denial_codes",
            "severity": "visible_error_taxonomy_difference",
            "variants": ["ready_guest", "quota_guest"],
            "host": "revoked records retained: use=Revoked/WrongHolder, revoke=AlreadyRevoked, capability=Some, ambient retains first_error (often Revoked)",
            "ready_guest": "no revoke identity/tombstone: missing handle use/delegate/revoke=CapabilityNotFound, capability=None, ambient may fall back AccessDenied",
            "quota_guest": "8 tombstones preserve id/holder: use=Revoked/WrongHolder, revoke=AlreadyRevoked for tombstoned handles; capability=None; ambient ignores tombstones and can fall back AccessDenied; retained revoked records still exact",
            "security": "all deny; codes differ and must not be silently unified",
            "evidence": ["long_lived_grants.use_b_cap2", "slot_reuse.use_a_cap1", "tombstone_eviction.check_*_ambient"],
        },
        {
            "id": "IC-3",
            "class": "expired_unrevoked_reclamation_policy",
            "severity": "incompatible_lifetime_policy",
            "variants": ["ready_guest", "quota_guest"],
            "host": "expired unrevoked record retained with full snapshot; use/check=Expired; revocable after expiry; storage unbounded",
            "ready_guest": "expired unrevoked leaf is reclaimable on capability pressure; old handle becomes CapabilityNotFound and ambient may fall back AccessDenied",
            "quota_guest": "expired unrevoked record deliberately retained; no reclaim until revoked; table pressure fails explicit CapabilityLimit",
            "security": "both fail-closed; lifetime/availability and error codes incompatible",
            "evidence": ["epoch_expiry.pressure_grant", "epoch_expiry.capability_1_after_pressure", "epoch_expiry.check_a_after_pressure"],
        },
        {
            "id": "IC-4",
            "class": "revoked_history_capacity_and_eviction",
            "severity": "incompatible_lifetime_policy",
            "variants": ["ready_guest", "quota_guest"],
            "host": "unbounded Vec retains all revoked records",
            "ready_guest": "capacity 16; on pressure reclaims one oldest unreferenced dead leaf (revoked or expired); 25th revoked-cycle grant succeeds",
            "quota_guest": "capacity 16 + 8 tombstones = at most 24 observer-visible revoked IDs when full; 25th grant fails CapabilityLimit pre-mutation; tombstones never evicted; denied grants do not rewrite tombstones; realm may remain capacity-exhausted",
            "security": "explicit fail-closed exhaustion, but quota fails frozen authority fixture expectation of 25th grant; do not merge",
            "evidence": ["tombstone_eviction.grant_attempt_25", "tombstone_eviction.grant_attempt_26", "tombstone_eviction.summary"],
        },
        {
            "id": "IC-5",
            "class": "session_compaction_granularity",
            "severity": "visible_snapshot_retention_difference",
            "variants": ["ready_guest", "quota_guest"],
            "host": "all session records retained",
            "ready_guest": "one first Closed record reclaimed per create at 8-record capacity",
            "quota_guest": "all Closed records compacted on create at 8-record capacity",
            "security": "state/close/require-live parity via monotonic next_session; snapshots differ",
            "evidence": ["close_retry.snapshot_session_3", "slot_reuse.snapshot_session_4"],
        },
        {
            "id": "IC-6",
            "class": "typed_generation_exhaustion_api",
            "severity": "incompatible_public_api",
            "variants": ["quota_host", "quota_guest"],
            "host_published_ready": "no Config.initial_display_generation and no Failure.GenerationExhausted; source uses unchecked u64 + 1 increments; runtime overflow behavior UNKNOWN/unverified",
            "quota": "adds Config.initial_display_generation and Failure.GenerationExhausted; prechecks display generation and next_session/next_cap at u64 MAX before mutation; seeded display exhaustion verified by oracle/static fixture",
            "security": "quota policy is explicit and fail-closed; published/ready lack a typed exhaustion contract, so compatibility cannot be assumed and must not be silently merged",
            "evidence": ["generation_exhaustion", "id_exhaustion_probe (model-only internal seed)"],
        },
        {
            "id": "IC-7",
            "class": "guest_enumeration_gap",
            "severity": "known_api_gap",
            "variants": ["ready_guest", "quota_guest"],
            "host": "capabilities_of(holder) enumerates Vec records",
            "guest": "no Vec-returning capabilities_of; callers inspect known IDs via capability(id)",
            "security": "not a policy bypass; callers must not assume enumeration exists",
            "evidence": ["session_storage.blood doc comments", "source diff"],
        },
        {
            "id": "IC-8",
            "class": "host_refactor_equivalence",
            "severity": "compatible_subject_to_deferred_compile",
            "variants": ["published_host", "ready_host", "quota_host"],
            "observation": "published host vs ready host match on all five transcripts; quota host matches published/ready on all legal in-range operations and differs only at typed generation boundary/API extension",
            "security": "static/model parity only; compiler/VM/native verification deferred",
            "evidence": ["all scenarios runs *.published_host/*.ready_host", "generation_exhaustion"],
        },
    ]


def build_exhaustion_expectations(generation: dict, id_probe: dict) -> dict:
    return {
        "scope": "safe explicit exhaustion expectations from source/oracle; compiler and VM/native execution remain deferred",
        "shared_bounded_guest_limits": {
            "GUEST_MAX_SESSIONS": GUEST_MAX_SESSIONS,
            "GUEST_MAX_PRIVATE_DISPLAYS": 4,
            "GUEST_MAX_DISPLAYS": GUEST_MAX_DISPLAYS,
            "GUEST_MAX_CAPABILITIES": GUEST_MAX_CAPABILITIES,
            "GUEST_MAX_REVOCATION_HISTORY_quota_only": GUEST_MAX_REVOCATION_HISTORY,
        },
        "invariants": [
            "Typed failure before mutation: SessionLimit, CapabilityLimit, DisplayLimit, MemoryBudgetExceeded, MainDisplayInUse, and quota GenerationExhausted leave ids, counters, records, tombstones, memory, and one-shot faults unchanged (verified by oracle probes and static code paths; compile deferred).",
            "Never silently evict revocation history: quota guest stops reclaiming when 8 tombstones are full; further revoked records stay in the 16-record table and capacity fails explicit CapabilityLimit instead of forgetting revoked identity.",
            "Never reuse session/capability identifiers: guest storage may shift/reuse physical slots, but monotonic IDs distinguish new objects; stale handles remain denied or absent.",
            "Never reclaim live/failed sessions, held displays, live capabilities, or referenced lineage parents; ready guest checks unreferenced dead leaves; quota relies reverse creation-order scan for revoked lineage-safe batches.",
            "Reclaim only Closed sessions on pressure; session_state/close/require_live remain Closed/AlreadyClosed/SessionClosed via monotonic issued-id horizon while snapshot query may be None.",
            "Fail closed on ambiguous ambient authorization: absent/tombstoned records never authorize; fallback is AccessDenied or retained first_error; success only through a retained live capability or live owner.",
        ],
        "policy_specific_expectations": {
            "published_host": {
                "storage": "unbounded Vec retention; no storage exhaustion other than configured live quotas",
                "revoked_history": "unbounded snapshots; observer-visible revoked lifetime unbounded",
                "expired_unrevoked": "retained indefinitely; use/check Expired; revocable after expiry",
                "generation_exhaustion": "no typed API check; unchecked source increments; UNKNOWN runtime behavior (gap)",
            },
            "ready_host": {
                "storage": "matches published host retention on all transcript operations",
                "revoked_history": "matches published host",
                "expired_unrevoked": "matches published host",
                "generation_exhaustion": "no typed API check; same unchecked source increments as published; UNKNOWN runtime behavior (gap)",
            },
            "ready_guest": {
                "session_capacity": "8 records; full table reclaims one first Closed on valid create; otherwise SessionLimit; preflight failures reclaim nothing",
                "capability_capacity": "16 records; full table reclaims one unreferenced revoked-or-expired leaf on valid grant/delegate; otherwise CapabilityLimit",
                "revoked_history": "no tombstones; reclaimed handles lose identity (CapabilityNotFound); 25th revoked-cycle grant succeeds after reclaim",
                "expired_unrevoked": "reclaimable under pressure; capability snapshot may become None",
                "generation_exhaustion": "no typed check; same unchecked source increments; UNKNOWN runtime behavior (gap)",
            },
            "quota_host": {
                "storage": "unbounded Vec; storage hooks no-op",
                "revoked_history": "matches published host snapshots/errors for legal IDs",
                "expired_unrevoked": "matches published host retention/Expired/revocable",
                "generation_exhaustion": "typed GenerationExhausted precheck for display generation, next_session, next_cap; Config.initial_display_generation seed; in-range behavior otherwise same as published host",
            },
            "quota_guest": {
                "session_capacity": "8 records; full table compacts all Closed on valid create; preflight failures reclaim nothing",
                "capability_capacity": "16 retained records; full table reclaims revoked records only into up to 8 tombstones; expired-unrevoked retained; if no reclaimable space remains, CapabilityLimit pre-mutation",
                "revoked_history": "bounded observer-visible history at 24 when table filled with revoked (16 retained + 8 tombstones); 25th/26th grants fail CapabilityLimit, next_cap unchanged, tombstones preserved; capacity can remain exhausted because tombstones are never cleared",
                "expired_unrevoked": "retained and observable Expired until explicitly revoked; can fill 16 slots and cause explicit CapabilityLimit",
                "generation_exhaustion": "typed GenerationExhausted before mutation for display generation at MAX and next_session/next_cap at MAX; seeded generation retries preserve ids, memory, display state, and armed display fault",
            },
        },
        "oracle_generation_exhaustion": generation,
        "oracle_internal_id_exhaustion_probe": id_probe,
        "deferred_verification": [
            "No Blood compiler/check/lint, VM/native tests, layout/stack measurement, QEMU/guest boot, promotion, or release claim is made.",
            "Compiled execution must confirm fixture syntax/types, borrow conventions, wrap-vs-trap behavior at u64 boundary for published/ready, and guest layout.",
        ],
    }


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_hashes() -> dict:
    files = [
        PUBLISHED,
        READY_POLICY / "sessions.blood",
        READY_POLICY / "session_policy.blood",
        READY_POLICY / "session_storage.blood",
        QUOTA_POLICY / "sessions.blood",
        QUOTA_POLICY / "session_policy.blood",
        QUOTA_POLICY / "session_storage.blood",
        QUOTA_POLICY / "sessions_storage_tests.blood",
    ]
    return {
        str(path.relative_to(ROOT)): sha256_file(path) for path in files
    }


def write_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    transcripts = run_scenarios()
    generation = generation_exhaustion_runs()
    id_probe = id_exhaustion_probe()
    exhaustion = exhaustion_probes()
    verify_golden(transcripts, generation, exhaustion)
    for variant in ["quota_host", "quota_guest"]:
        for key in [
            "create_session_at_next_session_max",
            "grant_at_next_cap_max",
        ]:
            probe = id_probe[variant][key]
            assert probe["result"] == {"error": "GenerationExhausted"}, probe
            assert probe["unchanged"] is True, probe
            assert id_probe[variant]["audit"] == []
    incompat = build_incompatibility_classes()
    expectations = build_exhaustion_expectations(generation, id_probe)
    document = {
        "schema": "bloodos.team-authority-lifetime.transcripts.v1",
        "scope": "independent Python oracle over published host, authority-ready, and quota-review static sources; no compiler/VM/native/QEMU claim",
        "variants": VARIANTS,
        "input_sha256": input_hashes(),
        "scenarios": transcripts,
        "generation_exhaustion": generation,
        "exhaustion_probes": exhaustion,
        "incompatibility_classes": incompat,
        "exhaustion_expectations": expectations,
    }
    write_json(EVIDENCE / "transcripts.json", document)
    write_json(EVIDENCE / "incompatibilities.json", {
        "schema": "bloodos.team-authority-lifetime.incompatibilities.v1",
        "scope": document["scope"],
        "classes": incompat,
    })
    write_json(EVIDENCE / "exhaustion-expectations.json", {
        "schema": "bloodos.team-authority-lifetime.exhaustion.v1",
        "scope": document["scope"],
        "expectations": expectations,
        "generation_exhaustion": generation,
        "oracle_internal_id_exhaustion_probe": id_probe,
    })
    summary = {
        "scenarios": {name: sorted(data["runs"].keys()) for name, data in transcripts.items()},
        "incompatibility_classes": [item["id"] + ":" + item["class"] for item in incompat],
        "quota_guest_tombstones": transcripts["tombstone_eviction"]["runs"]["quota_guest"]["summary"]["tombstones"],
        "all_audits_clean": True,
        "evidence_files": [
            "evidence/transcripts.json",
            "evidence/incompatibilities.json",
            "evidence/exhaustion-expectations.json",
        ],
    }
    (EVIDENCE / "oracle.txt").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
