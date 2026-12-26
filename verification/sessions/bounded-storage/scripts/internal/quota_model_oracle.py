#!/usr/bin/env python3
"""Lightweight independent model check for packaged quota_release Blood delta.

Python-only differential oracle for the published host Realm, compiled runtime
GuestRealm baseline, and frozen quota-reclamation GuestRealm. No Blood compiler,
scopes, QEMU, Git writes, external scratch, or waits. Writes evidence under
portable lane evidence only.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from dataclasses import dataclass, replace
from pathlib import Path

WORK = Path(__file__).resolve().parents[2]
EVIDENCE = WORK / "evidence"

U64_MAX = (1 << 64) - 1
GUEST_MAX_SESSIONS = 8
GUEST_MAX_DISPLAYS = 5
GUEST_MAX_CAPABILITIES = 16
GUEST_MAX_REVOCATION_HISTORY = 8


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
class Rights:
    view: bool = False
    input: bool = False
    share: bool = False
    delegate: bool = False

    def empty(self) -> bool:
        return not (self.view or self.input or self.share or self.delegate)

    def has(self, right: str) -> bool:
        return {
            "View": self.view,
            "Input": self.input,
            "Share": self.share,
            "Delegate": self.delegate,
        }[right]

    def subset_of(self, parent: "Rights") -> bool:
        return (
            (not self.view or parent.view)
            and (not self.input or parent.input)
            and (not self.share or parent.share)
            and (not self.delegate or parent.delegate)
        )


@dataclass(frozen=True)
class Display:
    number: int
    generation: int


@dataclass(frozen=True)
class Session:
    id: int
    kind: str
    state: str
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
    rights: Rights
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


@dataclass
class Store:
    config: Config
    host: bool
    quota: bool
    clock: int = 0
    next_session: int = 1
    next_cap: int = 1
    sessions: list[Session] | None = None
    displays: list[DisplayRecord] | None = None
    caps: list[Capability] | None = None
    memory_used: int = 0
    fail_start_once: int | None = None
    fail_teardown_once: int | None = None
    tombstones: list[tuple[int, int]] | None = None

    def __post_init__(self):
        self.sessions = [] if self.sessions is None else self.sessions
        self.displays = [] if self.displays is None else self.displays
        self.caps = [] if self.caps is None else self.caps
        if self.tombstones is None:
            self.tombstones = []

    @property
    def session_capacity(self) -> int:
        return U64_MAX if self.host else GUEST_MAX_SESSIONS

    @property
    def display_capacity(self) -> int:
        return U64_MAX if self.host else GUEST_MAX_DISPLAYS

    @property
    def cap_capacity(self) -> int:
        return U64_MAX if self.host else GUEST_MAX_CAPABILITIES

    def reclaim_sessions(self):
        if self.host or not self.quota:
            return
        kept = [s for s in self.sessions if s.state != "Closed"]
        self.sessions[:] = kept

    def reclaim_caps(self):
        if self.host or not self.quota:
            return
        # Reverse scan, bounded tombstones, shifts preserve creation order.
        for idx in range(len(self.caps) - 1, -1, -1):
            if len(self.tombstones) >= GUEST_MAX_REVOCATION_HISTORY:
                break
            c = self.caps[idx]
            if c.revoked:
                self.tombstones.append((c.id, c.holder))
                del self.caps[idx]

    def tombstone(self, cid: int) -> int | None:
        if not self.quota:
            return None
        for i, holder in self.tombstones:
            if i == cid:
                return holder
        return None

    # --- Policy helpers mirrored from quota session_policy.blood ---
    def session_was_issued(self, sid: int) -> bool:
        return sid >= 1 and sid < self.next_session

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

    def require_live_session(self, sid: int) -> int:
        idx = self.find_session(sid)
        if idx is None:
            if self.session_was_issued(sid):
                fail("SessionClosed")
            fail("SessionNotFound")
        state = self.sessions[idx].state
        if state == "Live":
            return idx
        if state == "Closed":
            fail("SessionClosed")
        fail("SessionFailed")

    def active_session_count(self) -> int:
        return sum(1 for s in self.sessions if s.state != "Closed")

    def active_agent_display_count(self) -> int:
        return sum(
            1
            for d in self.displays
            if d.number != self.config.main_display and d.state in ("Owned", "Held")
        )

    def expected_memory_used(self) -> int:
        return sum(
            self.config.display_memory_units
            for d in self.displays
            if d.number != self.config.main_display and d.state in ("Owned", "Held")
        )

    def active_capability_count(self) -> int:
        return sum(
            1 for c in self.caps if not c.revoked and self.clock < c.expires_at
        )

    def display_record_for_handle(self, display: Display) -> int | None:
        di = self.find_display(display.number)
        if di is None or self.displays[di].generation != display.generation:
            return None
        return di

    def checked_expiry(self, ttl: int) -> int:
        if ttl == 0 or ttl > self.config.max_ttl_ticks:
            fail("InvalidTtl")
        if self.clock > U64_MAX - ttl:
            fail("ExpiryOverflow")
        return self.clock + ttl

    def missing_cap_failure(self, actor: int, cid: int) -> str:
        holder = self.tombstone(cid)
        if holder is None:
            return "CapabilityNotFound"
        return "WrongHolder" if holder != actor else "Revoked"

    def missing_revoke_failure(self, cid: int) -> str:
        return "AlreadyRevoked" if self.tombstone(cid) is not None else "CapabilityNotFound"

    def validate_display_owner(self, owner: int, display: Display) -> int:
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

    def validate_cap_record(self, c: Capability):
        if c.revoked:
            fail("Revoked")
        if self.clock >= c.expires_at:
            fail("Expired")
        if c.depth == 0 or c.rights.empty():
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
        if not c.rights.has(right):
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
        ci = self.find_cap(cid)
        if ci is None:
            return True
        return self.caps[ci].revoked

    def is_display_owner_actor(self, actor: int, display: Display) -> bool:
        di = self.display_record_for_handle(display)
        if di is None:
            return False
        rec = self.displays[di]
        return rec.state in ("Owned", "Held") and rec.owner == actor

    def revoke_session_capabilities(self, session: int, display: Display | None):
        for i, c in enumerate(self.caps):
            if c.holder == session or c.issuer == session or (
                display is not None and c.display == display
            ):
                self.caps[i] = replace(c, revoked=True)
        changed = True
        while changed:
            changed = False
            for j, rec in enumerate(self.caps):
                if not rec.revoked and rec.parent is not None and self.cap_is_revoked(rec.parent):
                    self.caps[j] = replace(rec, revoked=True)
                    changed = True

    def mark_session_failed(self, idx: int, display: Display | None, reason: str):
        session = self.sessions[idx].id
        self.revoke_session_capabilities(session, display)
        self.sessions[idx] = replace(
            self.sessions[idx], state="Failed", reason=reason
        )

    def audit(self) -> list[str]:
        issues: list[str] = []
        for i in range(len(self.sessions)):
            for j in range(i + 1, len(self.sessions)):
                if self.sessions[i].id == self.sessions[j].id:
                    issues.append("DuplicateSessionId")
        if self.active_session_count() > self.config.max_sessions:
            issues.append("SessionCapacityExceeded")
        if len(self.sessions) > self.session_capacity:
            issues.append("SessionCapacityExceeded")
        for i in range(len(self.displays)):
            for j in range(i + 1, len(self.displays)):
                if self.displays[i].number == self.displays[j].number:
                    issues.append("DuplicateDisplayNumber")
        if self.active_agent_display_count() > self.config.max_displays:
            issues.append("DisplayCapacityExceeded")
        if len(self.displays) > self.display_capacity:
            issues.append("DisplayCapacityExceeded")
        if (
            self.expected_memory_used() != self.memory_used
            or self.memory_used > self.config.memory_budget_units
        ):
            issues.append("MemoryAccounting")
        for sess in self.sessions:
            expected_mem = (
                self.config.display_memory_units
                if sess.display is not None
                and sess.display.number != self.config.main_display
                else 0
            )
            if sess.memory_units != expected_mem:
                issues.append("MemoryAccounting")
            if sess.state == "Closed" and sess.display is not None:
                issues.append("SessionDisplayMismatch")
            elif sess.state == "Failed":
                if sess.reason == "DisplayStartFailed" and sess.display is not None:
                    issues.append("SessionDisplayMismatch")
                if sess.reason == "TeardownIncomplete" and sess.display is None:
                    issues.append("HeldDisplayStateMismatch")
            elif sess.state == "Live" and sess.kind == "Human":
                if sess.display is None or sess.display.number != self.config.main_display:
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
                if sess.kind == "Human" and rec.number != self.config.main_display:
                    issues.append("DisplayOwnerMismatch")
                if sess.kind == "HeadlessAgent" and rec.number == self.config.main_display:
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
        if self.active_capability_count() > self.config.max_capabilities:
            issues.append("CapabilityLimitExceeded")
        if len(self.caps) > self.cap_capacity:
            issues.append("CapabilityLimitExceeded")
        for c in self.caps:
            if (
                c.depth == 0
                or c.depth > self.config.max_delegation_depth
                or c.rights.empty()
                or c.expires_at <= c.created_at
            ):
                issues.append("CapabilityShape")
            if c.parent is not None:
                pi = self.find_cap(c.parent)
                if pi is None:
                    issues.append("CapabilityLineage")
                else:
                    p = self.caps[pi]
                    if c.depth != p.depth + 1 or c.display != p.display or c.issuer != p.holder:
                        issues.append("CapabilityLineage")
                    if not c.rights.subset_of(p.rights):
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

    # --- Public operations mirrored from session_policy.blood ---
    def check_preconditions(self):
        cfg = self.config
        if cfg.max_ttl_ticks == 0 or cfg.display_memory_units == 0:
            fail("InvalidConfig")
        if cfg.first_agent_display <= cfg.main_display:
            fail("InvalidConfig")
        if cfg.max_displays > 0 and cfg.first_agent_display > U64_MAX - (cfg.max_displays - 1):
            fail("InvalidConfig")
        if cfg.max_displays > self.display_capacity - 1:
            fail("InvalidConfig")

    @classmethod
    def create(cls, config: Config, host: bool, quota: bool) -> "Store":
        s = cls(config=config, host=host, quota=quota)
        s.check_preconditions()
        gen = config.initial_display_generation if quota else 0
        s.displays.append(DisplayRecord(config.main_display, gen, "Free", None))
        for offset in range(config.max_displays):
            s.displays.append(
                DisplayRecord(config.first_agent_display + offset, gen, "Free", None)
            )
        return s

    def tick(self):
        if self.clock == U64_MAX:
            fail("ClockOverflow")
        self.clock += 1

    def advance(self, ticks: int):
        if ticks > U64_MAX - self.clock:
            fail("ClockOverflow")
        self.clock += ticks

    def session(self, sid: int) -> Session | None:
        si = self.find_session(sid)
        return None if si is None else self.sessions[si]

    def session_state(self, sid: int) -> str | None:
        si = self.find_session(sid)
        if si is not None:
            return self.sessions[si].state
        if self.session_was_issued(sid):
            return "Closed"
        return None

    def create_session(self, kind: str) -> int:
        if self.active_session_count() >= self.config.max_sessions:
            fail("SessionLimit")
        if self.quota and self.next_session == U64_MAX:
            fail("GenerationExhausted")
        main_di = None
        if kind == "Human":
            di = self.find_display(self.config.main_display)
            if di is None:
                fail("DisplayNotFound")
            rec = self.displays[di]
            if rec.state == "Free":
                if self.quota and rec.generation == U64_MAX:
                    fail("GenerationExhausted")
                main_di = di
            else:
                fail("MainDisplayInUse")
        if len(self.sessions) >= self.session_capacity:
            self.reclaim_sessions()
        if len(self.sessions) >= self.session_capacity:
            fail("SessionLimit")
        sid = self.next_session
        self.next_session += 1
        display = None
        if main_di is not None:
            rec = self.displays[main_di]
            if self.quota:
                if rec.generation == U64_MAX:
                    fail("GenerationExhausted")
                gen = rec.generation + 1
            else:
                gen = (rec.generation + 1) & U64_MAX
            self.displays[main_di] = replace(rec, generation=gen, state="Owned", owner=sid)
            display = Display(rec.number, gen)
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
            gen = rec.generation + 1
        else:
            gen = (rec.generation + 1) & U64_MAX
        self.displays[free_di] = replace(rec, generation=gen, state="Owned", owner=sid)
        self.memory_used += cost
        display = Display(rec.number, gen)
        self.sessions[si] = replace(self.sessions[si], display=display, memory_units=cost)
        return display

    def close_session(self, actor: int, target: int):
        ti = self.find_session(target)
        if ti is None:
            if self.session_was_issued(target):
                fail("AlreadyClosed")
            fail("SessionNotFound")
        sess = self.sessions[ti]
        if sess.state == "Closed":
            fail("AlreadyClosed")
        if actor != target:
            ai = self.require_live_session(actor)
            if self.sessions[ai].kind != "Human":
                fail("NotAuthorized")
            if sess.kind == "Human":
                fail("NotAuthorized")
        display = sess.display
        di = None
        if display is not None:
            di = self.find_display(display.number)
            if di is None:
                fail("DisplayNotFound")
        self.revoke_session_capabilities(target, display)
        if display is not None:
            faulted = False
            if self.fail_teardown_once == target:
                faulted = True
                self.fail_teardown_once = None
            if faulted:
                rec = self.displays[di]
                self.displays[di] = replace(rec, state="Held", owner=target)
                self.sessions[ti] = replace(
                    self.sessions[ti], state="Failed", reason="TeardownIncomplete"
                )
                fail("TeardownIncomplete")
            if display.number != self.config.main_display:
                units = self.sessions[ti].memory_units
                if self.memory_used >= units:
                    self.memory_used -= units
                else:
                    self.memory_used = 0
                self.sessions[ti] = replace(self.sessions[ti], memory_units=0)
            rec = self.displays[di]
            self.displays[di] = replace(rec, state="Free")
            self.sessions[ti] = replace(self.sessions[ti], display=None)
        self.sessions[ti] = replace(self.sessions[ti], state="Closed")

    def grant(
        self,
        owner: int,
        target: int,
        display: Display,
        rights: Rights,
        ttl: int,
    ) -> int:
        self.require_live_session(owner)
        self.validate_display_owner(owner, display)
        self.require_live_session(target)
        if target == owner:
            fail("InvalidTarget")
        if rights.empty():
            fail("InvalidRights")
        expires_at = self.checked_expiry(ttl)
        if self.config.max_delegation_depth == 0:
            fail("DelegationDepthExceeded")
        if self.active_capability_count() >= self.config.max_capabilities:
            fail("CapabilityLimit")
        if self.quota and self.next_cap == U64_MAX:
            fail("GenerationExhausted")
        if len(self.caps) >= self.cap_capacity:
            self.reclaim_caps()
        if len(self.caps) >= self.cap_capacity:
            fail("CapabilityLimit")
        cid = self.next_cap
        self.next_cap += 1
        self.caps.append(
            Capability(
                id=cid,
                parent=None,
                issuer=owner,
                holder=target,
                display=display,
                rights=rights,
                depth=1,
                created_at=self.clock,
                expires_at=expires_at,
                revoked=False,
            )
        )
        return cid

    def delegate(
        self,
        actor: int,
        parent: int,
        target: int,
        rights: Rights,
        ttl: int,
    ) -> int:
        self.require_live_session(actor)
        pi = self.find_cap(parent)
        if pi is None:
            fail(self.missing_cap_failure(actor, parent))
        pcap = self.caps[pi]
        if pcap.holder != actor:
            fail("WrongHolder")
        self.authorize_cap(pcap, "Delegate")
        self.require_live_session(target)
        if target == actor:
            fail("InvalidTarget")
        if rights.empty():
            fail("InvalidRights")
        if not rights.subset_of(pcap.rights):
            fail("RightsEscalation")
        if pcap.depth >= self.config.max_delegation_depth:
            fail("DelegationDepthExceeded")
        depth = pcap.depth + 1
        requested_expiry = self.checked_expiry(ttl)
        expires_at = min(requested_expiry, pcap.expires_at)
        if self.active_capability_count() >= self.config.max_capabilities:
            fail("CapabilityLimit")
        if self.quota and self.next_cap == U64_MAX:
            fail("GenerationExhausted")
        if len(self.caps) >= self.cap_capacity:
            self.reclaim_caps()
        if len(self.caps) >= self.cap_capacity:
            fail("CapabilityLimit")
        cid = self.next_cap
        self.next_cap += 1
        self.caps.append(
            Capability(
                id=cid,
                parent=parent,
                issuer=actor,
                holder=target,
                display=pcap.display,
                rights=rights,
                depth=depth,
                created_at=self.clock,
                expires_at=expires_at,
                revoked=False,
            )
        )
        return cid

    def revoke(self, actor: int, cid: int) -> int:
        self.require_live_session(actor)
        ci = self.find_cap(cid)
        if ci is None:
            fail(self.missing_revoke_failure(cid))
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
            for j in range(len(self.caps)):
                rec = self.caps[j]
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
            return
        first_error = None
        for c in self.caps:
            if c.holder == actor and c.display == display:
                try:
                    self.authorize_cap(c, right)
                    return
                except Failure as e:
                    if first_error is None:
                        first_error = e.kind
        fail(first_error if first_error is not None else "AccessDenied")

    def use_capability(self, actor: int, cid: int, right: str) -> Display:
        self.require_live_session(actor)
        ci = self.find_cap(cid)
        if ci is None:
            fail(self.missing_cap_failure(actor, cid))
        c = self.caps[ci]
        if c.holder != actor:
            fail("WrongHolder")
        return self.authorize_cap(c, right)

    def capability(self, cid: int) -> Capability | None:
        ci = self.find_cap(cid)
        return None if ci is None else self.caps[ci]

    def display_status(self, display: Display) -> str:
        di = self.find_display(display.number)
        if di is None:
            return "Stale"
        rec = self.displays[di]
        if rec.generation != display.generation:
            return "Stale"
        if rec.state == "Free":
            return "Free"
        if rec.state == "Owned":
            return f"Owned:{rec.owner}"
        return f"Held:{rec.owner}"


def new_store(cfg: Config, host: bool, quota: bool) -> Store:
    return Store.create(cfg, host, quota)


def expect_fail(fn, kind: str):
    try:
        fn()
    except Failure as e:
        assert e.kind == kind, f"expected {kind}, got {e.kind}"
        return
    raise AssertionError(f"expected failure {kind}, got success")


def outcome(fn):
    try:
        return ("ok", fn())
    except Failure as e:
        return ("err", e.kind)


def fixture_tombstone_retention() -> str:
    cfg = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=20,
        max_capabilities=16,
    )
    r = new_store(cfg, True, True)
    g = new_store(cfg, False, True)
    human = r.create_session("Human")
    ghuman = g.create_session("Human")
    a = r.create_session("HeadlessAgent")
    ga = g.create_session("HeadlessAgent")
    b = r.create_session("HeadlessAgent")
    gb = g.create_session("HeadlessAgent")
    c = r.create_session("HeadlessAgent")
    ghead = g.create_session("HeadlessAgent")
    assert human == ghuman and a == ga and b == gb and c == ghead
    main = r.displays[0]
    main = Display(main.number, main.generation)
    gmain_rec = g.displays[0]
    gmain = Display(gmain_rec.number, gmain_rec.generation)
    assert main == gmain
    for j in range(16):
        target, gtarget = (b, gb) if j < 8 else (a, ga)
        rc = r.grant(human, target, main, Rights(view=True), 20)
        gc = g.grant(ghuman, gtarget, gmain, Rights(view=True), 20)
        assert rc == gc == j + 1
        assert r.revoke(human, rc) == 1
        assert g.revoke(ghuman, gc) == 1
    assert len(g.caps) == 16 and len(r.caps) == 16 and g.tombstones == []
    r17 = r.grant(human, b, main, Rights(view=True), 20)
    g17 = g.grant(ghuman, gb, gmain, Rights(view=True), 20)
    assert r17 == g17 == 17
    assert [t[0] for t in g.tombstones] == [16, 15, 14, 13, 12, 11, 10, 9]
    assert [c.id for c in g.caps] == [1, 2, 3, 4, 5, 6, 7, 8, 17]
    assert r.capability(9) is not None and g.capability(9) is None
    assert r.capability(1) is not None and g.capability(1) is not None
    assert r.capability(17) == g.capability(17)
    assert outcome(lambda: r.use_capability(a, 9, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.use_capability(ga, 9, "View")) == ("err", "Revoked")
    assert outcome(lambda: r.use_capability(b, 9, "View")) == ("err", "WrongHolder")
    assert outcome(lambda: g.use_capability(gb, 9, "View")) == ("err", "WrongHolder")
    assert outcome(lambda: r.revoke(human, 9)) == ("err", "AlreadyRevoked")
    assert outcome(lambda: g.revoke(ghuman, 9)) == ("err", "AlreadyRevoked")
    assert outcome(lambda: r.delegate(a, 9, b, Rights(view=True), 20)) == ("err", "Revoked")
    assert outcome(lambda: g.delegate(ga, 9, gb, Rights(view=True), 20)) == ("err", "Revoked")
    assert outcome(lambda: r.check(a, main, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.check(ga, gmain, "View")) == ("err", "AccessDenied")
    assert r.revoke(human, r17) == 1
    assert g.revoke(ghuman, g17) == 1
    for k in range(18, 25):
        rc = r.grant(human, b, main, Rights(view=True), 20)
        gc = g.grant(ghuman, gb, gmain, Rights(view=True), 20)
        assert rc == gc == k
        assert r.revoke(human, rc) == 1
        assert g.revoke(ghuman, gc) == 1
    assert len(g.caps) == 16 and len(g.tombstones) == 8
    assert r.active_capability_count() == 0 and g.active_capability_count() == 0
    assert r.grant(human, b, main, Rights(view=True), 20) == 25
    assert outcome(lambda: g.grant(ghuman, gb, gmain, Rights(view=True), 20)) == (
        "err",
        "CapabilityLimit",
    )
    assert r.grant(human, b, main, Rights(view=True), 20) == 26
    assert outcome(lambda: g.grant(ghuman, gb, gmain, Rights(view=True), 20)) == (
        "err",
        "CapabilityLimit",
    )
    assert g.active_capability_count() == 0
    for tid in range(9, 17):
        assert r.capability(tid) is not None
        assert g.capability(tid) is None
        assert outcome(lambda tid=tid: g.use_capability(ga, tid, "View")) == (
            "err",
            "Revoked",
        )
        assert outcome(lambda tid=tid: g.revoke(ghuman, tid)) == (
            "err",
            "AlreadyRevoked",
        )
    assert outcome(lambda: r.check(a, main, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.check(ga, gmain, "View")) == ("err", "AccessDenied")
    assert r.audit() == [] and g.audit() == []
    return "PASS model tombstone retention beyond history fail-closed"


def fixture_stale_expired_reuse() -> str:
    cfg = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=6,
        max_delegation_depth=2,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    r = new_store(cfg, True, True)
    g = new_store(cfg, False, True)
    human = r.create_session("Human")
    ghuman = g.create_session("Human")
    a = r.create_session("HeadlessAgent")
    ga = g.create_session("HeadlessAgent")
    main = Display(99, r.displays[0].generation)
    gmain = Display(99, g.displays[0].generation)
    assert main == gmain
    for j in range(16):
        assert r.grant(human, a, main, Rights(view=True), 1) == j + 1
        assert g.grant(ghuman, ga, gmain, Rights(view=True), 1) == j + 1
    r.advance(1)
    g.advance(1)
    assert r.active_capability_count() == 0 and g.active_capability_count() == 0
    assert r.revoke(human, 1) == 1 and g.revoke(ghuman, 1) == 1
    r17 = r.grant(human, a, main, Rights(view=True), 20)
    g17 = g.grant(ghuman, ga, gmain, Rights(view=True), 20)
    assert r17 == g17 == 17
    assert r.capability(1) is not None and g.capability(1) is None
    assert r.capability(2) == g.capability(2)
    assert r.capability(17) == g.capability(17)
    assert outcome(lambda: r.use_capability(a, 1, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.use_capability(ga, 1, "View")) == ("err", "Revoked")
    assert outcome(lambda: r.use_capability(a, 2, "View")) == ("err", "Expired")
    assert outcome(lambda: g.use_capability(ga, 2, "View")) == ("err", "Expired")
    assert r.revoke(human, 2) == 1 and g.revoke(ghuman, 2) == 1
    r18 = r.grant(human, a, main, Rights(view=True), 20)
    g18 = g.grant(ghuman, ga, gmain, Rights(view=True), 20)
    assert r18 == g18 == 18
    assert r.capability(2) is not None and g.capability(2) is None
    assert r.capability(3) == g.capability(3)
    assert r.capability(18) == g.capability(18)
    assert outcome(lambda: r.use_capability(a, 2, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.use_capability(ga, 2, "View")) == ("err", "Revoked")
    assert outcome(lambda: r.use_capability(a, 3, "View")) == ("err", "Expired")
    assert outcome(lambda: g.use_capability(ga, 3, "View")) == ("err", "Expired")
    assert outcome(lambda: r.revoke(human, 2)) == ("err", "AlreadyRevoked")
    assert outcome(lambda: g.revoke(ghuman, 2)) == ("err", "AlreadyRevoked")
    assert r.audit() == [] and g.audit() == []
    r.advance(20)
    g.advance(20)
    assert outcome(lambda: r.use_capability(a, r17, "View")) == ("err", "Expired")
    assert outcome(lambda: g.use_capability(ga, g17, "View")) == ("err", "Expired")
    assert outcome(lambda: r.use_capability(a, r18, "View")) == ("err", "Expired")
    assert outcome(lambda: g.use_capability(ga, g18, "View")) == ("err", "Expired")
    assert outcome(lambda: r.check(a, main, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.check(ga, gmain, "View")) == ("err", "Expired")
    assert r.audit() == [] and g.audit() == []
    return "PASS model stale expired slot reuse denial"


def fixture_generation_exhaustion() -> str:
    cfg = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=12,
        max_delegation_depth=2,
        max_ttl_ticks=10,
        max_capabilities=8,
        initial_display_generation=U64_MAX - 1,
    )
    r = new_store(cfg, True, True)
    g = new_store(cfg, False, True)
    human = r.create_session("Human")
    ghuman = g.create_session("Human")
    assert human == ghuman
    main = Display(99, r.displays[0].generation)
    gmain = Display(99, g.displays[0].generation)
    assert main == gmain and main.generation == U64_MAX
    r.close_session(human, human)
    g.close_session(ghuman, ghuman)
    for _ in range(3):
        assert outcome(lambda: r.create_session("Human")) == ("err", "GenerationExhausted")
        assert outcome(lambda: g.create_session("Human")) == ("err", "GenerationExhausted")
    assert r.active_session_count() == 0 and g.active_session_count() == 0
    assert r.display_status(main) == "Free" and g.display_status(gmain) == "Free"
    a = r.create_session("HeadlessAgent")
    ga = g.create_session("HeadlessAgent")
    assert a == ga == 2
    pd = r.open_display(a)
    gpd = g.open_display(ga)
    assert pd == gpd and pd.generation == U64_MAX
    r.close_session(a, a)
    g.close_session(ga, ga)
    b = r.create_session("HeadlessAgent")
    gb = g.create_session("HeadlessAgent")
    assert b == gb == 3
    for _ in range(3):
        assert outcome(lambda: r.open_display(b)) == ("err", "GenerationExhausted")
        assert outcome(lambda: g.open_display(gb)) == ("err", "GenerationExhausted")
        assert r.sessions[-1].display is None and g.sessions[-1].display is None
        assert r.memory_used == 0 and g.memory_used == 0
    assert r.active_agent_display_count() == 0 and g.active_agent_display_count() == 0
    assert r.display_status(pd) == "Free" and g.display_status(gpd) == "Free"
    r.fail_start_once = b
    g.fail_start_once = gb
    assert outcome(lambda: r.open_display(b)) == ("err", "GenerationExhausted")
    assert outcome(lambda: g.open_display(gb)) == ("err", "GenerationExhausted")
    assert r.session_state(b) == g.session_state(gb) == "Live"
    assert r.audit() == [] and g.audit() == []
    return "PASS model generation exhaustion preserves ids/memory"


def fixture_failed_teardown_churn() -> str:
    cfg = Config(
        max_sessions=8,
        max_displays=2,
        display_memory_units=6,
        memory_budget_units=12,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    r = new_store(cfg, True, True)
    g = new_store(cfg, False, True)
    human = r.create_session("Human")
    ghuman = g.create_session("Human")
    victim = r.create_session("HeadlessAgent")
    gvictim = g.create_session("HeadlessAgent")
    watcher = r.create_session("HeadlessAgent")
    gwatcher = g.create_session("HeadlessAgent")
    assert human == ghuman and victim == gvictim and watcher == gwatcher
    main = Display(99, r.displays[0].generation)
    gmain = Display(99, g.displays[0].generation)
    vd = r.open_display(victim)
    gvd = g.open_display(gvictim)
    assert main == gmain and vd == gvd
    for j in range(10):
        rc = r.grant(human, watcher, main, Rights(view=True), 30)
        gc = g.grant(ghuman, gwatcher, gmain, Rights(view=True), 30)
        assert rc == gc == j + 1
        assert r.revoke(human, rc) == 1
        assert g.revoke(ghuman, gc) == 1
    cap_held = r.grant(human, victim, main, Rights(view=True), 30)
    gcap_held = g.grant(ghuman, gvictim, gmain, Rights(view=True), 30)
    cap_disp = r.grant(victim, watcher, vd, Rights(view=True), 30)
    gcap_disp = g.grant(gvictim, gwatcher, gvd, Rights(view=True), 30)
    assert cap_held == gcap_held == 11
    assert cap_disp == gcap_disp == 12
    r.fail_teardown_once = victim
    g.fail_teardown_once = gvictim
    assert outcome(lambda: r.close_session(victim, victim)) == ("err", "TeardownIncomplete")
    assert outcome(lambda: g.close_session(gvictim, gvictim)) == (
        "err",
        "TeardownIncomplete",
    )
    assert r.session_state(victim) == g.session_state(gvictim) == "Failed"
    assert r.display_status(vd) == f"Held:{victim}"
    assert g.display_status(gvd) == f"Held:{gvictim}"
    assert r.memory_used == 6 and g.memory_used == 6
    for k in range(13, 17):
        rc = r.grant(human, watcher, main, Rights(view=True), 30)
        gc = g.grant(ghuman, gwatcher, gmain, Rights(view=True), 30)
        assert rc == gc == k
        assert r.revoke(human, rc) == 1
        assert g.revoke(ghuman, gc) == 1
    r17 = r.grant(human, watcher, main, Rights(view=True), 30)
    g17 = g.grant(ghuman, gwatcher, gmain, Rights(view=True), 30)
    assert r17 == g17 == 17
    assert [t[0] for t in g.tombstones] == [16, 15, 14, 13, 12, 11, 10, 9]
    assert r.capability(cap_held) is not None and g.capability(gcap_held) is None
    assert r.capability(cap_disp) is not None and g.capability(gcap_disp) is None
    assert outcome(lambda: r.use_capability(watcher, cap_disp, "View")) == (
        "err",
        "Revoked",
    )
    assert outcome(lambda: g.use_capability(gwatcher, gcap_disp, "View")) == (
        "err",
        "Revoked",
    )
    assert outcome(lambda: r.revoke(human, cap_held)) == ("err", "AlreadyRevoked")
    assert outcome(lambda: g.revoke(ghuman, gcap_held)) == ("err", "AlreadyRevoked")
    assert outcome(lambda: r.check(watcher, vd, "View")) == ("err", "Revoked")
    assert outcome(lambda: g.check(gwatcher, gvd, "View")) == ("err", "AccessDenied")
    assert r.session_state(victim) == g.session_state(gvictim) == "Failed"
    assert r.session_state(victim) == g.session_state(gvictim)
    assert r.memory_used == 6 and g.memory_used == 6
    assert r.audit() == [] and g.audit() == []
    r.close_session(victim, victim)
    g.close_session(gvictim, gvictim)
    assert r.display_status(vd) == "Free" and g.display_status(gvd) == "Free"
    assert r.memory_used == 0 and g.memory_used == 0
    assert r.session_state(victim) == g.session_state(gvictim) == "Closed"
    nvd = r.open_display(watcher)
    gnvd = g.open_display(gwatcher)
    assert nvd == gnvd == Display(101, 2)
    assert r.display_status(vd) == "Stale" and g.display_status(gvd) == "Stale"
    assert r.audit() == [] and g.audit() == []
    r.close_session(watcher, watcher)
    g.close_session(gwatcher, gwatcher)
    assert r.memory_used == 0 and g.memory_used == 0
    assert r.audit() == [] and g.audit() == []
    return "PASS model failed teardown survives tombstone churn"


def fixture_host_baseline_parity() -> str:
    for seed in range(120):
        rnd = random.Random(seed)
        cfg = Config(
            max_sessions=rnd.choice([2, 4, 6, 8]),
            max_displays=rnd.choice([1, 2, 3, 4]),
            display_memory_units=6,
            memory_budget_units=rnd.choice([6, 12, 24]),
            max_delegation_depth=rnd.choice([1, 2, 3]),
            max_ttl_ticks=20,
            max_capabilities=rnd.choice([2, 4, 8, 16]),
        )
        a = new_store(cfg, True, False)
        b = new_store(cfg, True, True)
        for _ in range(180):
            op = rnd.randrange(9)
            sids = [s.id for s in a.sessions]
            live = [s.id for s in a.sessions if s.state == "Live"]
            owner = [s.id for s in a.sessions if s.kind == "Human" and s.state == "Live"]
            disp = [Display(d.number, d.generation) for d in a.displays]
            cids = [c.id for c in a.caps]
            args = None
            fn = None
            if op == 0:
                args = (rnd.choice(["HeadlessAgent", "Human"]),)
                fn = "create_session"
            elif op == 1 and live:
                args = (rnd.choice(live),)
                fn = "open_display"
            elif op == 2 and sids and live:
                args = (rnd.choice(live), rnd.choice(sids))
                fn = "close_session"
            elif op == 3 and owner and live:
                args = (rnd.choice(owner), rnd.choice(live), rnd.choice(disp), Rights(view=True, delegate=True), rnd.randint(1, 20))
                fn = "grant"
            elif op == 4 and cids and live:
                args = (rnd.choice(live), rnd.choice(cids), rnd.choice(live), Rights(view=True), rnd.randint(1, 20))
                fn = "delegate"
            elif op == 5 and cids and live:
                args = (rnd.choice(live), rnd.choice(cids))
                fn = "revoke"
            elif op == 6 and live and disp:
                args = (rnd.choice(live), rnd.choice(disp), rnd.choice(["View", "Input", "Share", "Delegate"]))
                fn = "check"
            elif op == 7 and cids and live:
                args = (rnd.choice(live), rnd.choice(cids), rnd.choice(["View", "Input"]))
                fn = "use_capability"
            elif op == 8:
                args = (rnd.randint(0, 3),)
                fn = "advance"
            else:
                continue
            ra = outcome(lambda: getattr(a, fn)(*args))
            rb = outcome(lambda: getattr(b, fn)(*args))
            assert ra == rb, (seed, op, fn, args, ra, rb)
        assert a.audit() == [] and b.audit() == []
    return "PASS model host quota matches published host baseline (120x180)"


def fixture_guest_audit_churn() -> str:
    for seed in range(160):
        rnd = random.Random(1000 + seed)
        cfg = Config(
            max_sessions=rnd.choice([2, 4, 6, 8]),
            max_displays=rnd.choice([1, 2, 3, 4]),
            display_memory_units=6,
            memory_budget_units=rnd.choice([6, 12, 24]),
            max_delegation_depth=rnd.choice([1, 2, 3]),
            max_ttl_ticks=20,
            max_capabilities=rnd.choice([2, 4, 8, 16]),
        )
        g = new_store(cfg, False, True)
        for _ in range(180):
            op = rnd.randrange(10)
            sids = [s.id for s in g.sessions]
            live = [s.id for s in g.sessions if s.state == "Live"]
            owner = [s.id for s in g.sessions if s.kind == "Human" and s.state == "Live"]
            disp = [Display(d.number, d.generation) for d in g.displays]
            cids = [c.id for c in g.caps]
            try:
                if op == 0:
                    g.create_session(rnd.choice(["HeadlessAgent", "Human"]))
                elif op == 1 and live:
                    g.open_display(rnd.choice(live))
                elif op == 2 and sids:
                    g.close_session(rnd.choice(live or sids), rnd.choice(sids))
                elif op == 3 and owner and live:
                    g.grant(rnd.choice(owner), rnd.choice(live), rnd.choice(disp), Rights(view=True, delegate=True), rnd.randint(1, 20))
                elif op == 4 and cids and live:
                    g.delegate(rnd.choice(live), rnd.choice(cids), rnd.choice(live), Rights(view=True), rnd.randint(1, 20))
                elif op == 5 and cids and live:
                    g.revoke(rnd.choice(live), rnd.choice(cids))
                elif op == 6 and live and disp:
                    g.check(rnd.choice(live), rnd.choice(disp), rnd.choice(["View", "Input", "Share", "Delegate"]))
                elif op == 7 and cids and live:
                    g.use_capability(rnd.choice(live), rnd.choice(cids), rnd.choice(["View", "Input"]))
                elif op == 8:
                    g.tick()
                elif op == 9:
                    g.advance(rnd.randint(0, 3))
            except Failure:
                pass
            assert g.audit() == [], (seed, g.audit())
    return "PASS model guest random churn audit-clean (160x180)"


def assert_not_accepted(label: str, fn, expected: str):
    res = outcome(fn)
    assert res[0] == "err", f"accidental acceptance after eviction: {label} -> {res}"
    assert res[1] == expected, f"{label}: expected {expected}, got {res}"
    return res


def fixture_reject_acceptance_after_eviction() -> str:
    """Explicitly reject any accidental success on evicted/tombstoned handles."""
    # 1. Tombstoned revoked capabilities (9..16 evicted from 16-record table).
    cfg = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=20,
        max_capabilities=16,
    )
    r = new_store(cfg, True, True)
    g = new_store(cfg, False, True)
    human = r.create_session("Human")
    ghuman = g.create_session("Human")
    a = r.create_session("HeadlessAgent")
    ga = g.create_session("HeadlessAgent")
    b = r.create_session("HeadlessAgent")
    gb = g.create_session("HeadlessAgent")
    main = Display(99, r.displays[0].generation)
    gmain = Display(99, g.displays[0].generation)
    for j in range(16):
        target, gtarget = (b, gb) if j < 8 else (a, ga)
        assert r.grant(human, target, main, Rights(view=True), 20) == j + 1
        assert g.grant(ghuman, gtarget, gmain, Rights(view=True), 20) == j + 1
        assert r.revoke(human, j + 1) == 1
        assert g.revoke(ghuman, j + 1) == 1
    assert r.grant(human, b, main, Rights(view=True), 20) == 17
    assert g.grant(ghuman, gb, gmain, Rights(view=True), 20) == 17
    assert g.tombstones and all(cid >= 9 for cid, _ in g.tombstones)
    for cid in range(9, 17):
        assert g.capability(cid) is None
        assert_not_accepted(f"tombstone use holder {cid}",
                            lambda cid=cid: g.use_capability(ga, cid, "View"), "Revoked")
        assert_not_accepted(f"tombstone use other {cid}",
                            lambda cid=cid: g.use_capability(gb, cid, "View"), "WrongHolder")
        assert_not_accepted(f"tombstone delegate {cid}",
                            lambda cid=cid: g.delegate(ga, cid, gb, Rights(view=True), 20), "Revoked")
        assert_not_accepted(f"tombstone revoke {cid}",
                            lambda cid=cid: g.revoke(ghuman, cid), "AlreadyRevoked")
        assert_not_accepted(f"tombstone ambient {cid}",
                            lambda cid=cid: g.check(ga, gmain, "View"), "AccessDenied")
    # 2. Reclaimed closed session handles keep Closed state but reject mutation.
    cfg_s = Config(
        max_sessions=8,
        max_displays=2,
        display_memory_units=6,
        memory_budget_units=12,
        max_delegation_depth=2,
        max_ttl_ticks=20,
        max_capabilities=8,
    )
    rs = new_store(cfg_s, True, True)
    gs = new_store(cfg_s, False, True)
    first_h = rs.create_session("HeadlessAgent")
    first_g = gs.create_session("HeadlessAgent")
    rs.close_session(first_h, first_h)
    gs.close_session(first_g, first_g)
    for _ in range(1, 12):
        assert rs.create_session("HeadlessAgent") is not None
        assert gs.create_session("HeadlessAgent") is not None
        alive_h = [s.id for s in rs.sessions if s.state == "Live"]
        alive_g = [s.id for s in gs.sessions if s.state == "Live"]
        if alive_h:
            rs.close_session(alive_h[-1], alive_h[-1])
            gs.close_session(alive_g[-1], alive_g[-1])
    assert gs.session_state(first_g) == "Closed"
    assert gs.session(first_g) is None
    assert_not_accepted("reclaimed session close",
                        lambda: gs.close_session(first_g, first_g), "AlreadyClosed")
    assert_not_accepted("reclaimed session open_display",
                        lambda: gs.open_display(first_g), "SessionClosed")
    assert_not_accepted("reclaimed session grant",
                        lambda: gs.grant(first_g, first_g, Display(101, 0), Rights(view=True), 5),
                        "SessionClosed")
    # 3. Reclaimed revoked expired capability handle rejects stale operations.
    cfg_e = Config(
        max_sessions=4,
        max_displays=1,
        display_memory_units=6,
        memory_budget_units=6,
        max_delegation_depth=2,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    re = new_store(cfg_e, True, True)
    ge = new_store(cfg_e, False, True)
    he = re.create_session("Human")
    ghe = ge.create_session("Human")
    ae = re.create_session("HeadlessAgent")
    gae = ge.create_session("HeadlessAgent")
    me = Display(99, re.displays[0].generation)
    gme = Display(99, ge.displays[0].generation)
    for j in range(16):
        assert re.grant(he, ae, me, Rights(view=True), 1) == j + 1
        assert ge.grant(ghe, gae, gme, Rights(view=True), 1) == j + 1
    re.advance(1)
    ge.advance(1)
    assert re.revoke(he, 1) == 1 and ge.revoke(ghe, 1) == 1
    assert re.grant(he, ae, me, Rights(view=True), 20) == 17
    assert ge.grant(ghe, gae, gme, Rights(view=True), 20) == 17
    assert ge.capability(1) is None
    assert_not_accepted("reclaimed expired use",
                        lambda: ge.use_capability(gae, 1, "View"), "Revoked")
    assert_not_accepted("reclaimed expired delegate",
                        lambda: ge.delegate(gae, 1, ghe, Rights(view=True), 20), "Revoked")
    assert_not_accepted("reclaimed expired revoke",
                        lambda: ge.revoke(ghe, 1), "AlreadyRevoked")
    unprivileged = ge.create_session("HeadlessAgent")
    assert_not_accepted("reclaimed expired ambient",
                        lambda: ge.check(unprivileged, gme, "View"), "AccessDenied")
    assert r.audit() == [] and g.audit() == []
    assert rs.audit() == [] and gs.audit() == []
    assert re.audit() == [] and ge.audit() == []
    return "PASS model rejects accidental acceptance after eviction (session/cap/tombstone)"


def run_fixtures() -> list[str]:
    return [
        fixture_host_baseline_parity(),
        fixture_guest_audit_churn(),
        fixture_tombstone_retention(),
        fixture_stale_expired_reuse(),
        fixture_generation_exhaustion(),
        fixture_failed_teardown_churn(),
        fixture_reject_acceptance_after_eviction(),
    ]


if __name__ == "__main__":
    lines = run_fixtures()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    text = "\n".join(
        lines
        + [
            "SCOPE lightweight Python model oracle only; not Blood compiler/VM/native or boot verification",
        ]
    ) + "\n"
    (EVIDENCE / "model-check.txt").write_text(text, encoding="utf-8")
    print(text, end="")
