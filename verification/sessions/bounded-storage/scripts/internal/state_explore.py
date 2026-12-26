#!/usr/bin/env python3
"""Independent bounded state exploration + minimal distinguishing traces.

Runs a deterministic bounded BFS over interleavings for five source-model
variants (published_host, ready_host, ready_guest, quota_host, quota_guest),
checks denial poststate and stale-handle safety on every explored transition,
and records the first (shortest within each bounded seed BFS) distinguishing
trace per variant pair. Also evaluates six new curated interleaving regression
traces beyond IC-1..IC-8.

No Blood compiler/VM/native/QEMU execution. Python model only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import deque
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LEVEL = HERE.parent
sys.path.insert(0, str(HERE))
from state_model import (  # noqa: E402
    MUTATING_ERRORS,
    VARIANTS,
    Model,
    Result,
    apply_action,
    default_config,
)

ROOT = LEVEL.parents[3]
VARIANTS_ORDER = [
    "published_host",
    "ready_host",
    "ready_guest",
    "quota_host",
    "quota_guest",
]
HOST_VARIANTS = ["published_host", "ready_host", "quota_host"]


def json_ready(value: Any) -> Any:
    if isinstance(value, tuple):
        return [json_ready(v) for v in value]
    if isinstance(value, list):
        return [json_ready(v) for v in value]
    if isinstance(value, dict):
        return {str(k): json_ready(v) for k, v in value.items()}
    return value


def result_json(r: Result) -> dict[str, Any]:
    return json_ready(r.as_json())


def sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---- safety / stale-handle probes --------------------------------------
STALE_CACHE: dict[str, tuple[int, list[str]]] = {}


def probe_stale_handles(m: Model) -> tuple[int, list[str]]:
    """Probe stale/retired handles for fail-closed behavior.

    Returns (number_of_probed_operations, invariant_violations).
    Cached by full internal state key.
    """
    key = m.key()
    cached = STALE_CACHE.get(key)
    if cached is not None:
        return cached
    pm = m.clone()  # probes must never mutate the explored state
    checks = 0
    issues: list[str] = []
    # All issued session ids ever visible as raw ids below next_session.
    session_ids = list(range(1, max(1, pm.next_session)))
    cap_ids = list(range(1, max(1, pm.next_cap)))
    live_sessions: list[int] = []
    for sid in session_ids:
        si = pm.find_session_index(sid)
        if si is not None and pm.sessions[si]["state"] == "Live":
            live_sessions.append(sid)
        st = pm.session_state(sid).value
        if st == "Closed":
            checks += 2
            r = pm.open_display(sid)
            if r.ok:
                issues.append(f"closed session {sid} open_display succeeded")
            r = pm.close_session(sid, sid)
            if r.ok:
                issues.append(f"closed session {sid} close succeeded")
            checks += 1
            # Reclaimed/closed sessions must never act as live capability actors.
            for cap in cap_ids:
                r = pm.use_capability(sid, cap, "view")
                if r.ok:
                    issues.append(f"closed session {sid} used cap {cap}")
                checks += 1
        elif isinstance(st, str) and st.startswith("Failed:"):
            checks += 1
            r = pm.open_display(sid)
            if r.ok:
                issues.append(f"failed session {sid} open_display succeeded")
    # Display handles: every configured number at generations 0..max seen.
    for rec in pm.displays:
        number = rec["number"]
        current_gen = rec["generation"]
        gens = {current_gen, max(0, current_gen - 1), 0}
        for gen in sorted(gens):
            handle = (number, gen)
            status = pm.display_status(handle).value
            if status == "Stale" or status == "Free":
                for actor in live_sessions:
                    checks += 1
                    r = pm.check(actor, handle, "view")
                    if r.ok:
                        issues.append(
                            f"stale/free display {handle} check succeeded for {actor}"
                        )
                # Owner grant attempts on stale/free handles must fail.
                if len(live_sessions) >= 1:
                    for actor in live_sessions[:4]:
                        target = live_sessions[0] if live_sessions[0] != actor else (
                            live_sessions[1] if len(live_sessions) > 1 else None
                        )
                        if target is None:
                            continue
                        checks += 1
                        r = pm.grant(actor, target, handle, ("view",), 1)
                        if r.ok:
                            issues.append(
                                f"grant on stale/free display {handle} succeeded"
                            )
    # Cap handles: revoked/expired/missing/tombstoned never grant use/delegate/revoke.
    tomb_ids = {t["id"] for t in pm.tombstones}
    for cid in cap_ids:
        c = pm.capability(cid).value
        if c is not None and not c["revoked"] and pm.clock < c["expires_at"]:
            continue
        for actor in live_sessions:
            checks += 1
            r = pm.use_capability(actor, cid, "view")
            if r.ok:
                issues.append(f"dead/missing cap {cid} use succeeded for {actor}")
            checks += 1
            r = pm.use_capability(actor, cid, "delegate")
            if r.ok:
                issues.append(
                    f"dead/missing cap {cid} delegate-right use succeeded for {actor}"
                )
        if c is None or c["revoked"]:
            # Missing or revoked handle must not be revocable; expired-unrevoked
            # is intentionally revocable by the source policy.
            for actor in live_sessions:
                checks += 1
                r = pm.revoke(actor, cid)
                if r.ok:
                    issues.append(f"revoked/missing cap {cid} revoke succeeded for {actor}")
        # Tombstones must never share an id with a retained record.
        if c is not None and cid in tomb_ids:
            issues.append(f"tombstone id {cid} still present in cap table")
    # Verify every retained cap with live lineage targets a current owned display.
    for c in pm.caps:
        if c["revoked"] or pm.clock >= c["expires_at"]:
            continue
        status = pm.display_status(c["display"]).value
        if not status.startswith("Owned:"):
            issues.append(f"live cap {c['id']} targets non-owned display {status}")
    STALE_CACHE[key] = (checks, issues)
    return checks, issues


def validate_step(model: Model, action: dict[str, Any], before_key: str, result: Result) -> tuple[bool, list[str]]:
    """Poststate/stale/safety verification for a single applied action."""
    issues: list[str] = []
    post_ok = True
    op = action["op"]
    if op in {
        "tick",
        "advance",
        "fail_next_display_start",
        "fail_next_teardown",
        "create_session",
        "open_display",
        "close_session",
        "grant",
        "delegate",
        "revoke",
        "use_capability",
        "check",
    } and not result.ok:
        if result.error not in MUTATING_ERRORS:
            post_ok = model.key() == before_key
            if not post_ok:
                issues.append(f"denied mutation {op} changed state ({result.error})")
        else:
            if result.error == "TeardownIncomplete":
                target = action["target"]
                if model.session_state(target).value != "Failed:TeardownIncomplete":
                    issues.append("teardown fault did not mark Failed:TeardownIncomplete")
                disp = model.display_of(target).value
                if disp is None or model.display_status(disp).value != f"Held:{target}":
                    issues.append("teardown fault did not leave Held display")
            elif result.error == "DisplayStartFailed":
                target = action["session"]
                if model.session_state(target).value != "Failed:DisplayStartFailed":
                    issues.append("display-start fault did not mark Failed:DisplayStartFailed")
                if model.display_of(target).value is not None:
                    issues.append("display-start fault left display assigned")
    if result.ok:
        if op == "use_capability":
            cap = model.capability(action["cap"]).value
            if cap is None:
                issues.append("successful use of absent cap")
            else:
                if cap["holder"] != action["actor"]:
                    issues.append("successful use wrong holder")
                if cap["revoked"]:
                    issues.append("successful use revoked cap")
                if model.clock >= cap["expires_at"]:
                    issues.append("successful use expired cap")
                if action["right"] not in cap["rights"]:
                    issues.append("successful use missing right")
                if (cap["display"][0], cap["display"][1]) != result.value:
                    issues.append("successful use returned wrong display handle")
            st = model.display_status(result.value).value
            if not st.startswith("Owned:"):
                issues.append(f"successful use returned non-owned display {st}")
        elif op == "check" and result.ok:
            h = tuple(action["display"])
            st = model.display_status(h).value
            if not st.startswith("Owned:"):
                issues.append(f"successful check on non-owned display {st}")
        elif op == "open_display" and result.ok:
            st = model.display_status(result.value).value
            if st != f"Owned:{action['session']}":
                issues.append(f"open_display returned {st}")
        elif op == "close_session" and result.ok:
            target = action["target"]
            if model.session_state(target).value != "Closed":
                issues.append("close_session did not mark Closed")
            if model.display_of(target).value is not None:
                issues.append("close_session left display on session")
        elif op == "revoke" and result.ok:
            cap = model.capability(action["cap"]).value
            if cap is None or not cap["revoked"]:
                issues.append("revoke did not mark target revoked")
        elif op in ("grant", "delegate") and result.ok:
            cap = model.capability(result.value).value
            if cap is None or cap["revoked"]:
                issues.append("grant/delegate did not install live cap")
            elif model.clock >= cap["expires_at"]:
                issues.append("grant/delegate installed expired cap")
    audit = model.audit().value
    if audit != []:
        issues.append("audit violations: " + ",".join(sorted(set(audit))))
    return post_ok, issues


# ---- observation for variant distinction --------------------------------
def observation(model: Model, hist_sessions: set[int], hist_caps: set[int], hist_displays: set[tuple[int, int]]) -> dict[str, Any]:
    counters = {
        "now": model.clock,
        "next_session": model.next_session,
        "next_cap": model.next_cap,
        "memory_used": model.memory_used,
        "active_capabilities": model.active_capability_count(),
        "active_sessions": model.active_session_count(),
        "active_displays": model.active_agent_display_count(),
        "cap_records": len(model.caps),
        "session_records": len(model.sessions),
        "tombstones": len(model.tombstones),
    }
    sessions = {}
    for sid in sorted(hist_sessions):
        sessions[str(sid)] = {
            "session": model.session(sid).value,
            "session_state": model.session_state(sid).value,
            "display_of": model.display_of(sid).value,
        }
    caps = {str(cid): model.capability(cid).value for cid in sorted(hist_caps)}
    displays = {}
    for num, gen in sorted(hist_displays):
        displays[f"{num}:{gen}"] = model.display_status((num, gen)).value
    # Denial probes: all live actors against all known caps (view/use) and
    # historical display handles (ambient check). This keeps denial-code
    # differences (Revoked/WrongHolder/CapabilityNotFound/Expired/AccessDenied)
    # observable without mutating state.
    live_actors = []
    for sid in sorted(hist_sessions):
        si = model.find_session_index(sid)
        if si is not None and model.sessions[si]["state"] == "Live":
            live_actors.append(sid)
    use_probes = {}
    check_probes = {}
    for actor in live_actors:
        for cid in sorted(hist_caps):
            r = model.use_capability(actor, cid, "view")
            use_probes[f"{actor}:{cid}:view"] = result_json(r)
        for handle in sorted(hist_displays):
            r = model.check(actor, handle, "view")
            check_probes[f"{actor}:{handle[0]}:{handle[1]}:view"] = result_json(r)
    return {
        "counters": counters,
        "audit": model.audit().value,
        "sessions": sessions,
        "caps": caps,
        "displays": displays,
        "use_probes": use_probes,
        "check_probes": check_probes,
    }


def diff_observations(obs_a: dict[str, Any], obs_b: dict[str, Any], limit: int = 12) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []

    def walk(a: Any, b: Any, path: str) -> None:
        if len(diffs) >= limit:
            return
        if type(a) != type(b):
            diffs.append({"path": path, "a": a, "b": b})
            return
        if isinstance(a, dict):
            for key in sorted(set(a) | set(b)):
                if key not in a:
                    diffs.append({"path": f"{path}.{key}", "a": "<missing>", "b": b[key]})
                elif key not in b:
                    diffs.append({"path": f"{path}.{key}", "a": a[key], "b": "<missing>"})
                else:
                    walk(a[key], b[key], f"{path}.{key}")
                if len(diffs) >= limit:
                    return
            return
        if isinstance(a, list):
            if a != b:
                diffs.append({"path": path, "a": a, "b": b})
            return
        if a != b:
            diffs.append({"path": path, "a": a, "b": b})

    walk(obs_a, obs_b, "")
    return diffs


# ---- builder / runner ---------------------------------------------------
class Builder:
    """Build concrete action traces with a reference model for stable ids."""

    def __init__(self, config: dict[str, Any], variant: str = "published_host"):
        self.config = config
        self.model = Model(variant, config)
        self.actions: list[dict[str, Any]] = []

    def act(self, action: dict[str, Any]) -> Result:
        self.actions.append(json_ready(action))
        return self.model.apply(action)

    def create(self, kind: str) -> int:
        r = self.act({"op": "create_session", "kind": kind})
        assert r.ok, (action_str(self.actions[-1]), r)
        return r.value

    def open_display(self, session: int) -> tuple[int, int]:
        r = self.act({"op": "open_display", "session": session})
        assert r.ok, (action_str(self.actions[-1]), r)
        return r.value

    def close(self, actor: int, target: int) -> Result:
        return self.act({"op": "close_session", "actor": actor, "target": target})

    def grant(self, owner: int, target: int, display: tuple[int, int], rights: tuple[str, ...], ttl: int) -> int:
        r = self.act(
            {
                "op": "grant",
                "owner": owner,
                "target": target,
                "display": display,
                "rights": list(rights),
                "ttl": ttl,
            }
        )
        assert r.ok, (action_str(self.actions[-1]), r)
        return r.value

    def delegate(self, actor: int, parent: int, target: int, rights: tuple[str, ...], ttl: int) -> int:
        r = self.act(
            {
                "op": "delegate",
                "actor": actor,
                "parent": parent,
                "target": target,
                "rights": list(rights),
                "ttl": ttl,
            }
        )
        assert r.ok, (action_str(self.actions[-1]), r)
        return r.value

    def revoke(self, actor: int, cap: int) -> Result:
        return self.act({"op": "revoke", "actor": actor, "cap": cap})

    def display_of(self, sid: int) -> tuple[int, int]:
        r = self.model.display_of(sid)
        assert r.ok and r.value is not None
        return r.value


def action_str(action: dict[str, Any]) -> str:
    return json.dumps(action, sort_keys=True, separators=(",", ":"))


def execute_actions(
    variant: str, config: dict[str, Any], actions: list[dict[str, Any]]
) -> dict[str, Any]:
    m = Model(variant, config)
    hist_sessions: set[int] = set()
    hist_caps: set[int] = set()
    hist_displays: set[tuple[int, int]] = set()
    steps = []
    post_checks = 0
    audit_checks = 0
    stale_checks = 0
    all_issues: list[str] = []
    for idx, action in enumerate(actions):
        before = m.key()
        res, _ = apply_action(m, action)
        post_ok, issues = validate_step(m, action, before, res)
        post_checks += 1
        audit_checks += 1
        stale_n, stale_issues = probe_stale_handles(m)
        stale_checks += stale_n
        issues = issues + stale_issues
        if issues:
            all_issues.extend(f"step{idx}:{issue}" for issue in issues)
        # update history from result and current state
        if res.ok:
            if action["op"] == "create_session":
                hist_sessions.add(res.value)
            elif action["op"] in ("grant", "delegate"):
                hist_caps.add(res.value)
            elif action["op"] == "open_display":
                hist_displays.add(tuple(res.value))
            elif action["op"] == "create_session" and res.value:
                d = m.display_of(res.value).value
                if d is not None:
                    hist_displays.add(tuple(d))
        if action["op"] == "create_session" and res.ok:
            d = m.display_of(res.value).value
            if d is not None:
                hist_displays.add(tuple(d))
        steps.append(
            {
                "action": action,
                "result": result_json(res),
                "denial_poststate_ok": post_ok,
            }
        )
    # ensure histories cover all models known ids for observations
    for sid in range(1, max(1, m.next_session)):
        hist_sessions.add(sid)
    for cid in range(1, max(1, m.next_cap)):
        hist_caps.add(cid)
    obs = observation(m, hist_sessions, hist_caps, hist_displays)
    return {
        "variant": variant,
        "steps": steps,
        "final_observation": obs,
        "counters": obs["counters"],
        "issues": all_issues,
        "poststate_checks": post_checks,
        "audit_checks": audit_checks,
        "stale_handle_probes": stale_checks,
        "hist_sessions": sorted(hist_sessions),
        "hist_caps": sorted(hist_caps),
        "hist_displays": [list(h) for h in sorted(hist_displays)],
    }


# ---- bounded BFS seeds --------------------------------------------------
def make_seed_definitions() -> list[dict[str, Any]]:
    seeds = []

    # Seed A: close / revoke / expiry / fault-retry / display reuse interleavings.
    cfg_a = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=10,
        max_capabilities=8,
    )
    b = Builder(cfg_a)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    da = b.open_display(a)
    cap1 = b.grant(h, bb, main, ("view", "input", "share", "delegate"), 8)
    cap2 = b.grant(a, bb, da, ("view",), 4)
    cap3 = b.delegate(bb, cap1, c, ("view",), 8)
    pool_a = [
        {"op": "fail_next_teardown", "session": a},
        {"op": "fail_next_display_start", "session": bb},
        {"op": "fail_next_display_start", "session": c},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "close_session", "actor": h, "target": a},
        {"op": "close_session", "actor": bb, "target": a},
        {"op": "close_session", "actor": h, "target": h},
        {"op": "close_session", "actor": bb, "target": bb},
        {"op": "open_display", "session": bb},
        {"op": "open_display", "session": a},
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "revoke", "actor": a, "cap": cap2},
        {"op": "revoke", "actor": bb, "cap": cap2},
        {"op": "revoke", "actor": h, "cap": cap2},
        {"op": "revoke", "actor": bb, "cap": cap3},
        {"op": "advance", "ticks": 4},
    ]
    seeds.append(
        {
            "name": "close_revoke_reuse_fault",
            "config": cfg_a,
            "setup": b.actions,
            "pool": pool_a,
            "max_depth": 4,
            "max_states": 220,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "main": main, "da": da},
        }
    )

    # Seed B: delegated expiry + capacity pressure + revoke/retry interleaving.
    cfg_b = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    b = Builder(cfg_b)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    cap1 = b.grant(h, a, main, ("view", "input", "share", "delegate"), 4)
    cap2 = b.delegate(a, cap1, bb, ("view",), 4)
    for _ in range(14):
        b.grant(h, a, main, ("view",), 20)
    pool_b = [
        {"op": "advance", "ticks": 4},
        {"op": "advance", "ticks": 1},
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "revoke", "actor": a, "cap": cap1},
        {"op": "revoke", "actor": bb, "cap": cap2},
        {"op": "grant", "owner": h, "target": c, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "grant", "owner": h, "target": c, "display": main, "rights": ["view"], "ttl": 1},
        {"op": "delegate", "actor": a, "parent": cap1, "target": c, "rights": ["view"], "ttl": 20},
        {"op": "delegate", "actor": bb, "parent": cap2, "target": c, "rights": ["view"], "ttl": 20},
        {"op": "revoke", "actor": h, "cap": 3},
        {"op": "close_session", "actor": bb, "target": bb},
        {"op": "close_session", "actor": a, "target": a},
    ]
    seeds.append(
        {
            "name": "delegated_expiry_pressure",
            "config": cfg_b,
            "setup": b.actions,
            "pool": pool_b,
            "max_depth": 4,
            "max_states": 220,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "main": main},
        }
    )

    # Seed C1: first revoked batch pressure; first-fill tombstone order.
    cfg_c = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    b = Builder(cfg_c)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    for cid in range(1, 17):
        target = c if cid <= 8 else a
        got = b.grant(h, target, main, ("view",), 20)
        assert got == cid
    for cid in range(1, 9):
        assert b.revoke(h, cid).ok
    pool_c1 = [
        {"op": "grant", "owner": h, "target": bb, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "revoke", "actor": h, "cap": 9},
        {"op": "revoke", "actor": h, "cap": 1},
        {"op": "advance", "ticks": 1},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "grant", "owner": h, "target": c, "display": main, "rights": ["view"], "ttl": 20},
    ]
    seeds.append(
        {
            "name": "old_tombstone_batch_pressure",
            "config": cfg_c,
            "setup": b.actions,
            "pool": pool_c1,
            "max_depth": 3,
            "max_states": 180,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "main": main},
        }
    )

    # Seed C2: saturation after first tombstone fill; later revoked retained.
    b = Builder(cfg_c)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    for cid in range(1, 17):
        target = c if cid <= 8 else a
        assert b.grant(h, target, main, ("view",), 20) == cid
    for cid in range(1, 9):
        assert b.revoke(h, cid).ok
    pressure = b.grant(h, bb, main, ("view",), 20)
    assert pressure == 17
    for cid in range(9, 17):
        assert b.revoke(h, cid).ok
    for expected in range(18, 25):
        got = b.grant(h, bb, main, ("view",), 20)
        assert got == expected, (expected, got)
    pool_c2 = [
        {"op": "grant", "owner": h, "target": a, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "grant", "owner": h, "target": bb, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "revoke", "actor": h, "cap": 9},
        {"op": "revoke", "actor": h, "cap": 1},
        {"op": "use_capability", "actor": a, "cap": 9, "right": "view"},
        {"op": "use_capability", "actor": bb, "cap": 9, "right": "view"},
        {"op": "check", "actor": a, "display": main, "right": "view"},
        {"op": "check", "actor": c, "display": main, "right": "view"},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "advance", "ticks": 1},
    ]
    seeds.append(
        {
            "name": "first_batch_tombstone_saturation",
            "config": cfg_c,
            "setup": b.actions,
            "pool": pool_c2,
            "max_depth": 3,
            "max_states": 180,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "main": main},
        }
    )

    # Seed D: failed/closed session table pressure + preflight no-reclaim + stale handles.
    cfg_d = default_config(
        max_sessions=8,
        max_displays=2,
        memory_budget_units=12,
        max_delegation_depth=3,
        max_ttl_ticks=10,
        max_capabilities=8,
    )
    b = Builder(cfg_d)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    b.act({"op": "fail_next_display_start", "session": a})
    assert not b.act({"op": "open_display", "session": a}).ok
    bb = b.create("HeadlessAgent")
    db = b.open_display(bb)
    b.act({"op": "fail_next_teardown", "session": bb})
    assert not b.close(bb, bb).ok
    c = b.create("HeadlessAgent")
    b.close(c, c)
    d = b.create("HeadlessAgent")
    b.close(d, d)
    e = b.create("HeadlessAgent")
    b.close(e, e)
    f = b.create("HeadlessAgent")
    g = b.create("HeadlessAgent")
    pool_d = [
        {"op": "create_session", "kind": "HeadlessAgent"},
        {"op": "create_session", "kind": "Human"},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "close_session", "actor": bb, "target": bb},
        {"op": "open_display", "session": bb},
        {"op": "close_session", "actor": c, "target": c},
        {"op": "open_display", "session": c},
        {"op": "fail_next_display_start", "session": f},
        {"op": "open_display", "session": f},
        {"op": "fail_next_teardown", "session": g},
        {"op": "close_session", "actor": g, "target": g},
        {"op": "create_session", "kind": "HeadlessAgent"},
    ]
    seeds.append(
        {
            "name": "failed_session_pinned_compaction",
            "config": cfg_d,
            "setup": b.actions,
            "pool": pool_d,
            "max_depth": 3,
            "max_states": 180,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "d": d, "e": e, "f": f, "g": g, "db": db},
        }
    )

    # Seed E: mixed revoked + expired ambient first-error after pressure.
    cfg_e = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    b = Builder(cfg_e)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    cap1 = b.grant(h, a, main, ("view",), 5)
    cap2 = b.grant(h, a, main, ("view",), 4)
    for _ in range(14):
        b.grant(h, c, main, ("view",), 20)
    b.act({"op": "advance", "ticks": 4})
    pool_e = [
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "grant", "owner": h, "target": bb, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "revoke", "actor": h, "cap": cap2},
        {"op": "revoke", "actor": a, "cap": cap1},
        {"op": "revoke", "actor": a, "cap": cap2},
        {"op": "advance", "ticks": 1},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "revoke", "actor": h, "cap": 3},
    ]
    seeds.append(
        {
            "name": "mixed_denial_first_error",
            "config": cfg_e,
            "setup": b.actions,
            "pool": pool_e,
            "max_depth": 4,
            "max_states": 180,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "main": main, "cap1": cap1, "cap2": cap2},
        }
    )

    # Seed F: human main-display fault/retry/reuse/stale generation.
    cfg_f = default_config(
        max_sessions=8,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=10,
        max_capabilities=8,
    )
    b = Builder(cfg_f)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    cap1 = b.grant(h, a, main, ("view",), 8)
    cap2 = b.grant(h, bb, main, ("view",), 8)
    da = b.open_display(a)
    cap3 = b.grant(a, bb, da, ("view",), 8)
    pool_f = [
        {"op": "fail_next_teardown", "session": h},
        {"op": "fail_next_teardown", "session": a},
        {"op": "close_session", "actor": h, "target": h},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "close_session", "actor": bb, "target": a},
        {"op": "close_session", "actor": h, "target": a},
        {"op": "create_session", "kind": "Human"},
        {"op": "create_session", "kind": "HeadlessAgent"},
        {"op": "open_display", "session": bb},
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "revoke", "actor": a, "cap": cap3},
        {"op": "advance", "ticks": 8},
    ]
    seeds.append(
        {
            "name": "human_main_fault_reuse",
            "config": cfg_f,
            "setup": b.actions,
            "pool": pool_f,
            "max_depth": 3,
            "max_states": 160,
            "ids": {"h": h, "a": a, "b": bb, "c": c, "main": main, "da": da},
        }
    )
    return seeds


def run_bfs_seed(seed: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    config = seed["config"]
    setup = seed["setup"]
    pool = seed["pool"]
    models = [Model(v, config) for v in VARIANTS_ORDER]
    hist_sessions: set[int] = set()
    hist_caps: set[int] = set()
    hist_displays: set[tuple[int, int]] = set()
    setup_steps = []
    post_checks = 0
    audit_checks = 0
    stale_checks = 0
    issues_all: list[str] = []
    pair_seen: set[tuple[str, str]] = set()
    pair_traces: list[dict[str, Any]] = []
    divergence_events = 0

    def copy_hist(hs, hc, hd):
        return set(hs), set(hc), set(hd)

    def record_hist(hs, hc, hd, models_now, action, results):
        for m, res in zip(models_now, results):
            if res.ok:
                if action["op"] == "create_session":
                    hs.add(res.value)
                    d = m.display_of(res.value).value
                    if d is not None:
                        hd.add(tuple(d))
                elif action["op"] in ("grant", "delegate"):
                    hc.add(res.value)
                elif action["op"] == "open_display":
                    hd.add(tuple(res.value))

    def step_all(models_now, hs, hc, hd, action):
        nonlocal post_checks, audit_checks, stale_checks
        new_models = []
        results = []
        step_issues: list[str] = []
        for m in models_now:
            m2 = m.clone()
            before = m2.key()
            res, _ = apply_action(m2, action)
            post_ok, issues = validate_step(m2, action, before, res)
            post_checks += 1
            audit_checks += 1
            stale_n, stale_issues = probe_stale_handles(m2)
            stale_checks += stale_n
            if not post_ok or issues or stale_issues:
                step_issues.extend(issues + stale_issues)
            new_models.append(m2)
            results.append(res)
        record_hist(hs, hc, hd, new_models, action, results)
        return new_models, results, step_issues

    # Apply setup identically to all variants.
    setup_trace_steps = []
    for action in setup:
        models, results, issues = step_all(
            models, hist_sessions, hist_caps, hist_displays, action
        )
        setup_trace_steps.append(
            {"action": action, "results": [result_json(r) for r in results]}
        )
        if issues:
            issues_all.extend(f"setup:{action_str(action)}:{i}" for i in issues)
        obs_list = [
            observation(m, hist_sessions, hist_caps, hist_displays) for m in models
        ]
        for i, v1 in enumerate(VARIANTS_ORDER):
            for j in range(i + 1, len(VARIANTS_ORDER)):
                v2 = VARIANTS_ORDER[j]
                if (v1, v2) in pair_seen:
                    continue
                if results[i] != results[j] or obs_list[i] != obs_list[j]:
                    pair_seen.add((v1, v2))
                    divergence_events += 1
                    pair_traces.append(
                        {
                            "seed": seed["name"],
                            "phase": "setup",
                            "pair": [v1, v2],
                            "length": len(setup_trace_steps),
                            "setup_actions": setup,
                            "actions": [step["action"] for step in setup_trace_steps],
                            "steps": json_ready(setup_trace_steps),
                            "diff": diff_observations(obs_list[i], obs_list[j]),
                        }
                    )

    # Ensure histories include all issued ids.
    for m in models:
        for sid in range(1, max(1, m.next_session)):
            hist_sessions.add(sid)
        for cid in range(1, max(1, m.next_cap)):
            hist_caps.add(cid)

    root_key = tuple(m.key() for m in models)
    seen_states = {root_key}
    queue = deque()
    queue.append(
        (
            0,
            models,
            setup_trace_steps.copy(),
            hist_sessions,
            hist_caps,
            hist_displays,
        )
    )
    expanded = 0
    transitions = 0
    max_depth = seed["max_depth"]
    max_states = seed["max_states"]
    depth_hist: dict[int, int] = {}

    while queue and len(seen_states) < max_states:
        depth, models_now, trace_steps, hs, hc, hd = queue.popleft()
        expanded += 1
        depth_hist[depth] = depth_hist.get(depth, 0) + 1
        if depth >= max_depth:
            continue
        for action in pool:
            chs, chc, chd = copy_hist(hs, hc, hd)
            models_child, results, issues = step_all(
                models_now, chs, chc, chd, action
            )
            transitions += 1
            if issues:
                issues_all.extend(
                    f"{seed['name']}:d{depth}:{action_str(action)}:{i}"
                    for i in issues
                )
            step_entry = {
                "action": action,
                "results": [result_json(r) for r in results],
            }
            child_trace = trace_steps + [step_entry]
            # Include all newly issued ids for observation.
            for m in models_child:
                for sid in range(1, max(1, m.next_session)):
                    chs.add(sid)
                for cid in range(1, max(1, m.next_cap)):
                    chc.add(cid)
            obs_list = [
                observation(m, chs, chc, chd) for m in models_child
            ]
            for i, v1 in enumerate(VARIANTS_ORDER):
                for j in range(i + 1, len(VARIANTS_ORDER)):
                    v2 = VARIANTS_ORDER[j]
                    if (v1, v2) in pair_seen:
                        continue
                    if results[i] != results[j] or obs_list[i] != obs_list[j]:
                        pair_seen.add((v1, v2))
                        divergence_events += 1
                        pair_traces.append(
                            {
                                "seed": seed["name"],
                                "phase": "bfs",
                                "pair": [v1, v2],
                                "suffix_depth": depth + 1,
                                "length": len(child_trace),
                                "setup_actions": setup,
                                "suffix_actions": [
                                    step["action"] for step in child_trace[len(setup_trace_steps):]
                                ],
                                "actions": [step["action"] for step in child_trace],
                                "steps": json_ready(child_trace),
                                "diff": diff_observations(obs_list[i], obs_list[j]),
                            }
                        )
            child_key = tuple(m.key() for m in models_child)
            if child_key not in seen_states and len(seen_states) < max_states:
                seen_states.add(child_key)
                queue.append(
                    (
                        depth + 1,
                        models_child,
                        child_trace,
                        chs,
                        chc,
                        chd,
                    )
                )

    result = {
        "seed": seed["name"],
        "bounds": {
            "setup_actions": len(setup),
            "pool_size": len(pool),
            "max_depth": max_depth,
            "max_states": max_states,
            "states_seen": len(seen_states),
            "states_expanded": expanded,
            "transitions": transitions,
            "depth_expanded": {str(k): v for k, v in sorted(depth_hist.items())},
        },
        "safety": {
            "poststate_checks": post_checks,
            "audit_checks": audit_checks,
            "stale_handle_probes": stale_checks,
            "issues": issues_all,
        },
        "divergence_events": divergence_events,
        "pair_traces": pair_traces,
    }
    return result, pair_traces

def pair_seen_early(pair: tuple[str, str], seen: set[tuple[str, str]]) -> bool:
    return pair in seen


# ---- curated regression traces (beyond IC-1..IC-8) ----------------------
def build_curated_traces() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}

    def add(
        trace_id: str,
        name: str,
        beyond: str,
        config: dict[str, Any],
        setup: list[dict[str, Any]],
        suffix: list[dict[str, Any]],
        description: str,
    ) -> None:
        out[trace_id] = {
            "id": trace_id,
            "name": name,
            "beyond_ic": beyond,
            "description": description,
            "config": config,
            "setup_actions": setup,
            "suffix_actions": suffix,
            "actions": setup + suffix,
        }

    # DT-1: delegated expiry pressure / revoke / retry.
    cfg = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    b = Builder(cfg)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    cap1 = b.grant(h, a, main, ("view", "input", "share", "delegate"), 4)
    cap2 = b.delegate(a, cap1, bb, ("view",), 4)
    for _ in range(14):
        b.grant(h, a, main, ("view",), 20)
    b.act({"op": "advance", "ticks": 4})
    suffix = [
        {"op": "capability", "id": cap1},
        {"op": "capability", "id": cap2},
        {"op": "grant", "owner": h, "target": c, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "capability", "id": cap1},
        {"op": "capability", "id": cap2},
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "capability", "id": cap2},
        {"op": "grant", "owner": h, "target": c, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "use_capability", "actor": bb, "cap": cap2, "right": "view"},
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "check", "actor": bb, "display": main, "right": "view"},
        {"op": "audit"},
    ]
    add(
        "DT-1",
        "delegated_expiry_pressure_revoke_retry",
        "extends IC-3/IC-2 with delegation reference-aware leaf reclamation and revoke count",
        cfg,
        b.actions,
        suffix,
        "Expired parent+delegated child at full table; pressure, revoke parent, retry grant, stale child denial.",
    )

    # DT-2: first-batch tombstone / later retained revoked snapshot + ambient code.
    cfg = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    b = Builder(cfg)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    for cid in range(1, 17):
        target = c if cid <= 8 else a
        assert b.grant(h, target, main, ("view",), 20) == cid
    for cid in range(1, 9):
        assert b.revoke(h, cid).ok
    suffix = [
        {"op": "grant", "owner": h, "target": bb, "display": main, "rights": ["view"], "ttl": 20},
    ]
    for cid in range(9, 17):
        suffix.append({"op": "revoke", "actor": h, "cap": cid})
    for _ in range(7):
        suffix.append(
            {"op": "grant", "owner": h, "target": bb, "display": main, "rights": ["view"], "ttl": 20}
        )
    suffix.extend(
        [
            {"op": "grant", "owner": h, "target": a, "display": main, "rights": ["view"], "ttl": 20},
            {"op": "grant", "owner": h, "target": a, "display": main, "rights": ["view"], "ttl": 20},
            {"op": "capability", "id": 1},
            {"op": "capability", "id": 9},
            {"op": "use_capability", "actor": a, "cap": 9, "right": "view"},
            {"op": "use_capability", "actor": bb, "cap": 9, "right": "view"},
            {"op": "revoke", "actor": h, "cap": 9},
            {"op": "check", "actor": a, "display": main, "right": "view"},
            {"op": "check", "actor": c, "display": main, "right": "view"},
            {"op": "capability", "id": 25},
            {"op": "capability", "id": 26},
            {"op": "audit"},
        ]
    )
    add(
        "DT-2",
        "first_batch_tombstone_then_retained_revoked_saturation",
        "extends IC-2/IC-4 with order-dependent tombstone fill and observable retained later revocations",
        cfg,
        b.actions,
        suffix,
        "Revoke ids 1..8 before pressure so first tombstone batch is oldest; revoke 9..16 after; saturate at 24 and attempt 25/26.",
    )

    # DT-3: mixed revoked + expired first-error ambient denial.
    cfg = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=30,
        max_capabilities=16,
    )
    b = Builder(cfg)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    cap1 = b.grant(h, a, main, ("view",), 5)
    cap2 = b.grant(h, a, main, ("view",), 4)
    for _ in range(14):
        b.grant(h, c, main, ("view",), 20)
    b.act({"op": "advance", "ticks": 4})
    suffix = [
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "grant", "owner": h, "target": bb, "display": main, "rights": ["view"], "ttl": 20},
        {"op": "capability", "id": cap1},
        {"op": "capability", "id": cap2},
        {"op": "use_capability", "actor": a, "cap": cap1, "right": "view"},
        {"op": "use_capability", "actor": a, "cap": cap2, "right": "view"},
        {"op": "revoke", "actor": h, "cap": cap1},
        {"op": "check", "actor": a, "display": main, "right": "view"},
        {"op": "audit"},
    ]
    add(
        "DT-3",
        "mixed_revoked_expired_ambient_first_error",
        "extends IC-2/IC-3 with first-match ambient denial ordering after pressure",
        cfg,
        b.actions,
        suffix,
        "Actor holds newer expired cap2 and older revoked cap1; pressure removes/tombstones cap1 on bounded variants while host retains it.",
    )

    # DT-4: denied close preflight preserves armed one-shot fault; held/retry/stale reuse.
    cfg = default_config(
        max_sessions=4,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=10,
        max_capabilities=8,
    )
    b = Builder(cfg)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    da = b.open_display(a)
    cap1 = b.grant(h, bb, main, ("view", "input", "share", "delegate"), 8)
    cap2 = b.grant(a, bb, da, ("view",), 8)
    cap3 = b.delegate(bb, cap1, c, ("view",), 8)
    cap4 = b.grant(h, a, main, ("view",), 8)
    suffix = [
        {"op": "fail_next_teardown", "session": a},
        {"op": "close_session", "actor": bb, "target": a},
        {"op": "display_status", "display": da},
        {"op": "use_capability", "actor": bb, "cap": cap2, "right": "view"},
        {"op": "close_session", "actor": h, "target": a},
        {"op": "session_state", "id": a},
        {"op": "display_status", "display": da},
        {"op": "use_capability", "actor": bb, "cap": cap2, "right": "view"},
        {"op": "use_capability", "actor": a, "cap": cap4, "right": "view"},
        {"op": "use_capability", "actor": c, "cap": cap3, "right": "view"},
        {"op": "check", "actor": bb, "display": da, "right": "view"},
        {"op": "close_session", "actor": bb, "target": a},
        {"op": "display_status", "display": da},
        {"op": "memory_used"},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "display_status", "display": da},
        {"op": "memory_used"},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "open_display", "session": bb},
        {"op": "display_status", "display": da},
        {"op": "open_display", "session": bb},
        {"op": "use_capability", "actor": bb, "cap": cap2, "right": "view"},
        {"op": "audit"},
    ]
    add(
        "DT-4",
        "denied_close_preserves_armed_fault_held_retry_stale_reuse",
        "extends IC-2/IC-5 with fault preflight/poststate preservation and stale generation reuse",
        cfg,
        b.actions,
        suffix,
        "Unauthorized close must not consume armed teardown fault or revoke caps; authorized close faults Held; retry frees; reuse increments generation and old handles deny.",
    )

    # DT-5: failed/closed session pinning and compaction granularity.
    cfg = default_config(
        max_sessions=8,
        max_displays=2,
        memory_budget_units=12,
        max_delegation_depth=3,
        max_ttl_ticks=10,
        max_capabilities=8,
    )
    b = Builder(cfg)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    b.act({"op": "fail_next_display_start", "session": a})
    assert not b.act({"op": "open_display", "session": a}).ok
    bb = b.create("HeadlessAgent")
    db = b.open_display(bb)
    b.act({"op": "fail_next_teardown", "session": bb})
    assert not b.close(bb, bb).ok
    c = b.create("HeadlessAgent")
    b.close(c, c)
    d = b.create("HeadlessAgent")
    b.close(d, d)
    e = b.create("HeadlessAgent")
    b.close(e, e)
    f = b.create("HeadlessAgent")
    g = b.create("HeadlessAgent")
    suffix = [
        {"op": "create_session", "kind": "Human"},
        {"op": "session", "id": c},
        {"op": "create_session", "kind": "HeadlessAgent"},
        {"op": "session", "id": c},
        {"op": "session", "id": d},
        {"op": "session", "id": e},
        {"op": "session_state", "id": c},
        {"op": "close_session", "actor": c, "target": c},
        {"op": "open_display", "session": c},
        {"op": "session_state", "id": a},
        {"op": "session_state", "id": bb},
        {"op": "display_status", "display": db},
        {"op": "close_session", "actor": a, "target": a},
        {"op": "close_session", "actor": bb, "target": bb},
        {"op": "display_status", "display": db},
        {"op": "memory_used"},
        {"op": "create_session", "kind": "HeadlessAgent"},
        {"op": "session", "id": a},
        {"op": "session", "id": bb},
        {"op": "session", "id": d},
        {"op": "session", "id": e},
        {"op": "session_state", "id": a},
        {"op": "session_state", "id": bb},
        {"op": "audit"},
    ]
    add(
        "DT-5",
        "failed_sessions_pinned_through_compaction_pressure",
        "extends IC-5/IC-1 with mixed Failed(DisplayStartFailed), Failed(TeardownIncomplete Held), Closed and stale-session handles",
        cfg,
        b.actions,
        suffix,
        "Full 8-record table with failed/closed/live mix; duplicate human create preflight does not reclaim; first headless pressure reclaims one Closed (ready) vs all Closed (quota); failed/held stay pinned; retry then second pressure.",
    )

    # DT-6: human main-display teardown fault/retry/reuse stale main handle.
    cfg = default_config(
        max_sessions=8,
        max_displays=1,
        memory_budget_units=6,
        max_delegation_depth=3,
        max_ttl_ticks=10,
        max_capabilities=8,
    )
    b = Builder(cfg)
    h = b.create("Human")
    a = b.create("HeadlessAgent")
    bb = b.create("HeadlessAgent")
    c = b.create("HeadlessAgent")
    main = b.display_of(h)
    cap1 = b.grant(h, a, main, ("view",), 8)
    cap2 = b.grant(h, bb, main, ("view",), 8)
    da = b.open_display(a)
    cap3 = b.grant(a, bb, da, ("view",), 8)
    suffix = [
        {"op": "fail_next_teardown", "session": h},
        {"op": "close_session", "actor": a, "target": h},
        {"op": "display_status", "display": main},
        {"op": "use_capability", "actor": a, "cap": cap1, "right": "view"},
        {"op": "close_session", "actor": h, "target": h},
        {"op": "session_state", "id": h},
        {"op": "display_status", "display": main},
        {"op": "memory_used"},
        {"op": "use_capability", "actor": a, "cap": cap1, "right": "view"},
        {"op": "use_capability", "actor": bb, "cap": cap3, "right": "view"},
        {"op": "create_session", "kind": "Human"},
        {"op": "close_session", "actor": a, "target": h},
        {"op": "close_session", "actor": h, "target": h},
        {"op": "display_status", "display": main},
        {"op": "create_session", "kind": "Human"},
        {"op": "display_status", "display": main},
        {"op": "check", "actor": a, "display": main, "right": "view"},
        {"op": "use_capability", "actor": a, "cap": cap1, "right": "view"},
        {"op": "use_capability", "actor": bb, "cap": cap3, "right": "view"},
        {"op": "audit"},
    ]
    add(
        "DT-6",
        "human_main_fault_retry_reuse_stale_handle",
        "extends IC-2/IC-5 with main-display fault/retry/preflight/stale generation handoff",
        cfg,
        b.actions,
        suffix,
        "Denied non-human close leaves armed fault; human close faults Held main (zero memory); duplicate human create denied preflight; retry frees; next human gets main generation 2 and old handle/caps deny.",
    )
    return out


def evaluate_curated() -> dict[str, Any]:
    traces = build_curated_traces()
    results: dict[str, Any] = {}
    counts = {"poststate_checks": 0, "audit_checks": 0, "stale_handle_probes": 0}
    issues_all: list[str] = []
    for trace_id, trace in traces.items():
        per_variant = {}
        for variant in VARIANTS_ORDER:
            run = execute_actions(variant, trace["config"], trace["actions"])
            per_variant[variant] = run
            counts["poststate_checks"] += run["poststate_checks"]
            counts["audit_checks"] += run["audit_checks"]
            counts["stale_handle_probes"] += run["stale_handle_probes"]
            if run["issues"]:
                issues_all.extend(
                    f"{trace_id}:{variant}:{issue}" for issue in run["issues"]
                )
        # Summarize step outcomes per variant for fixtures/reference.
        step_count = len(trace["actions"])
        outcomes = {}
        for variant in VARIANTS_ORDER:
            outcomes[variant] = {
                "steps": per_variant[variant]["steps"],
                "counters": per_variant[variant]["counters"],
                "final_observation": per_variant[variant]["final_observation"],
                "issues": per_variant[variant]["issues"],
            }
        results[trace_id] = {
            "id": trace_id,
            "name": trace["name"],
            "beyond_ic": trace["beyond_ic"],
            "description": trace["description"],
            "config": trace["config"],
            "actions": trace["actions"],
            "step_count": step_count,
            "variants": outcomes,
            "safety": {
                "poststate_checks": sum(per_variant[v]["poststate_checks"] for v in VARIANTS_ORDER),
                "audit_checks": sum(per_variant[v]["audit_checks"] for v in VARIANTS_ORDER),
                "stale_handle_probes": sum(per_variant[v]["stale_handle_probes"] for v in VARIANTS_ORDER),
                "issues": sorted({i for v in VARIANTS_ORDER for i in per_variant[v]["issues"]}),
            },
        }
    results["_safety_totals"] = {**counts, "issues": issues_all}
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default=str(LEVEL / "fixtures"))
    parser.add_argument("--evidence-dir", default=str(LEVEL / "evidence"))
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    evidence_dir = Path(args.evidence_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    seeds = make_seed_definitions()
    seed_results = []
    all_pair_traces = []
    total_safety = {
        "poststate_checks": 0,
        "audit_checks": 0,
        "stale_handle_probes": 0,
        "issues": 0,
    }
    for seed in seeds:
        res, pair_traces = run_bfs_seed(seed)
        seed_results.append(res)
        all_pair_traces.extend(pair_traces)
        total_safety["poststate_checks"] += res["safety"]["poststate_checks"]
        total_safety["audit_checks"] += res["safety"]["audit_checks"]
        total_safety["stale_handle_probes"] += res["safety"]["stale_handle_probes"]
        total_safety["issues"] += len(res["safety"]["issues"])

    curated = evaluate_curated()
    total_safety["poststate_checks"] += curated["_safety_totals"]["poststate_checks"]
    total_safety["audit_checks"] += curated["_safety_totals"]["audit_checks"]
    total_safety["stale_handle_probes"] += curated["_safety_totals"]["stale_handle_probes"]
    total_safety["issues"] += len(curated["_safety_totals"]["issues"])

    exploration_doc = {
        "schema": "bloodos.team-session-state-oracle.exploration.v1",
        "scope": "independent bounded Python source-model exploration; static/model only, not Blood compiler/VM/native/QEMU evidence",
        "variants": VARIANTS_ORDER,
        "bounds": {
            "deterministic": True,
            "bfs_state_budget_per_seed": {s["name"]: s["max_states"] for s in seeds},
            "bfs_depth_budget_per_seed": {s["name"]: s["max_depth"] for s in seeds},
            "no_compiler": True,
            "no_qemu": True,
        },
        "safety_totals": total_safety,
        "seeds": seed_results,
        "minimal_pair_traces": all_pair_traces,
        "curated_traces": {
            tid: {
                "name": curated[tid]["name"],
                "beyond_ic": curated[tid]["beyond_ic"],
                "description": curated[tid]["description"],
                "step_count": curated[tid]["step_count"],
                "safety": curated[tid]["safety"],
            }
            for tid in sorted(k for k in curated if k != "_safety_totals")
        },
    }
    regression_doc = {
        "schema": "bloodos.team-session-state-oracle.regression-traces.v1",
        "scope": "deterministic model expected outcomes for new interleaving regression traces beyond IC-1..IC-8; not Blood execution evidence",
        "traces": {k: curated[k] for k in sorted(k for k in curated if k != "_safety_totals")},
        "safety_totals": curated["_safety_totals"],
    }
    (out_dir / "exploration.json").write_text(
        json.dumps(exploration_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "regression-traces.json").write_text(
        json.dumps(regression_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    lines = [
        "independent bounded session state exploration (Python model only; not Blood execution)",
        f"variants={','.join(VARIANTS_ORDER)}",
    ]
    for res in seed_results:
        b = res["bounds"]
        s = res["safety"]
        lines.append(
            f"seed={res['seed']} states={b['states_seen']}/{b['max_states']} "
            f"expanded={b['states_expanded']} transitions={b['transitions']} "
            f"depth={b['max_depth']} divergences={res['divergence_events']} "
            f"poststate={s['poststate_checks']} stale={s['stale_handle_probes']} "
            f"issues={len(s['issues'])}"
        )
    lines.append(
        f"curated_traces={len([k for k in curated if k != '_safety_totals'])} "
        f"poststate={curated['_safety_totals']['poststate_checks']} "
        f"stale={curated['_safety_totals']['stale_handle_probes']} "
        f"issues={len(curated['_safety_totals']['issues'])}"
    )
    lines.append(
        "safety_totals "
        + " ".join(f"{k}={total_safety[k]}" for k in sorted(total_safety))
    )
    (evidence_dir / "exploration.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Denial poststate evidence: count every non-mutating error checked and any failures.
    denial_issues = []
    for res in seed_results:
        denial_issues.extend(res["safety"]["issues"])
    denial_issues.extend(curated["_safety_totals"]["issues"])
    denial_lines = [
        "denial poststate verification (Python model)",
        f"checked_non_mutating_errors_and_mutations={total_safety['poststate_checks']}",
        f"issues={len(denial_issues)}",
    ]
    for issue in denial_issues[:40]:
        denial_lines.append(f"ISSUE {issue}")
    (evidence_dir / "denial-poststate.txt").write_text(
        "\n".join(denial_lines) + "\n", encoding="utf-8"
    )
    stale_lines = [
        "stale-handle safety verification (Python model)",
        f"stale_probe_operations={total_safety['stale_handle_probes']}",
        f"issues={len(denial_issues)}",
        "probes: closed/failed sessions open/close/use denied; stale/free display handles check/grant denied; revoked/missing caps use/revoke denied; retired ids never bind to new records",
    ]
    for issue in denial_issues[:40]:
        stale_lines.append(f"ISSUE {issue}")
    (evidence_dir / "stale-handle.txt").write_text(
        "\n".join(stale_lines) + "\n", encoding="utf-8"
    )

    # Compact minimal trace summary text.
    summary_lines = [
        "bounded minimal distinguishing pair traces (first divergence per seed BFS order)",
    ]
    for item in all_pair_traces:
        summary_lines.append(
            f"{item['seed']}:{item['pair'][0]}_vs_{item['pair'][1]} "
            f"phase={item['phase']} length={item['length']} "
            f"diffs={len(item['diff'])}"
        )
    (evidence_dir / "minimal-traces.txt").write_text(
        "\n".join(summary_lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines))
    return 0 if total_safety["issues"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
