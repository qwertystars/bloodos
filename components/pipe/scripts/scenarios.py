#!/usr/bin/env python3
"""Deterministic host-model scenarios mirroring the native Blood regressions.

Every scenario records an explicit serialized action trace and asserts the
postcondition (not merely absence of exception). Runs only against the local
Python model; not Blood execution.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pipe_model as pm  # noqa: E402

SCENARIOS = [
    "authority_grant_attenuation_and_stale_handles",
    "fifo_byte_stream_and_partial_reads",
    "atomic_small_write_and_backpressure",
    "close_write_drains_then_eof",
    "close_read_broken_pipe",
    "multiple_ends_close_semantics",
    "failure_ordering_earliest_failure_wins",
    "revocation_cascade_and_generation_reuse",
    "pipe_init_reuse_and_open_convenience",
    "close_preserves_lineage_and_ancestor_revocation",
    "closed_tombstone_exhaustion_and_reclaim",
    "deep_and_branching_tombstone_reclaim",
    "nested_closed_ancestors_preserve_lineage",
    "send_only_close_lineage_revocation",
    "zero_length_broken_pipe_semantics",
    "feasible_generation_boundaries",
]

NATIVE_COVERAGE = {
    "authority_grant_attenuation_and_stale_handles":
        "pipe creation grants explicit endpoint authority and attenuates handles",
    "fifo_byte_stream_and_partial_reads":
        "pipe preserves FIFO byte stream across partial reads and zero-length operations",
    "atomic_small_write_and_backpressure":
        "atomic small writes fail without mutation under backpressure",
    "close_write_drains_then_eof":
        "closing the last write handle drains buffered bytes then reports EOF",
    "close_read_broken_pipe":
        "closing the last read handle makes writes fail with broken pipe",
    "multiple_ends_close_semantics":
        "multiple read and write handles keep ends open until the last closes",
    "failure_ordering_earliest_failure_wins":
        "pipe operations preserve deterministic earliest failure ordering",
    "revocation_cascade_and_generation_reuse":
        "revocation cascades and handle slot reuse advances generation",
    "pipe_init_reuse_and_open_convenience":
        "pipe init reuse invalidates old handles and open returns separate ends",
    "close_preserves_lineage_and_ancestor_revocation":
        "close preserves transitive lineage for live Manage ancestor revocation",
    "closed_tombstone_exhaustion_and_reclaim":
        "closed lineage tombstones exhaust and reclaim slots without stale reuse",
    "deep_and_branching_tombstone_reclaim":
        "deep and branching closed tombstones reclaim deterministically",
    "nested_closed_ancestors_preserve_lineage":
        "nested closed ancestors preserve lineage and revocation authority",
    "send_only_close_lineage_revocation":
        "send-only close lineage survives and ancestor revokes it",
    "zero_length_broken_pipe_semantics":
        "zero-length broken-pipe write follows authority and ordering rules",
    "feasible_generation_boundaries":
        "feasible generation boundaries stay monotonic and fail stale",
}


def need(cond: bool, message: str):
    if not cond:
        raise AssertionError(message)


class Recorder:
    def __init__(self, name: str, covers: list[str]):
        self.name = name
        self.covers = list(covers)
        self.steps: list[dict] = []

    def step(self, action: str, p, result=None, error=None):
        rec = {"action": action, "state": p.snapshot()}
        if result is not None:
            rec["result"] = result
        if error is not None:
            rec["error"] = error
        self.steps.append(rec)

    def finish(self, p) -> dict:
        return {
            "name": self.name,
            "covers": self.covers,
            "steps": self.steps,
            "step_count": len(self.steps),
            "final_state": p.snapshot(),
        }


def call(rec: Recorder, label: str, fn, p, expect_error=None):
    try:
        result = fn()
    except pm.PipeError as err:
        rec.step(label, p, error=err.kind)
        need(expect_error == err.kind, f"{label}: expected {expect_error} got {err.kind}")
        return ("Err", err.kind)
    rec.step(label, p, result=result)
    need(expect_error is None, f"{label}: unexpected success {result}")
    return ("Ok", result)


def authority_grant_attenuation_and_stale_handles(pipe_cls):
    rec = Recorder("authority_grant_attenuation_and_stale_handles",
                   ["explicit-endpoint-authority", "attenuation", "stale-handles"])
    alice, bob, carol, dave = 11, 22, 33, 44
    p, root = pipe_cls.new(alice, 16)
    rec.step("new_root", p, result=list(root))
    need(p.audit()["count"] == 0, "new audit clean")
    need(p.handle_count == 1, "root handle count")
    need(p.live_read_handles() == 1 and p.live_write_handles() == 1, "root rights")
    st = p.status()
    need(st["capacity"] == 16 and st["buffered"] == 0, "status capacity/buffer")
    need(st["live_handles"] == 1 and st["live_read_handles"] == 1
         and st["live_write_handles"] == 1, "status handle counts")
    need(not st["read_closed"] and not st["write_closed"] and not st["closed"], "status open")
    read_b = p.grant(alice, root, bob, pm.Rights.receive_only())
    write_c = p.grant(alice, root, carol, pm.Rights.send_only())
    manage_d = p.grant(alice, root, dave, pm.Rights(manage=True))
    rec.step("grant_read_write_manage", p, result=[list(read_b), list(write_c), list(manage_d)])
    need(p.handle_count == 4, "granted handle count")
    need(p.live_read_handles() == 2 and p.live_write_handles() == 2, "attenuated ends")

    call(rec, "wrong_holder_write", lambda: p.write(bob, write_c, b"x"), p, "WrongHolder")
    call(rec, "right_missing_write", lambda: p.write(bob, read_b, b"x"), p, "RightMissing")
    call(rec, "right_missing_read", lambda: p.read(carol, write_c, 1), p, "RightMissing")
    forged = (99, 1)
    call(rec, "invalid_actor_before_stale", lambda: p.write(0, forged, b"x"), p, "InvalidActor")
    call(rec, "forged_handle", lambda: p.write(alice, forged, b"x"), p, "StaleHandle")
    call(rec, "wrong_generation", lambda: p.write(alice, (1, 99), b"x"), p, "StaleHandle")
    call(rec, "empty_rights", lambda: p.grant(alice, root, bob, pm.Rights.none()), p, "InvalidRights")
    call(rec, "rights_escalation", lambda: p.grant(dave, manage_d, dave, pm.Rights.send_only()), p, "RightsEscalation")
    call(rec, "grant_without_manage", lambda: p.grant(bob, read_b, bob, pm.Rights.send_only()), p, "RightMissing")

    parent = p.grant(alice, root, bob, pm.Rights(send=True, manage=True))
    child = p.grant(bob, parent, carol, pm.Rights.send_only())
    revoked = p.revoke(bob, parent)
    rec.step("revoke_parent_cascade", p, result=revoked)
    need(revoked == 2, "revoke cascade count")
    call(rec, "revoked_parent_write", lambda: p.write(bob, parent, b"x"), p, "RevokedHandle")
    call(rec, "revoked_child_write", lambda: p.write(carol, child, b"x"), p, "RevokedHandle")

    parent2 = p.grant(alice, root, bob, pm.Rights(send=True, manage=True))
    child2 = p.grant(bob, parent2, carol, pm.Rights.send_only())
    p.close(bob, parent2)
    rec.step("close_parent_keeps_child", p, result=list(child2))
    call(rec, "closed_parent_write", lambda: p.write(bob, parent2, b"x"), p, "RevokedHandle")
    need(p.write(carol, child2, b"x") == 1, "child survives parent close")

    p.close(carol, child2)
    p.close(carol, write_c)
    p.close(bob, read_b)
    p.close(dave, manage_d)
    p.close(alice, root)
    rec.step("cleanup_closed", p)
    need(p.closed() and p.handle_count == 0, "closed cleanup")
    need(p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def fifo_byte_stream_and_partial_reads(pipe_cls):
    rec = Recorder("fifo_byte_stream_and_partial_reads",
                   ["fifo-byte-stream", "partial-read", "zero-length"])
    alice = 1
    p, root = pipe_cls.new(alice, 32)
    rec.step("new", p, result=list(root))
    need(p.write(alice, root, b"hello world") == 11, "write hello world")
    rec.step("write_hello_world", p, result=11)
    need(p.read(alice, root, 5) == b"hello", "partial read hello")
    rec.step("read_5", p, result="hello")
    need(p.read(alice, root, 100) == b" world", "partial read world")
    rec.step("read_100", p, result=" world")
    call(rec, "empty_would_block", lambda: p.read(alice, root, 1), p, "WouldBlock")
    need(p.write(alice, root, b"") == 0, "zero write")
    rec.step("zero_write", p, result=0)
    need(p.read(alice, root, 0) == b"", "zero read")
    rec.step("zero_read", p, result="")
    need(p.write(alice, root, b"abc") == 3, "write abc")
    rec.step("write_abc", p, result=3)
    need(p.read(alice, root, 2) == b"ab", "read ab")
    rec.step("read_2", p, result="ab")
    need(p.read(alice, root, 2) == b"c", "read c")
    rec.step("read_2_again", p, result="c")
    call(rec, "empty_again_would_block", lambda: p.read(alice, root, 1), p, "WouldBlock")
    p.close(alice, root)
    rec.step("close", p)
    need(p.closed() and p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def atomic_small_write_and_backpressure(pipe_cls):
    rec = Recorder("atomic_small_write_and_backpressure",
                   ["atomic-small-write", "backpressure", "partial-large-write"])
    alice = 1
    p, root = pipe_cls.new(alice, 8)
    rec.step("new", p, result=list(root))
    need(p.write(alice, root, b"12345") == 5, "write 5")
    rec.step("write_5", p, result=5)
    call(rec, "small_write_backpressure", lambda: p.write(alice, root, b"6789"), p, "Backpressure")
    need(p.buffered() == 5, "failed small write no mutation")
    need(p.write(alice, root, b"678") == 3, "write 3 fits")
    rec.step("write_3_fits", p, result=3)
    need(p.buffered() == 8, "full")
    call(rec, "full_small_write", lambda: p.write(alice, root, b"x"), p, "Backpressure")
    need(p.buffered() == 8, "full unchanged")
    need(p.read(alice, root, 3) == b"123", "read 3")
    rec.step("read_3", p, result="123")
    need(p.write(alice, root, b"Z" * 600) == 3, "large write partial 3")
    rec.step("large_write_partial", p, result=3)
    need(p.buffered() == 8, "refilled")
    need(p.read(alice, root, 8) == b"45678ZZZ", "large partial content")
    rec.step("read_8", p, result="45678ZZZ")
    p.close(alice, root)
    rec.step("close", p)
    need(p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def close_write_drains_then_eof(pipe_cls):
    rec = Recorder("close_write_drains_then_eof",
                   ["close-write", "drain-before-eof", "eof"])
    alice = 1
    p, read_h, write_h = pipe_cls.open(alice, 16)
    rec.step("open", p, result=[list(read_h), list(write_h)])
    need(p.write(alice, write_h, b"drain me") == 8, "write drain me")
    rec.step("write_8", p, result=8)
    p.close(alice, write_h)
    rec.step("close_write", p)
    need(p.write_closed() and not p.read_closed() and not p.closed(), "half closed")
    need(p.buffered() == 8, "buffered retained after write close")
    need(p.read(alice, read_h, 4) == b"drai", "drain first 4")
    rec.step("read_4", p, result="drai")
    need(p.read(alice, read_h, 100) == b"n me", "drain rest")
    rec.step("read_rest", p, result="n me")
    need(p.read(alice, read_h, 1) == b"", "eof")
    rec.step("read_eof", p, result="")
    call(rec, "write_closed_handle", lambda: p.write(alice, write_h, b"x"), p, "RevokedHandle")
    p.close(alice, read_h)
    rec.step("close_read", p)
    need(p.closed() and p.buffered() == 0 and p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def close_read_broken_pipe(pipe_cls):
    rec = Recorder("close_read_broken_pipe",
                   ["close-read", "broken-pipe", "no-mutation"])
    alice = 1
    p, read_h, write_h = pipe_cls.open(alice, 16)
    rec.step("open", p, result=[list(read_h), list(write_h)])
    need(p.write(alice, write_h, b"abc") == 3, "write abc")
    rec.step("write_3", p, result=3)
    p.close(alice, read_h)
    rec.step("close_read", p)
    need(p.read_closed() and not p.write_closed() and not p.closed(), "half closed")
    need(p.buffered() == 3, "buffer retained until both closed")
    call(rec, "write_broken_pipe", lambda: p.write(alice, write_h, b"x"), p, "BrokenPipe")
    need(p.buffered() == 3, "broken pipe no mutation")
    call(rec, "read_closed_handle", lambda: p.read(alice, read_h, 1), p, "RevokedHandle")
    p.close(alice, write_h)
    rec.step("close_write", p)
    need(p.closed() and p.buffered() == 0 and p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def multiple_ends_close_semantics(pipe_cls):
    rec = Recorder("multiple_ends_close_semantics",
                   ["multiple-read-handles", "multiple-write-handles", "last-close"])
    alice, bob, carol, dave, erin = 1, 2, 3, 4, 5
    p, root = pipe_cls.new(alice, 16)
    rec.step("new", p, result=list(root))
    read_b = p.grant(alice, root, bob, pm.Rights.receive_only())
    read_c = p.grant(alice, root, carol, pm.Rights.receive_only())
    write_d = p.grant(alice, root, dave, pm.Rights.send_only())
    write_e = p.grant(alice, root, erin, pm.Rights.send_only())
    p.close(alice, root)
    rec.step("grant_and_close_root", p)
    need(p.live_read_handles() == 2 and p.live_write_handles() == 2, "two ends each")
    need(p.write(dave, write_d, b"hello") == 5, "write hello")
    rec.step("write_hello", p, result=5)
    p.close(bob, read_b)
    rec.step("close_one_read", p)
    need(not p.read_closed() and p.live_read_handles() == 1, "one read remains")
    need(p.write(dave, write_d, b"!") == 1, "write bang")
    rec.step("write_bang", p, result=1)
    p.close(dave, write_d)
    rec.step("close_one_write", p)
    need(not p.write_closed() and p.live_write_handles() == 1, "one write remains")
    need(p.read(carol, read_c, 3) == b"hel", "read hel")
    rec.step("read_3", p, result="hel")
    p.close(erin, write_e)
    rec.step("close_last_write", p)
    need(p.write_closed() and not p.read_closed(), "write closed only")
    need(p.read(carol, read_c, 100) == b"lo!", "drain lo!")
    rec.step("read_rest", p, result="lo!")
    need(p.read(carol, read_c, 1) == b"", "eof")
    rec.step("read_eof", p, result="")
    p.close(carol, read_c)
    rec.step("close_last_read", p)
    need(p.closed() and p.buffered() == 0 and p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def failure_ordering_earliest_failure_wins(pipe_cls):
    rec = Recorder("failure_ordering_earliest_failure_wins",
                   ["failure-ordering", "earliest-failure", "authority"])
    alice, bob, carol, dave = 1, 2, 3, 4
    p, root = pipe_cls.new(alice, 4)
    rec.step("new", p, result=list(root))
    read_b = p.grant(alice, root, bob, pm.Rights.receive_only())
    write_c = p.grant(alice, root, carol, pm.Rights.send_only())
    manage_d = p.grant(alice, root, dave, pm.Rights(manage=True))
    forged = (99, 1)
    call(rec, "invalid_actor_before_stale", lambda: p.write(0, forged, b"x"), p, "InvalidActor")
    call(rec, "stale_before_wrong_holder", lambda: p.write(bob, forged, b"x"), p, "StaleHandle")
    call(rec, "wrong_holder_before_right", lambda: p.write(bob, write_c, b"x"), p, "WrongHolder")
    need(p.write(carol, write_c, b"abcd") == 4, "fill")
    rec.step("fill_4", p, result=4)
    p.close(bob, read_b)
    p.close(alice, root)
    rec.step("close_read_and_root", p)
    need(p.read_closed() and not p.write_closed(), "read closed write open")
    call(rec, "right_missing_before_broken", lambda: p.write(dave, manage_d, b"x"), p, "RightMissing")
    need(p.buffered() == 4, "buffer full")
    call(rec, "broken_before_backpressure", lambda: p.write(carol, write_c, b"x"), p, "BrokenPipe")
    call(rec, "close_wrong_holder", lambda: p.close(bob, write_c), p, "WrongHolder")
    call(rec, "close_invalid_actor", lambda: p.close(0, write_c), p, "InvalidActor")
    call(rec, "revoke_not_authorized", lambda: p.revoke(bob, write_c), p, "NotAuthorized")
    call(rec, "grant_invalid_actor", lambda: p.grant(0, forged, bob, pm.Rights.send_only()), p, "InvalidActor")
    call(rec, "grant_stale_parent", lambda: p.grant(alice, forged, bob, pm.Rights.send_only()), p, "StaleHandle")
    call(rec, "grant_escalation", lambda: p.grant(dave, manage_d, dave, pm.Rights.receive_only()), p, "RightsEscalation")
    manage_child = p.grant(dave, manage_d, dave, pm.Rights(manage=True))
    rec.step("grant_manage_child", p, result=list(manage_child))

    p2, read_h, write_h = pipe_cls.open(alice, 4)
    rec.step("open_fresh", p2, result=[list(read_h), list(write_h)])
    call(rec, "empty_would_block", lambda: p2.read(alice, read_h, 1), p2, "WouldBlock")
    p2.close(alice, write_h)
    need(p2.read(alice, read_h, 1) == b"", "eof after write close")
    rec.step("read_eof", p2, result="")
    p2.close(alice, read_h)
    need(p2.audit()["count"] == 0, "fresh audit clean")

    p.close(dave, manage_child)
    p.close(dave, manage_d)
    p.close(carol, write_c)
    rec.step("cleanup", p)
    need(p.closed() and p.audit()["count"] == 0, "audit clean")
    return rec.finish(p)


def revocation_cascade_and_generation_reuse(pipe_cls):
    rec = Recorder("revocation_cascade_and_generation_reuse",
                   ["revocation-cascade", "generation-reuse", "handle-limit"])
    alice, bob, carol, dave = 1, 2, 3, 4
    p, root = pipe_cls.new(alice, 16)
    rec.step("new", p, result=list(root))
    parent = p.grant(alice, root, bob, pm.Rights(send=True, manage=True))
    child = p.grant(bob, parent, carol, pm.Rights(send=True, manage=True))
    grand = p.grant(carol, child, dave, pm.Rights.send_only())
    rec.step("grant_chain", p, result=[list(parent), list(child), list(grand)])
    revoked = p.revoke(bob, parent)
    rec.step("revoke_parent", p, result=revoked)
    need(revoked == 3, "cascade count")
    call(rec, "revoked_parent", lambda: p.write(bob, parent, b"x"), p, "RevokedHandle")
    call(rec, "revoked_child", lambda: p.write(carol, child, b"x"), p, "RevokedHandle")
    call(rec, "revoked_grand", lambda: p.write(dave, grand, b"x"), p, "RevokedHandle")
    reused = p.grant(alice, root, bob, pm.Rights.send_only())
    rec.step("reuse_slot", p, result=list(reused))
    need(reused[0] == parent[0], "reused slot id")
    need(reused[1] == parent[1] + 1, "generation advanced")
    call(rec, "old_parent_stale", lambda: p.write(bob, parent, b"x"), p, "StaleHandle")
    need(p.write(bob, reused, b"x") == 1, "reused handle works")
    parent3 = p.grant(alice, root, bob, pm.Rights(send=True, manage=True))
    child3 = p.grant(bob, parent3, carol, pm.Rights.send_only())
    revoked_child3 = p.revoke(alice, child3)
    rec.step("manage_ancestor_revoke_child", p, result=revoked_child3)
    need(revoked_child3 == 1, "manage ancestor revoke count")
    call(rec, "revoked_child3", lambda: p.write(carol, child3, b"x"), p, "RevokedHandle")
    revoked_parent3 = p.revoke(bob, parent3)
    rec.step("revoke_parent3", p, result=revoked_parent3)
    need(revoked_parent3 == 1, "parent3 revoke count")
    p.close(bob, reused)
    p.close(alice, root)
    rec.step("close_first_pipe", p)
    need(p.closed() and p.audit()["count"] == 0, "first audit clean")

    p2, root2 = pipe_cls.new(alice, 8)
    rec.step("new_second", p2, result=list(root2))
    first = p2.grant(alice, root2, bob, pm.Rights.send_only())
    for _ in range(2, pm.MAX_HANDLES):
        p2.grant(alice, root2, bob, pm.Rights.send_only())
    rec.step("fill_handle_table", p2)
    need(p2.handle_count == pm.MAX_HANDLES, "handle table full")
    call(rec, "handle_limit", lambda: p2.grant(alice, root2, bob, pm.Rights.send_only()), p2, "HandleLimit")
    p2.close(bob, first)
    reused2 = p2.grant(alice, root2, bob, pm.Rights.send_only())
    rec.step("reuse_after_limit", p2, result=list(reused2))
    need(reused2[0] == first[0] and reused2[1] == first[1] + 1, "limit reuse generation")
    revoked2 = p2.revoke(alice, root2)
    rec.step("revoke_root_cascade", p2, result=revoked2)
    need(revoked2 == pm.MAX_HANDLES, "root cascade count")
    need(p2.closed() and p2.handle_count == 0 and p2.audit()["count"] == 0, "second audit clean")
    return rec.finish(p2)


def pipe_init_reuse_and_open_convenience(pipe_cls):
    rec = Recorder("pipe_init_reuse_and_open_convenience",
                   ["open-convenience", "init-reuse", "stale-generation"])
    alice = 1
    p, read_h, write_h = pipe_cls.open(alice, 16)
    rec.step("open", p, result=[list(read_h), list(write_h)])
    need(p.handle_count == 2, "open handle count")
    need(p.live_read_handles() == 1 and p.live_write_handles() == 1, "open ends")
    need(p.audit()["count"] == 0, "open audit clean")
    need(p.write(alice, write_h, b"open") == 4, "write open")
    rec.step("write_4", p, result=4)
    need(p.read(alice, read_h, 4) == b"open", "read open")
    rec.step("read_4", p, result="open")
    call(rec, "empty_would_block", lambda: p.read(alice, read_h, 1), p, "WouldBlock")
    p.close(alice, write_h)
    need(p.read(alice, read_h, 1) == b"", "eof")
    rec.step("close_write_eof", p, result="")
    p.close(alice, read_h)
    rec.step("close_read", p)
    need(p.closed() and p.handle_count == 0 and p.audit()["count"] == 0, "closed audit clean")
    old_ep = p.endpoint
    root2 = p.init(alice, 8)
    rec.step("init_reuse", p, result=list(root2))
    need(p.endpoint[1] == old_ep[1] + 1, "endpoint generation advanced")
    need(p.capacity == 8 and p.buffered() == 0, "reset capacity/buffer")
    need(p.handle_count == 1 and p.audit()["count"] == 0, "reinit audit clean")
    call(rec, "old_read_stale", lambda: p.write(alice, read_h, b"open"), p, "StaleHandle")
    call(rec, "old_write_stale", lambda: p.write(alice, write_h, b"open"), p, "StaleHandle")
    need(p.write(alice, root2, b"open") == 4, "new root write")
    rec.step("new_root_write", p, result=4)
    need(p.read(alice, root2, 4) == b"open", "new root read")
    rec.step("new_root_read", p, result="open")
    call(rec, "init_busy", lambda: p.init(alice, 8), p, "Busy")
    p.close(alice, root2)
    rec.step("close_reinit", p)
    need(p.closed() and p.audit()["count"] == 0, "final audit clean")
    return rec.finish(p)


def close_preserves_lineage_and_ancestor_revocation(pipe_cls):
    rec = Recorder("close_preserves_lineage_and_ancestor_revocation",
                   ["close-lineage", "transitive-revocation", "attenuation"])
    root_task, alice, bob, carol = 1, 2, 3, 4
    p, root = pipe_cls.new(root_task, 16)
    rec.step("new", p, result=list(root))
    a = p.grant(root_task, root, alice, pm.Rights(receive=True, manage=True))
    b = p.grant(alice, a, bob, pm.Rights.receive_only())
    rec.step("grant_chain", p, result=[list(a), list(b)])
    p.close(alice, a)
    rec.step("close_intermediate_parent", p)
    need(p.handles[b[0] - 1].parent == a, "child parent link preserved")
    need(p.handles[a[0] - 1].state == "Revoked", "closed semantic state")
    need(p.handle_count == 2 and p.audit()["count"] == 0, "close audit clean")
    revoked = p.revoke(root_task, b)
    rec.step("root_revoke_child", p, result=revoked)
    need(revoked == 1, "live Manage ancestor reaches child through close")
    need(p.handles[b[0] - 1].state == "Revoked", "child revoked")
    call(rec, "revoked_child_read", lambda: p.read(bob, b, 1), p, "RevokedHandle")

    d = p.grant(root_task, root, alice, pm.Rights(receive=True, manage=True))
    e = p.grant(alice, d, bob, pm.Rights(receive=True, manage=True))
    f = p.grant(bob, e, carol, pm.Rights.receive_only())
    p.close(alice, d)
    rec.step("close_d_keep_descendants", p, result=[list(d), list(e), list(f)])
    need(p.audit()["count"] == 0, "descendant audit clean")
    need(p.write(root_task, root, b"z") == 1, "write through root")
    rec.step("write_z", p, result=1)
    need(p.read(carol, f, 1) == b"z", "descendant read stays live")
    rec.step("read_f_z", p, result="z")
    revoked2 = p.revoke(root_task, e)
    rec.step("root_revoke_descendant_subtree", p, result=revoked2)
    need(revoked2 == 2, "cascade through closed intermediate")
    call(rec, "revoked_e_read", lambda: p.read(bob, e, 1), p, "RevokedHandle")
    call(rec, "revoked_f_read", lambda: p.read(carol, f, 1), p, "RevokedHandle")
    p.close(root_task, root)
    rec.step("close_root", p)
    need(p.closed() and p.handle_count == 0 and p.audit()["count"] == 0,
         "final audit clean")
    return rec.finish(p)


def closed_tombstone_exhaustion_and_reclaim(pipe_cls):
    rec = Recorder("closed_tombstone_exhaustion_and_reclaim",
                   ["tombstone-exhaustion", "slot-reclaim", "generation-reuse"])
    root_task, alice, bob = 1, 2, 3
    p, root = pipe_cls.new(root_task, 16)
    rec.step("new", p, result=list(root))
    parent = p.grant(root_task, root, alice, pm.Rights(receive=True, manage=True))
    child = p.grant(alice, parent, bob, pm.Rights.receive_only())
    p.close(alice, parent)
    rec.step("close_parent_tombstone", p, result=[list(parent), list(child)])
    need(p.handles[child[0] - 1].parent == parent, "live child retains parent")
    need(p.handle_count == 2 and p.audit()["count"] == 0, "tombstone audit clean")
    for _ in range(2, pm.MAX_HANDLES - 1):
        p.grant(root_task, root, alice, pm.Rights.send_only())
    rec.step("fill_all_slots", p)
    need(p.handle_count == pm.MAX_HANDLES - 1, "one slot held by referenced tombstone")
    before = p.snapshot()
    call(rec, "tombstone_handle_limit", lambda: p.grant(
        root_task, root, alice, pm.Rights.send_only()), p, "HandleLimit")
    need(p.snapshot() == before, "failed exhaustion leaves state unchanged")
    p.close(bob, child)
    rec.step("close_last_live_descendant", p)
    need(p.handle_count == pm.MAX_HANDLES - 2, "tombstones no longer live handles")
    reused = p.grant(root_task, root, alice, pm.Rights.send_only())
    rec.step("reclaim_parent_slot", p, result=list(reused))
    need(reused[0] == parent[0], "reclaimed parent slot")
    need(reused[1] == parent[1] + 1, "generation advanced on reuse")
    call(rec, "old_parent_stale", lambda: p.write(alice, parent, b"x"), p, "StaleHandle")
    need(p.write(alice, reused, b"x") == 1, "reused slot works")
    call(rec, "old_child_revoked", lambda: p.read(bob, child, 1), p, "RevokedHandle")
    revoked = p.revoke(root_task, root)
    rec.step("revoke_root", p, result=revoked)
    need(revoked == pm.MAX_HANDLES - 1, "all live handles revoked")
    need(p.closed() and p.handle_count == 0 and p.audit()["count"] == 0,
         "final audit clean after reclaim")
    return rec.finish(p)


def deep_and_branching_tombstone_reclaim(pipe_cls):
    rec = Recorder("deep_and_branching_tombstone_reclaim",
                   ["deep-reclaim", "branch-reclaim", "slot-order", "generation-reuse"])
    root_task, alice = 1, 2
    p, root = pipe_cls.new(root_task, 16)
    rec.step("new_deep", p, result=list(root))
    chain = []
    parent = root
    parent_holder = root_task
    next_holder = 2
    for _ in range(15):
        h = p.grant(parent_holder, parent, next_holder, pm.Rights.all())
        chain.append(h)
        parent = h
        parent_holder = next_holder
        next_holder += 1
    rec.step("deep_chain_full", p, result=[list(h) for h in chain])
    need(p.handle_count == 16 and p.audit()["count"] == 0, "deep chain full")
    for idx in range(14):
        p.close(idx + 2, chain[idx])
    rec.step("deep_intermediates_closed", p)
    need(p.handle_count == 2 and p.audit()["count"] == 0, "deep close counts")
    call(rec, "deep_referenced_tombstones_limit",
         lambda: p.grant(root_task, root, alice, pm.Rights.send_only()),
         p, "HandleLimit")
    p.close(16, chain[14])
    rec.step("deep_leaf_closed", p)
    need(p.handle_count == 1 and p.audit()["count"] == 0, "deep leaf closed")
    r1 = p.grant(root_task, root, alice, pm.Rights.send_only())
    r2 = p.grant(root_task, root, alice, pm.Rights.send_only())
    rec.step("deep_reclaim_two", p, result=[list(r1), list(r2)])
    need(r1 == (chain[0][0], chain[0][1] + 1), "deep first tombstone slot")
    need(r2 == (chain[1][0], chain[1][1] + 1), "deep second tombstone slot")
    call(rec, "deep_old_tombstone_stale",
         lambda: p.write(alice, chain[0], b"x"), p, "StaleHandle")
    need(p.write(alice, r1, b"x") == 1, "deep reused works")
    revoked = p.revoke(root_task, root)
    rec.step("deep_revoke_root", p, result=revoked)
    need(revoked == 3, "deep revoke live count")
    need(p.closed() and p.handle_count == 0 and p.audit()["count"] == 0,
         "deep final audit clean")

    p2, root2 = pipe_cls.new(1, 16)
    rec.step("new_branch", p2, result=list(root2))
    a = p2.grant(1, root2, 2, pm.Rights(send=True, receive=True, manage=True))
    b = p2.grant(2, a, 3, pm.Rights(send=True, receive=True, manage=True))
    c = p2.grant(2, a, 4, pm.Rights.send_only())
    d = p2.grant(3, b, 5, pm.Rights.send_only())
    p2.close(2, a)
    p2.close(3, b)
    rec.step("branch_close_a_b", p2, result=[list(a), list(b), list(c), list(d)])
    need(p2.handle_count == 3 and p2.audit()["count"] == 0, "branch close counts")
    for _ in range(11):
        p2.grant(1, root2, 6, pm.Rights.send_only())
    rec.step("branch_fill", p2)
    call(rec, "branch_two_tombstones_pin", lambda: p2.grant(
        1, root2, 6, pm.Rights.send_only()), p2, "HandleLimit")
    call(rec, "branch_revoke_closed_rejected",
         lambda: p2.revoke(1, b), p2, "RevokedHandle")
    p2.close(5, d)
    rec.step("branch_close_d", p2)
    rb = p2.grant(1, root2, 6, pm.Rights.send_only())
    rec.step("branch_reclaim_b", p2, result=list(rb))
    need(rb == (b[0], b[1] + 1), "branch b reclaimed")
    rd = p2.grant(1, root2, 6, pm.Rights.send_only())
    rec.step("branch_reclaim_d", p2, result=list(rd))
    need(rd == (d[0], d[1] + 1), "branch d reclaimed")
    call(rec, "branch_a_still_pinned", lambda: p2.grant(
        1, root2, 6, pm.Rights.send_only()), p2, "HandleLimit")
    p2.close(4, c)
    rec.step("branch_close_c", p2)
    ra = p2.grant(1, root2, 6, pm.Rights.send_only())
    rec.step("branch_reclaim_a", p2, result=list(ra))
    need(ra == (a[0], a[1] + 1), "branch a reclaimed")
    call(rec, "branch_old_a_stale",
         lambda: p2.write(2, a, b"x"), p2, "StaleHandle")
    call(rec, "branch_old_b_stale",
         lambda: p2.write(3, b, b"x"), p2, "StaleHandle")
    revoked2 = p2.revoke(1, root2)
    rec.step("branch_revoke_root", p2, result=revoked2)
    need(revoked2 == 15, "branch revoke count")
    need(p2.closed() and p2.handle_count == 0 and p2.audit()["count"] == 0,
         "branch final audit clean")
    return rec.finish(p2)


def nested_closed_ancestors_preserve_lineage(pipe_cls):
    rec = Recorder("nested_closed_ancestors_preserve_lineage",
                   ["nested-tombstone", "closed-holder", "revocation"])
    root_task, alice, bob, carol = 1, 2, 3, 4
    p, root = pipe_cls.new(root_task, 16)
    rec.step("new", p, result=list(root))
    a = p.grant(root_task, root, alice, pm.Rights(receive=True, manage=True))
    b = p.grant(alice, a, bob, pm.Rights(receive=True, manage=True))
    c = p.grant(bob, b, carol, pm.Rights.receive_only())
    p.close(alice, a)
    p.close(bob, b)
    rec.step("nested_closed", p, result=[list(a), list(b), list(c)])
    need(p.handle_count == 2 and p.audit()["count"] == 0, "nested close counts")
    call(rec, "closed_holder_not_authorized",
         lambda: p.revoke(alice, c), p, "NotAuthorized")
    call(rec, "revoke_closed_tombstone",
         lambda: p.revoke(root_task, b), p, "RevokedHandle")
    need(p.write(root_task, root, b"q") == 1, "write through nested tombstones")
    rec.step("write_q", p, result=1)
    need(p.read(carol, c, 1) == b"q", "read leaf through nested tombstones")
    rec.step("read_q", p, result="q")
    revoked = p.revoke(root_task, c)
    rec.step("root_revoke_leaf", p, result=revoked)
    need(revoked == 1, "root revoke leaf count")
    call(rec, "leaf_revoked", lambda: p.read(carol, c, 1), p, "RevokedHandle")
    p.close(root_task, root)
    rec.step("close_root", p)
    need(p.closed() and p.handle_count == 0 and p.audit()["count"] == 0,
         "nested final audit clean")
    return rec.finish(p)


def send_only_close_lineage_revocation(pipe_cls):
    rec = Recorder("send_only_close_lineage_revocation",
                   ["send-only", "close-lineage", "revocation"])
    root_task, alice, bob = 1, 2, 3
    p, root = pipe_cls.new(root_task, 16)
    rec.step("new", p, result=list(root))
    a = p.grant(root_task, root, alice, pm.Rights(send=True, manage=True))
    b = p.grant(alice, a, bob, pm.Rights.send_only())
    p.close(alice, a)
    rec.step("close_send_manage_parent", p, result=[list(a), list(b)])
    need(p.handle_count == 2 and p.audit()["count"] == 0, "send close counts")
    need(p.write(bob, b, b"x") == 1, "send-only child live through close")
    rec.step("write_x", p, result=1)
    revoked = p.revoke(root_task, b)
    rec.step("root_revoke_send_only", p, result=revoked)
    need(revoked == 1, "send-only revoke count")
    call(rec, "revoked_send_only_write",
         lambda: p.write(bob, b, b"x"), p, "RevokedHandle")
    need(p.read(root_task, root, 1) == b"x", "buffered byte readable")
    rec.step("read_x", p, result="x")
    p.close(root_task, root)
    rec.step("close_root", p)
    need(p.closed() and p.handle_count == 0 and p.audit()["count"] == 0,
         "send final audit clean")
    return rec.finish(p)


def zero_length_broken_pipe_semantics(pipe_cls):
    rec = Recorder("zero_length_broken_pipe_semantics",
                   ["zero-length", "broken-pipe", "authority-order"])
    root_task, alice, bob, carol = 1, 2, 3, 4
    p, rh, wh = pipe_cls.open(root_task, 16)
    rec.step("open", p, result=[list(rh), list(wh)])
    need(p.write(root_task, wh, b"abc") == 3, "write abc")
    rec.step("write_abc", p, result=3)
    p.close(root_task, rh)
    rec.step("close_read", p)
    need(p.read_closed() and not p.write_closed() and p.buffered() == 3,
         "broken state")
    call(rec, "zero_write_broken_returns_zero",
         lambda: p.write(root_task, wh, b""), p, None)
    need(p.buffered() == 3, "zero write no mutation")
    call(rec, "zero_write_invalid_actor",
         lambda: p.write(0, wh, b""), p, "InvalidActor")
    call(rec, "zero_write_wrong_holder",
         lambda: p.write(alice, wh, b""), p, "WrongHolder")
    call(rec, "zero_write_revoked_handle",
         lambda: p.write(root_task, rh, b""), p, "RevokedHandle")
    call(rec, "nonzero_write_broken_pipe",
         lambda: p.write(root_task, wh, b"x"), p, "BrokenPipe")
    need(p.buffered() == 3, "broken nonzero no mutation")
    p.close(root_task, wh)
    rec.step("close_write", p)
    need(p.closed() and p.buffered() == 0 and p.audit()["count"] == 0,
         "open final audit clean")

    p2, root2 = pipe_cls.new(root_task, 16)
    r2 = p2.grant(root_task, root2, alice, pm.Rights.receive_only())
    w2 = p2.grant(root_task, root2, bob, pm.Rights.send_only())
    m2 = p2.grant(root_task, root2, carol, pm.Rights(manage=True))
    p2.close(root_task, root2)
    p2.close(alice, r2)
    p2.close(bob, w2)
    rec.step("manage_only_closed", p2, result=[list(r2), list(w2), list(m2)])
    need(p2.closed() and p2.handle_count == 1 and p2.audit()["count"] == 0,
         "manage-only closed state")
    call(rec, "zero_write_closed_pipe",
         lambda: p2.write(carol, m2, b""), p2, "Closed")
    call(rec, "nonzero_write_closed_pipe",
         lambda: p2.write(carol, m2, b"x"), p2, "Closed")
    call(rec, "zero_write_invalid_actor_closed",
         lambda: p2.write(0, m2, b""), p2, "InvalidActor")
    p2.close(carol, m2)
    rec.step("close_manage", p2)
    need(p2.handle_count == 0 and p2.audit()["count"] == 0,
         "closed final audit clean")
    return rec.finish(p2)


def feasible_generation_boundaries(pipe_cls):
    rec = Recorder("feasible_generation_boundaries",
                   ["generation-monotonic", "init-generation", "handle-id-boundary"])
    root_task, alice = 1, 2
    p, root = pipe_cls.new(root_task, 64)
    rec.step("new", p, result=list(root))
    need(p.endpoint[1] == 1 and root == (1, 1), "initial generations")
    prev = root
    for i in range(32):
        child = p.grant(root_task, root, alice, pm.Rights.send_only())
        need(child[0] == 2 and child[1] == i + 1, "reuse generation monotonic")
        if i > 0:
            call(rec, f"stale_prev_{i}",
                 lambda child=child, prev=prev: p.write(alice, prev, b"g"),
                 p, "StaleHandle")
        need(p.write(alice, child, b"g") == 1, "child usable")
        p.close(alice, child)
        prev = child
    rec.step("reuse_32_cycles", p)
    need(p.handle_count == 1 and p.audit()["count"] == 0, "reuse cycle audit")
    prev_root = root
    p.close(root_task, root)
    for j in range(16):
        next_root = p.init(root_task, 16)
        need(p.endpoint[1] == j + 2, "endpoint generation monotonic")
        need(next_root == (1, j + 2), "root generation monotonic")
        call(rec, f"stale_prev_root_{j}",
             lambda next_root=next_root, prev_root=prev_root: p.write(
                 root_task, prev_root, b"g"), p, "StaleHandle")
        prev_root = next_root
        p.close(root_task, next_root)
    rec.step("init_16_cycles", p)
    need(p.handle_count == 0 and p.audit()["count"] == 0, "init cycle audit")

    p2, root2 = pipe_cls.new(root_task, 16)
    rec.step("new_boundary", p2, result=list(root2))
    for n in range(1, pm.MAX_HANDLES):
        h = p2.grant(root_task, root2, alice, pm.Rights.send_only())
        need(h == (n + 1, 1), "slot/address boundary ordering")
    rec.step("fill_slot_boundary", p2)
    need(p2.handle_count == pm.MAX_HANDLES, "full table count")
    call(rec, "slot_limit", lambda: p2.grant(
        root_task, root2, alice, pm.Rights.send_only()), p2, "HandleLimit")
    call(rec, "forged_over_boundary", lambda: p2.write(
        alice, (pm.MAX_HANDLES + 1, 1), b"g"), p2, "StaleHandle")
    call(rec, "forged_zero_generation", lambda: p2.write(
        root_task, (1, 0), b"g"), p2, "StaleHandle")
    call(rec, "forged_wrong_generation", lambda: p2.write(
        root_task, (1, 2), b"g"), p2, "StaleHandle")
    revoked = p2.revoke(root_task, root2)
    rec.step("revoke_boundary_root", p2, result=revoked)
    need(revoked == pm.MAX_HANDLES, "boundary revoke count")
    need(p2.closed() and p2.handle_count == 0 and p2.audit()["count"] == 0,
         "boundary final audit clean")
    return rec.finish(p2)


_DISPATCH = {
    "authority_grant_attenuation_and_stale_handles": authority_grant_attenuation_and_stale_handles,
    "fifo_byte_stream_and_partial_reads": fifo_byte_stream_and_partial_reads,
    "atomic_small_write_and_backpressure": atomic_small_write_and_backpressure,
    "close_write_drains_then_eof": close_write_drains_then_eof,
    "close_read_broken_pipe": close_read_broken_pipe,
    "multiple_ends_close_semantics": multiple_ends_close_semantics,
    "failure_ordering_earliest_failure_wins": failure_ordering_earliest_failure_wins,
    "revocation_cascade_and_generation_reuse": revocation_cascade_and_generation_reuse,
    "pipe_init_reuse_and_open_convenience": pipe_init_reuse_and_open_convenience,
    "close_preserves_lineage_and_ancestor_revocation":
        close_preserves_lineage_and_ancestor_revocation,
    "closed_tombstone_exhaustion_and_reclaim": closed_tombstone_exhaustion_and_reclaim,
    "deep_and_branching_tombstone_reclaim": deep_and_branching_tombstone_reclaim,
    "nested_closed_ancestors_preserve_lineage": nested_closed_ancestors_preserve_lineage,
    "send_only_close_lineage_revocation": send_only_close_lineage_revocation,
    "zero_length_broken_pipe_semantics": zero_length_broken_pipe_semantics,
    "feasible_generation_boundaries": feasible_generation_boundaries,
}


def run_scenario(name: str, pipe_cls=pm.CorrectedPipe) -> dict:
    if name not in _DISPATCH:
        raise KeyError(name)
    return _DISPATCH[name](pipe_cls)


def run_all(pipe_cls=pm.CorrectedPipe) -> dict[str, dict]:
    return {name: run_scenario(name, pipe_cls) for name in SCENARIOS}
