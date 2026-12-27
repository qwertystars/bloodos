#!/usr/bin/env python3
"""Deterministic lightweight state oracle for the bounded descriptor table.

Exercises the same mechanics as `fdtable.blood` over the published VFS handle
contract: named scenarios, generation fault injection, and an exhaustive
bounded action-sequence sweep with audit/atomicity invariants. Host Python model
only; no Blood compiler, QEMU, scope, external scratch, Git write, delegation,
or wait is used. No `__pycache__` is created (`-B` supported).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import itertools
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402
ROOT = pp.find_checkout_root(HERE)
import fd_model as fm  # noqa: E402

U64_MAX = fm.U64_MAX
EVIDENCE = LANE / "evidence" / "oracle.json"
SOURCE = LANE / "fdtable.blood"

SCENARIO_NAMES = [
    "config_owner_capacity_and_open_atomic",
    "dup_shared_offset_per_fd_cloexec_lowest",
    "dup2_atomic_overwrite_invalid_source_samefd",
    "dup3_flags_samefd_target_generation",
    "fdupfd_min_search_invalid_arg_and_capacity",
    "fd_flags_fcntl_mask_and_token_staleness",
    "close_last_release_and_generation_reuse",
    "exec_cloexec_shared_ofd_and_release_once",
    "attach_duplicate_handle_and_independent_ofds",
    "backing_revocation_audit_failclosed",
    "generation_exhaustion_open_and_dup2_atomic",
    "validation_order_and_failure_atomicity",
    "dup2_same_ofd_cloexec_and_revoked_target_failclosed",
    "exec_revoked_backing_teardown_preflight",
    "live_ownership_failure_and_generation_bounds",
]

SWEEP_ACTIONS = [
    "open_f",
    "open_g",
    "dup_first",
    "close_first",
    "cloexec_first",
    "exec",
    "dup2_first_to_1",
    "fdup_min2",
]


class OracleError(Exception):
    pass


def expect_ok(fn, trace: fm.Trace):
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001
        raise OracleError(f"unexpected {getattr(exc, 'full_kind', type(exc).__name__)}") from exc
    trace.assertions += 1
    return result


def expect_error(fn, kind: str, trace: fm.Trace):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        actual = getattr(exc, "full_kind", None) or getattr(exc, "kind", None) or type(exc).__name__
        trace.need(actual == kind or actual.split(".")[-1] == kind.split(".")[-1],
                   f"error={actual} expected={kind}")
        return
    raise OracleError(f"expected {kind} but succeeded")


def setup(owner=1, files=("f", "g"), vfs_config=None, table_config=None, trace=None):
    trace = trace or fm.Trace()
    vfs = fm.VfsModel(owner, vfs_config or {"max_nodes": 16, "max_handles": 16, "max_mounts": 4}, trace)
    root = vfs.root_handle()
    for name in files:
        h = vfs.create_file(owner, root, name.encode())
        vfs.close_handle(owner, h)
    table = fm.FdTableModel(owner, table_config or {"max_fds": 8, "max_ofds": 8}, trace)
    return vfs, root, table, trace


def open_path(table, vfs, root, name="f", cloexec=False):
    return table.open(vfs, root, name, None, {"read": True}, cloexec)["fd"]


def point(vfs, table, fd):
    return table.fd_info(vfs, fd)


# --- Named scenarios -------------------------------------------------------

def sc_config_owner_capacity_and_open_atomic(trace):
    expect_error(lambda: fm.FdTableModel(1, {"max_fds": 0, "max_ofds": 1}), "FdError.InvalidConfig", trace)
    expect_error(lambda: fm.FdTableModel(1, {"max_fds": 17, "max_ofds": 1}), "FdError.InvalidConfig", trace)
    expect_error(lambda: fm.FdTableModel(1, {"max_fds": 1, "max_ofds": 17}), "FdError.InvalidConfig", trace)
    expect_error(lambda: fm.FdTableModel(0, {"max_fds": 1, "max_ofds": 1}), "FdError.InvalidPrincipal", trace)
    vfs, root, table, _ = setup(table_config={"max_fds": 1, "max_ofds": 1}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    trace.need(expect_ok(lambda: table.audit(vfs), trace)["count"] == 0, "initial-audit-clean")
    trace.need(vfs.counts()["handles"] == 2, "open-handle-count")
    expect_error(lambda: open_path(table, vfs, root, "g"), "FdError.DescriptorLimit", trace)
    trace.need(vfs.counts()["handles"] == 2 and table.fd_count() == 1, "open-fd-limit-atomic")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    fd0b = expect_ok(lambda: open_path(table, vfs, root, "g"), trace)
    trace.need(fd0b == (0, 2) and table.fd_count() == 1 and table.ofd_count() == 1, "reuse-generation")
    expect_ok(lambda: table.audit(vfs), trace)
    trace.need(vfs.audit()["count"] == 0, "vfs-clean")
    trace.ev("config_owner_capacity", fd0, fd0b, table.audit(vfs)["count"])


def sc_dup_shared_offset_per_fd_cloexec_lowest(trace):
    vfs, root, table, _ = setup(table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f", cloexec=True), trace)
    fd1 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    trace.need(fd1 == (1, 1), "dup-lowest")
    i0, i1 = point(vfs, table, fd0), point(vfs, table, fd1)
    trace.need(i0["refs"] == 2 and i1["refs"] == 2 and i0["ofd"] == i1["ofd"], "dup-shares-ofd")
    trace.need(i0["cloexec"] is True and i1["cloexec"] is False, "dup-clears-cloexec")
    trace.need(table.get_fd_flags(vfs, fd0)["flags"] == 1
               and table.get_fd_flags(vfs, fd1)["flags"] == 0, "per-fd-flags")
    expect_ok(lambda: table.set_offset(vfs, fd0, 7), trace)
    trace.need(table.offset(vfs, fd1)["offset"] == 7, "shared-offset-a")
    trace.need(table.advance_offset(vfs, fd1, 3)["offset"] == 10, "shared-offset-b")
    trace.need(table.offset(vfs, fd0)["offset"] == 10, "shared-offset-c")
    expect_error(lambda: table.advance_offset(vfs, fd1, U64_MAX), "FdError.OffsetOverflow", trace)
    trace.need(table.offset(vfs, fd0)["offset"] == 10, "offset-atomic")
    expect_ok(lambda: table.set_fd_flags(vfs, fd0, 0), trace)
    trace.need(table.get_fd_flags(vfs, fd1)["flags"] == 0, "flags-independent")
    fd2 = expect_ok(lambda: open_path(table, vfs, root, "g"), trace)
    trace.need(fd2 == (2, 1), "open-lowest")
    trace.need(table.offset(vfs, fd2)["offset"] == 0, "separate-ofd-offset")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    trace.need(table.offset(vfs, fd1)["offset"] == 10 and point(vfs, table, fd1)["refs"] == 1,
               "close-keeps-shared")
    trace.need(table.audit(vfs)["count"] == 0, "audit-clean")
    trace.ev("dup_shared", fd0, fd1, fd2, table.offset(vfs, fd1)["offset"])


def sc_dup2_atomic_overwrite_invalid_source_samefd(trace):
    vfs, root, table, _ = setup(table_config={"max_fds": 3, "max_ofds": 3}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    fd1 = expect_ok(lambda: open_path(table, vfs, root, "g"), trace)
    expect_ok(lambda: table.set_offset(vfs, fd1, 4), trace)
    expect_ok(lambda: table.set_fd_flags(vfs, fd0, fm.FD_CLOEXEC), trace)
    expect_error(lambda: table.dup2(vfs, (1, 2), 0), "FdError.StaleFd", trace)
    trace.need(point(vfs, table, fd0)["offset"] == 0
               and point(vfs, table, fd1)["offset"] == 4, "invalid-source-preserves-target")
    trace.need(vfs.counts()["handles"] == 3, "invalid-source-no-vfs-close")
    replaced = expect_ok(lambda: table.dup2(vfs, fd0, 1), trace)["fd"]
    trace.need(replaced == (1, 2), "target-generation-advances")
    trace.need(point(vfs, table, replaced)["cloexec"] is False
               and point(vfs, table, replaced)["refs"] == 2, "target-shared-new")
    trace.need(vfs.counts()["handles"] == 2, "target-last-ofd-released")
    expect_error(lambda: table.close(vfs, fd1), "FdError.StaleFd", trace)
    same = expect_ok(lambda: table.dup2(vfs, fd0, 0), trace)["fd"]
    trace.need(same == fd0 and table.get_fd_flags(vfs, fd0)["flags"] == 1, "same-fd-noop-preserves")
    expect_error(lambda: table.dup2(vfs, fd0, 3), "FdError.BadFd", trace)
    fd2 = expect_ok(lambda: table.dup2(vfs, fd0, 2), trace)["fd"]
    trace.need(fd2 == (2, 1) and point(vfs, table, fd2)["refs"] == 3, "free-target")
    trace.need(table.audit(vfs)["count"] == 0, "audit-clean")
    trace.ev("dup2", replaced, fd2, table.fd_count(), vfs.counts()["handles"])


def sc_dup3_flags_samefd_target_generation(trace):
    vfs, root, table, _ = setup(table_config={"max_fds": 3, "max_ofds": 3}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    expect_ok(lambda: table.set_fd_flags(vfs, fd0, fm.FD_CLOEXEC), trace)
    expect_error(lambda: table.dup3(vfs, fd0, 0, 0), "FdError.InvalidArgument", trace)
    expect_error(lambda: table.dup3(vfs, fd0, 0, fm.O_CLOEXEC), "FdError.InvalidArgument", trace)
    expect_error(lambda: table.dup3(vfs, fd0, 0, 2), "FdError.InvalidFlags", trace)
    expect_error(lambda: table.dup3(vfs, fd0, 1, fm.O_CLOEXEC | 1), "FdError.InvalidFlags", trace)
    trace.need(table.fd_count() == 1 and table.cloexec_count() == 1, "invalid-flags-atomic")
    t1 = expect_ok(lambda: table.dup3(vfs, fd0, 1, fm.O_CLOEXEC), trace)["fd"]
    trace.need(t1 == (1, 1) and point(vfs, table, t1)["cloexec"] is True, "cloexec-target")
    t2 = expect_ok(lambda: table.dup3(vfs, fd0, 1, 0), trace)["fd"]
    trace.need(t2 == (1, 2) and point(vfs, table, t2)["cloexec"] is False, "clear-cloexec-target")
    expect_error(lambda: table.close(vfs, t1), "FdError.StaleFd", trace)
    expect_error(lambda: table.dup3(vfs, fd0, 3, 0), "FdError.BadFd", trace)
    forged = (2, 0)
    expect_error(lambda: table.dup3(vfs, forged, 2, 2), "FdError.InvalidFlags", trace)
    expect_error(lambda: table.dup3(vfs, forged, 2, 0), "FdError.InvalidArgument", trace)
    expect_error(lambda: table.dup3(vfs, forged, 1, 0), "FdError.StaleFd", trace)
    trace.need(table.audit(vfs)["count"] == 0, "audit-clean")
    trace.ev("dup3", t1, t2, table.cloexec_count())


def sc_fdupfd_min_search_invalid_arg_and_capacity(trace):
    vfs, root, table, _ = setup(files=("f",), table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    two = expect_ok(lambda: table.dup_fd(vfs, fd0, 2, False), trace)["fd"]
    three = expect_ok(lambda: table.dup_fd(vfs, fd0, 2, True), trace)["fd"]
    one = expect_ok(lambda: table.dup_fd(vfs, fd0, 0, False), trace)["fd"]
    trace.need(two == (2, 1) and three == (3, 1) and one == (1, 1), "min-search-order")
    trace.need(table.get_fd_flags(vfs, three)["flags"] == 1, "fdupfd-cloexec")
    expect_error(lambda: table.dup_fd(vfs, fd0, 0, False), "FdError.DescriptorLimit", trace)
    expect_ok(lambda: table.close(vfs, one), trace)
    expect_error(lambda: table.dup_fd(vfs, fd0, 2, False), "FdError.DescriptorLimit", trace)
    expect_error(lambda: table.dup_fd(vfs, fd0, 4, False), "FdError.InvalidArgument", trace)
    expect_error(lambda: table.dup_fd(vfs, fd0, U64_MAX, False), "FdError.InvalidArgument", trace)
    expect_error(lambda: table.dup_fd(vfs, (0, 0), 99, False), "FdError.StaleFd", trace)
    reused = expect_ok(lambda: table.dup_fd(vfs, fd0, 1, False), trace)["fd"]
    trace.need(reused == (1, 2), "min-reuse-generation")
    expect_ok(lambda: table.set_offset(vfs, three, 9), trace)
    trace.need(table.offset(vfs, fd0)["offset"] == 9, "fdupfd-shares-ofd")
    trace.need(table.audit(vfs)["count"] == 0, "audit-clean")
    trace.ev("fdupfd", two, three, one, reused)


def sc_fd_flags_fcntl_mask_and_token_staleness(trace):
    vfs, root, table, _ = setup(files=("f",), table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    fd1 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    expect_ok(lambda: table.set_fd_flags(vfs, fd0, fm.FD_CLOEXEC), trace)
    trace.need(table.get_fd_flags(vfs, fd0)["flags"] == 1
               and table.get_fd_flags(vfs, fd1)["flags"] == 0, "per-fd")
    for raw, applied in ((255, 1), (254, 0), (2, 0), (3, 1)):
        out = expect_ok(lambda raw=raw: table.set_fd_flags(vfs, fd0, raw), trace)
        trace.need(out["flags"] == applied
                   and table.get_fd_flags(vfs, fd0)["flags"] == applied, f"mask-{raw}")
    expect_ok(lambda: table.close(vfs, fd1), trace)
    expect_error(lambda: table.get_fd_flags(vfs, fd1), "FdError.BadFd", trace)
    expect_error(lambda: table.get_fd_flags(vfs, (1, 0)), "FdError.StaleFd", trace)
    expect_error(lambda: table.get_fd_flags(vfs, (4, 1)), "FdError.StaleFd", trace)
    trace.need(table.audit(vfs)["count"] == 0, "audit-clean")
    trace.ev("fd_flags", table.get_fd_flags(vfs, fd0)["flags"])


def sc_close_last_release_and_generation_reuse(trace):
    vfs, root, table, _ = setup(files=("f",), table_config={"max_fds": 2, "max_ofds": 2}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    fd1 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    old_ofd = point(vfs, table, fd0)["ofd"]
    trace.need(vfs.counts()["handles"] == 2, "one-vfs-handle")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    trace.need(vfs.counts()["handles"] == 2, "dup-close-keeps-handle")
    expect_ok(lambda: table.close(vfs, fd1), trace)
    trace.need(vfs.counts()["handles"] == 1, "last-close-releases-handle")
    expect_error(lambda: table.offset(vfs, fd1), "FdError.BadFd", trace)
    fd0b = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    trace.need(fd0b == (0, 2), "fd-generation-increments")
    trace.need(point(vfs, table, fd0b)["ofd"] == (old_ofd[0], 2), "ofd-generation-increments")
    expect_error(lambda: table.close(vfs, fd0), "FdError.StaleFd", trace)
    fd1b = expect_ok(lambda: table.dup(vfs, fd0b)["fd"], trace)
    trace.need(fd1b == (1, 2), "dup-generation-increments")
    expect_error(lambda: table.close(vfs, fd1), "FdError.StaleFd", trace)
    trace.need(table.audit(vfs)["count"] == 0 and vfs.audit()["count"] == 0, "audit-clean")
    trace.ev("close_reuse", old_ofd, fd0b, fd1b)


def sc_exec_cloexec_shared_ofd_and_release_once(trace):
    vfs, root, table, _ = setup(table_config={"max_fds": 6, "max_ofds": 4}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    fd1 = expect_ok(lambda: open_path(table, vfs, root, "g", cloexec=True), trace)
    fd2 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    expect_ok(lambda: table.set_fd_flags(vfs, fd2, fm.FD_CLOEXEC), trace)
    fd3 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    expect_ok(lambda: table.set_offset(vfs, fd0, 5), trace)
    expect_ok(lambda: table.set_offset(vfs, fd1, 9), trace)
    trace.need(vfs.counts()["handles"] == 3, "pre-exec")
    report = expect_ok(lambda: table.exec(vfs), trace)
    trace.need(report == {"closed_fds": 2, "released_ofds": 1}, "exec-report")
    trace.need(vfs.counts()["handles"] == 2, "exec-releases-g-handle")
    trace.need(point(vfs, table, fd0)["refs"] == 2 and point(vfs, table, fd3)["offset"] == 5,
               "exec-preserves-shared-offset")
    expect_error(lambda: table.offset(vfs, fd1), "FdError.BadFd", trace)
    expect_error(lambda: table.close(vfs, fd2), "FdError.BadFd", trace)
    trace.need(table.fd_count() == 2 and table.ofd_count() == 1 and table.cloexec_count() == 0,
               "exec-counts")
    # Release-once for all-cloexec shared OFD.
    vfs2, root2, table2, _ = setup(files=("f",), table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    a = expect_ok(lambda: open_path(table2, vfs2, root2, "f", cloexec=True), trace)
    b = expect_ok(lambda: table2.dup(vfs2, a)["fd"], trace)
    expect_ok(lambda: table2.set_fd_flags(vfs2, b, fm.FD_CLOEXEC), trace)
    rep2 = expect_ok(lambda: table2.exec(vfs2), trace)
    trace.need(rep2 == {"closed_fds": 2, "released_ofds": 1}
               and vfs2.counts()["handles"] == 1, "exec-shared-release-once")
    trace.need(table.audit(vfs)["count"] == 0 and table2.audit(vfs2)["count"] == 0, "audit-clean")
    trace.ev("exec", report, rep2)


def sc_attach_duplicate_handle_and_independent_ofds(trace):
    vfs, root, table, _ = setup(files=("f",), table_config={"max_fds": 3, "max_ofds": 2}, trace=trace)
    h1 = expect_ok(lambda: vfs.open_path(1, root, "f", None, {"read": True}), trace)["handle"]
    fd0 = expect_ok(lambda: table.attach(vfs, h1, False), trace)["fd"]
    expect_error(lambda: table.attach(vfs, h1, False), "FdError.HandleAlreadyOpen", trace)
    h2 = expect_ok(lambda: vfs.open_path(1, root, "f", None, {"read": True}), trace)["handle"]
    fd1 = expect_ok(lambda: table.attach(vfs, h2, False), trace)["fd"]
    trace.need(point(vfs, table, fd0)["ofd"] != point(vfs, table, fd1)["ofd"], "independent-ofd")
    expect_ok(lambda: table.set_offset(vfs, fd0, 4), trace)
    trace.need(table.offset(vfs, fd1)["offset"] == 0, "independent-offset")
    expect_error(lambda: table.attach(vfs, (2, 1), False), "VfsError.StaleHandle", trace)
    vfs3 = fm.VfsModel(1, {"max_nodes": 8, "max_handles": 8, "max_mounts": 4}, trace)
    root3 = vfs3.root_handle()
    h = vfs3.create_file(1, root3, b"f")
    vfs3.close_handle(1, h)
    hx = vfs3.open_path(1, root3, "f", None, {"read": True})["handle"]
    table3 = fm.FdTableModel(1, {"max_fds": 3, "max_ofds": 1}, trace)
    expect_ok(lambda: table3.attach(vfs3, hx, False), trace)
    hy = vfs3.open_path(1, root3, "f", None, {"read": True})["handle"]
    expect_error(lambda: table3.attach(vfs3, hy, False), "FdError.OpenFileLimit", trace)
    trace.need(table3.fd_count() == 1 and table3.ofd_count() == 1, "attach-limit-atomic")
    trace.need(table.audit(vfs)["count"] == 0, "audit-clean")
    trace.ev("attach", fd0, fd1)


def sc_backing_revocation_audit_failclosed(trace):
    vfs, root, table, _ = setup(files=("f",), table_config={"max_fds": 3, "max_ofds": 3}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    trace.need(table.audit(vfs)["count"] == 0, "clean-before")
    handle = point(vfs, table, fd0)["handle"]
    expect_ok(lambda: vfs.close_handle(1, handle), trace)
    report = expect_ok(lambda: table.audit(vfs), trace)
    trace.need(report["count"] == 1 and report["first"] == "BackingHandleInvalid", "audit-detects")
    for fn, kind in (
        (lambda: table.offset(vfs, fd0), "VfsError.RevokedHandle"),
        (lambda: table.dup(vfs, fd0), "VfsError.RevokedHandle"),
        (lambda: table.close(vfs, fd0), "VfsError.RevokedHandle"),
    ):
        expect_error(fn, kind, trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1, "revoked-failclosed-atomic")
    trace.need(vfs.counts()["handles"] == 1, "no-extra-handle-close")
    trace.ev("revocation", report)


def sc_generation_exhaustion_open_and_dup2_atomic(trace):
    # fd generation exhaustion before VFS open must leak no handle.
    vfs, root, table, _ = setup(table_config={"max_fds": 3, "max_ofds": 3}, trace=trace)
    table.inject_generation("fd", 1, U64_MAX)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    expect_error(lambda: open_path(table, vfs, root, "g"), "FdError.GenerationExhausted", trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1
               and vfs.counts()["handles"] == 2, "fd-gen-exhaustion-atomic")
    # OFD generation exhaustion before VFS open.
    vfs2, root2, table2, _ = setup(table_config={"max_fds": 3, "max_ofds": 2}, trace=trace)
    table2.inject_generation("ofd", 1, U64_MAX)
    expect_ok(lambda: open_path(table2, vfs2, root2, "f"), trace)
    expect_error(lambda: open_path(table2, vfs2, root2, "g"), "FdError.GenerationExhausted", trace)
    trace.need(table2.fd_count() == 1 and table2.ofd_count() == 1
               and vfs2.counts()["handles"] == 2, "ofd-gen-exhaustion-atomic")
    # dup2 overwriting an open target with exhausted target generation is atomic.
    vfs3, root3, table3, _ = setup(table_config={"max_fds": 2, "max_ofds": 2}, trace=trace)
    a = expect_ok(lambda: open_path(table3, vfs3, root3, "f"), trace)
    b = expect_ok(lambda: open_path(table3, vfs3, root3, "g"), trace)
    expect_ok(lambda: table3.set_offset(vfs3, b, 8), trace)
    table3.inject_generation("fd", 1, U64_MAX)
    expect_error(lambda: table3.dup2(vfs3, a, 1), "FdError.GenerationExhausted", trace)
    trace.need(table3.offset(vfs3, (1, U64_MAX))["offset"] == 8
               and table3.offset(vfs3, a)["offset"] == 0, "dup2-gen-exhaustion-atomic")
    trace.need(table3.fd_count() == 2 and table3.ofd_count() == 2
               and vfs3.counts()["handles"] == 3, "dup2-gen-counts")
    trace.need(table.audit(vfs)["count"] == 0 and table2.audit(vfs2)["count"] == 0, "audit-clean")
    trace.ev("gen_exhaust", fd0, table3.offset(vfs3, a))


def sc_validation_order_and_failure_atomicity(trace):
    vfs, root, table, _ = setup(table_config={"max_fds": 2, "max_ofds": 1}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    fd1 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    expect_error(lambda: open_path(table, vfs, root, "g"), "FdError.DescriptorLimit", trace)
    trace.need(vfs.counts()["handles"] == 2, "fd-limit-preflight-no-leak")
    expect_ok(lambda: table.close(vfs, fd1), trace)
    expect_error(lambda: open_path(table, vfs, root, "g"), "FdError.OpenFileLimit", trace)
    trace.need(vfs.counts()["handles"] == 2, "ofd-limit-preflight-no-leak")
    expect_error(lambda: table.dup2(vfs, fd0, 2), "FdError.BadFd", trace)
    expect_error(lambda: table.dup2(vfs, (0, 0), 2), "FdError.BadFd", trace)
    expect_error(lambda: table.dup3(vfs, fd0, 1, 2), "FdError.InvalidFlags", trace)
    expect_error(lambda: table.dup3(vfs, fd0, 0, 0), "FdError.InvalidArgument", trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1, "precedence-atomic")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    g = expect_ok(lambda: open_path(table, vfs, root, "g"), trace)
    trace.need(g == (0, 2), "reuse-after-empty")
    trace.need(table.audit(vfs)["count"] == 0 and vfs.audit()["count"] == 0, "audit-clean")
    trace.ev("precedence", fd0, g, table.audit(vfs)["count"])


def sc_dup2_same_ofd_cloexec_and_revoked_target_failclosed(trace):
    vfs, root, table, _ = setup(files=("f", "g"), table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f", True), trace)
    fd1 = expect_ok(lambda: table.dup(vfs, fd0)["fd"], trace)
    expect_ok(lambda: table.set_fd_flags(vfs, fd1, fm.FD_CLOEXEC), trace)
    trace.need(vfs.counts()["handles"] == 2, "same-ofd-one-vfs-handle")
    replaced = expect_ok(lambda: table.dup2(vfs, fd0, 1)["fd"], trace)
    trace.need(replaced == (1, 2), "same-ofd-target-generation")
    trace.need(point(vfs, table, fd0)["cloexec"] is True, "source-cloexec-preserved")
    trace.need(point(vfs, table, replaced)["cloexec"] is False, "dup2-clears-target-cloexec")
    trace.need(point(vfs, table, replaced)["refs"] == 2, "same-ofd-refs-preserved")
    trace.need(table.cloexec_count() == 1 and table.fd_count() == 2
               and table.ofd_count() == 1, "same-ofd-counts")
    trace.need(vfs.counts()["handles"] == 2, "same-ofd-no-handle-release")
    expect_error(lambda: table.close(vfs, fd1), "FdError.StaleFd", trace)
    expect_ok(lambda: table.set_fd_flags(vfs, fd0, 0), trace)
    replaced3 = expect_ok(lambda: table.dup3(vfs, fd0, 1, fm.O_CLOEXEC)["fd"], trace)
    trace.need(replaced3 == (1, 3) and point(vfs, table, replaced3)["cloexec"] is True
               and point(vfs, table, replaced3)["refs"] == 2, "dup3-same-ofd-cloexec")
    trace.need(vfs.counts()["handles"] == 2, "dup3-same-ofd-no-handle-release")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    expect_ok(lambda: table.close(vfs, replaced3), trace)
    trace.need(vfs.counts()["handles"] == 1 and table.audit(vfs)["count"] == 0,
               "same-ofd-clean-teardown")

    vfs2, root2, table2, _ = setup(files=("f", "g"), table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    a = expect_ok(lambda: open_path(table2, vfs2, root2, "f"), trace)
    b = expect_ok(lambda: open_path(table2, vfs2, root2, "g"), trace)
    c = expect_ok(lambda: table2.dup(vfs2, b)["fd"], trace)
    trace.need(point(vfs2, table2, b)["refs"] == 2, "shared-target-refs")
    handle = point(vfs2, table2, b)["handle"]
    expect_ok(lambda: vfs2.close_handle(1, handle), trace)
    before = {"fds": table2.fd_count(), "ofds": table2.ofd_count(),
              "handles": vfs2.counts()["handles"]}
    trace.need(table2.audit(vfs2)["count"] == 1, "revoked-target-audit")
    expect_error(lambda: table2.dup2(vfs2, a, 1), "VfsError.RevokedHandle", trace)
    trace.need(table2.fd_count() == before["fds"] and table2.ofd_count() == before["ofds"]
               and vfs2.counts()["handles"] == before["handles"],
               "revoked-shared-target-atomic")
    trace.need(point(vfs2, table2, a)["refs"] == 1 and c == (2, 1),
               "source-refs-preserved-after-rejected-dup2")
    trace.ev("dup2_same_ofd_revoked_target", replaced, replaced3, before)


def sc_exec_revoked_backing_teardown_preflight(trace):
    vfs, root, table, _ = setup(files=("f", "g"), table_config={"max_fds": 4, "max_ofds": 4}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f", True), trace)
    fd1 = expect_ok(lambda: open_path(table, vfs, root, "g", False), trace)
    handle = point(vfs, table, fd1)["handle"]
    expect_ok(lambda: vfs.close_handle(1, handle), trace)
    trace.need(vfs.counts()["handles"] == 2, "revoked-exec-handle-count")
    before = {"fds": table.fd_count(), "ofds": table.ofd_count(),
              "cloexec": table.cloexec_count(), "handles": vfs.counts()["handles"]}
    trace.need(table.audit(vfs)["count"] == 1
               and table.audit(vfs)["first"] == "BackingHandleInvalid", "exec-audit-before")
    expect_error(lambda: table.exec(vfs), "VfsError.RevokedHandle", trace)
    trace.need(table.fd_count() == before["fds"] and table.ofd_count() == before["ofds"]
               and table.cloexec_count() == before["cloexec"]
               and vfs.counts()["handles"] == before["handles"],
               "exec-preflight-atomic")
    trace.need(point(vfs, table, fd0)["offset"] == 0, "orphan-cloexec-fd-still-live")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    trace.need(vfs.counts()["handles"] == 1 and table.fd_count() == 1
               and table.ofd_count() == 1, "valid-handle-released-after-failed-exec")
    expect_error(lambda: table.exec(vfs), "VfsError.RevokedHandle", trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1
               and vfs.counts()["handles"] == 1, "repeat-exec-still-preflight-atomic")
    trace.ev("exec_revoked_preflight", before, table.audit(vfs))


def sc_live_ownership_failure_and_generation_bounds(trace):
    vfs, root, table, _ = setup(files=("f", "g"), table_config={"max_fds": 2, "max_ofds": 1}, trace=trace)
    fd0 = expect_ok(lambda: open_path(table, vfs, root, "f"), trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1
               and vfs.counts()["handles"] == 2, "initial-ownership")
    expect_error(lambda: open_path(table, vfs, root, "g"), "FdError.OpenFileLimit", trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1
               and vfs.counts()["handles"] == 2, "open-failure-no-leak")
    opened = expect_ok(lambda: vfs.open_path(1, root, "g", None, {"read": True}), trace)
    handle = opened["handle"]
    trace.need(vfs.counts()["handles"] == 3, "caller-opened-handle")
    expect_error(lambda: table.attach(vfs, handle, False), "FdError.OpenFileLimit", trace)
    trace.need(table.fd_count() == 1 and table.ofd_count() == 1
               and vfs.counts()["handles"] == 3, "attach-failure-preserves-caller-handle")
    expect_ok(lambda: vfs.close_handle(1, handle), trace)
    trace.need(vfs.counts()["handles"] == 2, "caller-released-own-handle")
    expect_ok(lambda: table.close(vfs, fd0), trace)
    trace.need(vfs.counts()["handles"] == 1 and table.audit(vfs)["count"] == 0
               and vfs.audit()["count"] == 0, "ownership-clean-teardown")

    vfs2, root2, table2, _ = setup(files=("f", "g"), table_config={"max_fds": 3, "max_ofds": 3}, trace=trace)
    base = expect_ok(lambda: open_path(table2, vfs2, root2, "f"), trace)
    table2.inject_generation("fd", 1, fm.U64_MAX)
    for name, fn in (
        ("dup", lambda: table2.dup(vfs2, base)),
        ("dup_fd", lambda: table2.dup_fd(vfs2, base, 0, False)),
        ("dup2_free_target", lambda: table2.dup2(vfs2, base, 1)),
    ):
        expect_error(fn, "FdError.GenerationExhausted", trace)
        trace.need(table2.fd_count() == 1 and table2.ofd_count() == 1
                   and vfs2.counts()["handles"] == 2
                   and point(vfs2, table2, base)["refs"] == 1,
                   f"generation-preflight-atomic:{name}")
    trace.need(table2.audit(vfs2)["count"] == 0, "generation-audit-clean")
    trace.ev("live_ownership_generation", table2.audit(vfs2))

SCENARIOS = {
    "config_owner_capacity_and_open_atomic": sc_config_owner_capacity_and_open_atomic,
    "dup_shared_offset_per_fd_cloexec_lowest": sc_dup_shared_offset_per_fd_cloexec_lowest,
    "dup2_atomic_overwrite_invalid_source_samefd": sc_dup2_atomic_overwrite_invalid_source_samefd,
    "dup3_flags_samefd_target_generation": sc_dup3_flags_samefd_target_generation,
    "fdupfd_min_search_invalid_arg_and_capacity": sc_fdupfd_min_search_invalid_arg_and_capacity,
    "fd_flags_fcntl_mask_and_token_staleness": sc_fd_flags_fcntl_mask_and_token_staleness,
    "close_last_release_and_generation_reuse": sc_close_last_release_and_generation_reuse,
    "exec_cloexec_shared_ofd_and_release_once": sc_exec_cloexec_shared_ofd_and_release_once,
    "attach_duplicate_handle_and_independent_ofds": sc_attach_duplicate_handle_and_independent_ofds,
    "backing_revocation_audit_failclosed": sc_backing_revocation_audit_failclosed,
    "generation_exhaustion_open_and_dup2_atomic": sc_generation_exhaustion_open_and_dup2_atomic,
    "validation_order_and_failure_atomicity": sc_validation_order_and_failure_atomicity,
    "dup2_same_ofd_cloexec_and_revoked_target_failclosed": sc_dup2_same_ofd_cloexec_and_revoked_target_failclosed,
    "exec_revoked_backing_teardown_preflight": sc_exec_revoked_backing_teardown_preflight,
    "live_ownership_failure_and_generation_bounds": sc_live_ownership_failure_and_generation_bounds,
}


# --- Bounded action-sequence sweep ----------------------------------------

def snapshot(vfs, table):
    return {
        "vfs": {
            "nodes": copy.deepcopy(vfs.nodes),
            "handles": copy.deepcopy(vfs.handles),
            "node_count": vfs.node_count,
            "handle_count": vfs.handle_count,
        },
        "table": {
            "fds": copy.deepcopy(table.fds),
            "ofds": copy.deepcopy(table.ofds),
            "open_fds": table.open_fds,
            "live_ofds": table.live_ofds,
        },
    }


def first_open_fd(table):
    for i in range(table.config["max_fds"]):
        rec = table.fds[i]
        if rec["state"] == "Open":
            return (i, rec["generation"])
    return None


def apply_sweep_action(vfs, root, table, action):
    old = first_open_fd(table)
    if action == "open_f":
        return table.open(vfs, root, "f", None, {"read": True}, False)
    if action == "open_g":
        return table.open(vfs, root, "g", None, {"read": True}, True)
    if action == "dup_first":
        if old is None:
            raise fm.FdError("BadFd")
        return table.dup(vfs, old)
    if action == "close_first":
        if old is None:
            raise fm.FdError("BadFd")
        return table.close(vfs, old)
    if action == "cloexec_first":
        if old is None:
            raise fm.FdError("BadFd")
        return table.set_fd_flags(vfs, old, fm.FD_CLOEXEC)
    if action == "exec":
        return table.exec(vfs)
    if action == "dup2_first_to_1":
        if old is None:
            raise fm.FdError("BadFd")
        return table.dup2(vfs, old, 1)
    if action == "fdup_min2":
        if old is None:
            raise fm.FdError("BadFd")
        return table.dup_fd(vfs, old, 2, False)
    raise ValueError(action)


def check_sweep_invariants(vfs, table, trace):
    trace.need(vfs.audit()["count"] == 0, "vfs-audit")
    report = table.audit(vfs)
    trace.need(report["count"] == 0, "table-audit")
    open_fds = 0
    refs = {}
    for i in range(fm.MAX_FDS):
        rec = table.fds[i]
        if rec["state"] == "Open":
            open_fds += 1
            ofd_idx, ogen = rec["ofd"]
            trace.need(ofd_idx < table.config["max_ofds"], "ofd-in-range")
            orec = table.ofds[ofd_idx]
            trace.need(orec["state"] == "Live" and orec["generation"] == ogen, "ofd-live")
            handle = orec["handle"]
            trace.need(handle is not None, "backing-present")
            vfs.handle_info(table.owner, handle)
            refs[(ofd_idx, ogen)] = refs.get((ofd_idx, ogen), 0) + 1
    live_ofds = 0
    for i in range(fm.MAX_OFDS):
        orec = table.ofds[i]
        if orec["state"] == "Live":
            live_ofds += 1
            trace.need(orec["refs"] == refs.get((i, orec["generation"]), 0), "refs-match")
            trace.need(orec["refs"] > 0 and orec["handle"] is not None, "live-ofd-shape")
        else:
            trace.need(orec["refs"] == 0 and orec["handle"] is None and orec["offset"] == 0,
                       "free-ofd-shape")
    trace.need(table.open_fds == open_fds and table.live_ofds == live_ofds, "counts-match")


def sweep(trace):
    sequences = 0
    steps = 0
    errors = 0
    for length in range(0, 4):
        for seq in itertools.product(SWEEP_ACTIONS, repeat=length):
            sequences += 1
            vfs, root, table, _ = setup(table_config={"max_fds": 4, "max_ofds": 3}, trace=trace)
            check_sweep_invariants(vfs, table, trace)
            for action in seq:
                before_vfs = copy.deepcopy(vfs)
                before_table = copy.deepcopy(table)
                steps += 1
                try:
                    apply_sweep_action(vfs, root, table, action)
                except (fm.FdError, fm.VfsError):
                    errors += 1
                    trace.need(snapshot(vfs, table) == snapshot(before_vfs, before_table),
                               f"error-atomic:{action}")
                check_sweep_invariants(vfs, table, trace)
    return sequences, steps, errors


def build_evidence() -> dict:
    published_meta = fm.parse_published_vfs()
    source_meta = fm.parse_fdtable_source(SOURCE)
    scenario_results = []
    total_events = 0
    total_assertions = 0
    for name in SCENARIO_NAMES:
        trace = fm.Trace(True)
        SCENARIOS[name](trace)
        if trace.events:
            scenario_results.append({
                "name": name,
                "assertions": trace.assertions,
                "events": trace.events,
            })
        else:
            raise OracleError(f"scenario missing events: {name}")
        total_events += len(trace.events)
        total_assertions += trace.assertions
    sweep_trace = fm.Trace(False)
    sequences, steps, errors = sweep(sweep_trace)
    total_assertions += sweep_trace.assertions
    return {
        "schema": 1,
        "status": "PASS",
        "scope": "host Python model/static oracle only; no Blood compiler/VM/native, QEMU, scope, Git write, or external scratch",
        "published_vfs": published_meta,
        "source": source_meta,
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "scenarios": scenario_results,
        "scenario_assertions": total_assertions - sweep_trace.assertions,
        "scenario_events": total_events,
        "sweep": {
            "actions": SWEEP_ACTIONS,
            "max_length": 3,
            "sequences": sequences,
            "steps": steps,
            "errors": errors,
            "assertions": sweep_trace.assertions,
        },
        "totals": {
            "scenarios": len(scenario_results),
            "scenario_assertions": total_assertions - sweep_trace.assertions,
            "sweep_sequences": sequences,
            "sweep_assertions": sweep_trace.assertions,
            "assertions": total_assertions,
        },
        "non_claims": [
            "not a Blood compiler/VM/native test result",
            "not kernel/syscall/ABI, file store, device, filesystem, or concurrency",
            "not booted-OS, security, compatibility, or release evidence",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = build_evidence()
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.write:
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(text, encoding="utf-8")
    for scenario in data["scenarios"]:
        print(f"PASS scenario {scenario['name']} assertions={scenario['assertions']} events={len(scenario['events'])}")
    print(
        "oracle: PASS scenarios={scenarios} scenario_assertions={scenario_assertions} "
        "explore_sequences={sequences} explore_steps={steps} explore_errors={errors} "
        "explore_assertions={sweep_assertions} total_assertions={assertions}".format(
            scenarios=data["totals"]["scenarios"],
            scenario_assertions=data["totals"]["scenario_assertions"],
            sequences=data["sweep"]["sequences"],
            steps=data["sweep"]["steps"],
            errors=data["sweep"]["errors"],
            sweep_assertions=data["sweep"]["assertions"],
            assertions=data["totals"]["assertions"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
