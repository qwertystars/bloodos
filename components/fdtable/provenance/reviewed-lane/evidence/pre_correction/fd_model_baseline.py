#!/usr/bin/env python3
"""Preserved pre-correction descriptor-table model baseline.

This file retains the naive early-draft assumptions that the direct regressions
reject. It is run only by `scripts/run_fixtures.py --model <this file>` to
reproduce and classify the earliest failures; it is NOT the lane candidate.
The corrected candidate is `scripts/fd_model.py` with source `fdtable.blood`.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
LANE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(LANE / "scripts"))
import fd_model as base  # noqa: E402

FdError = base.FdError
VfsError = base.VfsError
Trace = base.Trace
VfsModel = base.VfsModel
O_CLOEXEC = base.O_CLOEXEC
FD_CLOEXEC = base.FD_CLOEXEC
U64_MAX = base.U64_MAX


class FdTableModel(base.FdTableModel):
    """Pre-correction draft: naive OFD copy, shared flags, leaky close/exec."""

    def _naive_new_ofd(self, handle, offset):
        idx = self._find_free_ofd()
        if idx is None:
            raise FdError("OpenFileLimit")
        rec = self.ofds[idx]
        # Naive: fixed generation 1 and no overflow check.
        rec.update({"state": "Live", "generation": 1, "refs": 1,
                    "offset": offset, "handle": handle})
        self.live_ofds += 1
        return (idx, 1)

    def open(self, vfs, start, path, policy=None, rights=None, cloexec=False):
        # Naive: open VFS handle before table slot preflight (leaks on limit).
        opened = vfs.open_path(self.owner, start, path, policy,
                               rights or {"read": True})
        ofd_id = self._naive_new_ofd(opened["handle"], 0)
        fd_idx = self._find_free_fd(0)
        if fd_idx is None:
            raise FdError("DescriptorLimit")
        # Naive: generation reused as constant 1; no GenerationExhausted.
        self.fds[fd_idx] = {
            "state": "Open", "generation": 1,
            "ofd": ofd_id, "cloexec": bool(cloexec),
        }
        self.open_fds += 1
        return {"fd": (fd_idx, 1)}

    def attach(self, vfs, handle, cloexec=False):
        vfs.handle_info(self.owner, handle)
        # Naive: no duplicate backing-handle check.
        ofd_id = self._naive_new_ofd(handle, 0)
        fd_idx = self._find_free_fd(0)
        if fd_idx is None:
            raise FdError("DescriptorLimit")
        self.fds[fd_idx] = {
            "state": "Open", "generation": 1,
            "ofd": ofd_id, "cloexec": bool(cloexec),
        }
        self.open_fds += 1
        return {"fd": (fd_idx, 1)}

    def dup(self, vfs, old):
        _idx, source_ofd_idx = self._require_fd_live(vfs, old)
        src_fd = self.fds[self._require_fd(old)]
        src_ofd = self.ofds[source_ofd_idx]
        # Naive: copies OFD offset/handle into a separate OFD and copies the
        # source close-on-exec flag instead of sharing OFD/clearing flag.
        ofd_id = self._naive_new_ofd(src_ofd["handle"], src_ofd["offset"])
        new_idx = self._find_free_fd(0)
        if new_idx is None:
            raise FdError("DescriptorLimit")
        self.fds[new_idx] = {
            "state": "Open", "generation": 1,
            "ofd": ofd_id, "cloexec": bool(src_fd["cloexec"]),
        }
        self.open_fds += 1
        return {"fd": (new_idx, 1)}

    def dup_fd(self, vfs, old, min_number, cloexec=False):
        _idx, source_ofd_idx = self._require_fd_live(vfs, old)
        src_fd = self.fds[self._require_fd(old)]
        src_ofd = self.ofds[source_ofd_idx]
        # Naive: ignores minimum argument and copies OFD separately.
        ofd_id = self._naive_new_ofd(src_ofd["handle"], src_ofd["offset"])
        new_idx = self._find_free_fd(0)
        if new_idx is None:
            raise FdError("DescriptorLimit")
        self.fds[new_idx] = {
            "state": "Open", "generation": 1,
            "ofd": ofd_id, "cloexec": bool(cloexec),
        }
        self.open_fds += 1
        return {"fd": (new_idx, 1)}

    def _naive_free_fd_slot(self, number):
        rec = self.fds[number]
        if rec["state"] != "Open":
            return
        ofd_idx = self._require_ofd(rec["ofd"])
        ofd = self.ofds[ofd_idx]
        if ofd["refs"] <= 1:
            # Naive: frees the OFD record without releasing the VFS handle.
            ofd.update({"state": "Free", "refs": 0, "offset": 0, "handle": None})
            self.live_ofds -= 1
        else:
            ofd["refs"] -= 1
        self.fds[number] = {
            "state": "Free", "generation": rec["generation"],
            "ofd": None, "cloexec": False,
        }
        self.open_fds -= 1

    def dup2(self, vfs, old, new_number):
        if old is not None and isinstance(old, (tuple, list)) and len(old) == 2 \
                and old[0] == new_number:
            # Naive: no-op returns without validating source.
            return {"fd": tuple(old)}
        if new_number >= self.config["max_fds"] or new_number >= base.MAX_FDS:
            raise FdError("BadFd")
        # Naive: closes target before validating source (loses target on EBADF).
        if self.fds[new_number]["state"] == "Open":
            self._naive_free_fd_slot(new_number)
        _idx, source_ofd_idx = self._require_fd_live(vfs, old)
        src_ofd = self.ofds[source_ofd_idx]
        ofd_id = self._naive_new_ofd(src_ofd["handle"], src_ofd["offset"])
        self.fds[new_number] = {
            "state": "Open", "generation": 1,
            "ofd": ofd_id, "cloexec": False,
        }
        self.open_fds += 1
        return {"fd": (new_number, 1)}

    def dup3(self, vfs, old, new_number, flags):
        # Naive: no flags validation and no same-fd rejection.
        return self.dup2(vfs, old, new_number)

    def close(self, vfs, fd):
        # Naive: validates fd existence only, never backing liveness; frees slot.
        idx = self._require_fd(fd)
        ofd_idx = self._require_ofd(self.fds[idx]["ofd"])
        ofd = self.ofds[ofd_idx]
        if ofd["refs"] <= 1:
            # Naive: leaks backing VFS handle by not calling vfs.close_handle.
            ofd.update({"state": "Free", "refs": 0, "offset": 0, "handle": None})
            self.live_ofds -= 1
        else:
            ofd["refs"] -= 1
        self.fds[idx] = {
            "state": "Free", "generation": self.fds[idx]["generation"],
            "ofd": None, "cloexec": False,
        }
        self.open_fds -= 1
        return {}

    def get_fd_flags(self, vfs, fd):
        idx = self._require_fd(fd)
        return {"flags": FD_CLOEXEC if self.fds[idx]["cloexec"] else 0}

    def set_fd_flags(self, vfs, fd, flags):
        idx = self._require_fd(fd)
        # Naive: rejects unknown bits instead of masking with FD_CLOEXEC.
        if (flags & ~FD_CLOEXEC) != 0:
            raise FdError("InvalidFlags")
        self.fds[idx]["cloexec"] = bool(flags & FD_CLOEXEC)
        return {"flags": flags & FD_CLOEXEC}

    def offset(self, vfs, fd):
        idx = self._require_fd(fd)
        ofd = self.ofds[self._require_ofd(self.fds[idx]["ofd"])]
        return {"offset": ofd["offset"]}

    def set_offset(self, vfs, fd, offset):
        idx = self._require_fd(fd)
        ofd = self.ofds[self._require_ofd(self.fds[idx]["ofd"])]
        ofd["offset"] = offset
        return {"offset": offset}

    def advance_offset(self, vfs, fd, delta):
        idx = self._require_fd(fd)
        ofd = self.ofds[self._require_ofd(self.fds[idx]["ofd"])]
        # Naive: wraps on overflow instead of failing.
        ofd["offset"] = (ofd["offset"] + delta) & U64_MAX
        return {"offset": ofd["offset"]}

    def exec(self, vfs):
        # Naive: closes cloexec fds but frees OFD records without closing their
        # backing VFS handles; no revocation preflight.
        closed = 0
        for i in range(self.config["max_fds"]):
            rec = self.fds[i]
            if rec["state"] == "Open" and rec["cloexec"]:
                self.fds[i] = {
                    "state": "Free", "generation": rec["generation"],
                    "ofd": None, "cloexec": False,
                }
                self.open_fds -= 1
                closed += 1
        released = 0
        for i in range(self.config["max_ofds"]):
            rec = self.ofds[i]
            if rec["state"] != "Live":
                continue
            ofd_id = (i, rec["generation"])
            refs = sum(1 for j in range(self.config["max_fds"])
                       if self.fds[j]["state"] == "Open"
                       and base.same_id(self.fds[j]["ofd"], ofd_id))
            rec["refs"] = refs
            if refs == 0:
                rec.update({"state": "Free", "offset": 0, "handle": None})
                self.live_ofds -= 1
                released += 1
        return {"closed_fds": closed, "released_ofds": released}

    def audit(self, vfs=None):
        # Naive: checks counts/config only; misses backing/refcount/duplicate.
        count = 0
        first = None

        def note(v):
            nonlocal count, first
            count += 1
            if first is None:
                first = v

        cfg = self.config
        if not (1 <= cfg["max_fds"] <= base.MAX_FDS and 1 <= cfg["max_ofds"] <= base.MAX_OFDS):
            note("InvalidConfig")
        if self.owner == 0:
            note("OwnerInvalid")
        actual_open = sum(1 for i in range(base.MAX_FDS) if self.fds[i]["state"] == "Open")
        if actual_open != self.open_fds:
            note("FdCountMismatch")
        live_ofds = sum(1 for i in range(base.MAX_OFDS) if self.ofds[i]["state"] == "Live")
        if live_ofds != self.live_ofds:
            note("OfdCountMismatch")
        return {"count": count, "first": first, "clean": count == 0}
