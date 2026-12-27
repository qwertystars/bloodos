#!/usr/bin/env python3
"""Deterministic lightweight model for the bounded Blood FD/OFD table lane.

This mirrors the semantics of `fdtable.blood` over the published VFS handle
contract. It is a host Python model only: no Blood compiler, QEMU, scope,
external scratch, Git write, delegation, or wait is used.

Primary semantics implemented:
- descriptors are bounds-limited indices in 0..max_fds-1 (RLIMIT_NOFILE analog)
- each open file description (OFD) references one generation-qualified VFS
  handle and carries the shared offset/refcount
- dup/dup2/dup3/F_DUPFD/F_DUPFD_CLOEXEC share the OFD, per-fd close-on-exec
  flag is independent, lowest-free / explicit-target selection
- close releases the VFS handle only on the last fd reference
- exec closes FD_CLOEXEC fds and releases OFDs with no surviving fd
- fd/OFD slot generations advance on reuse and refuse U64_MAX reuse; stale
  tokens never alias a recycled slot
- failures are validated before mutation and return the first documented error
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

U64_MAX = (1 << 64) - 1
MAX_FDS = 16
MAX_OFDS = 16
MAX_NODES = 64
MAX_HANDLES = 64
MAX_MOUNTS = 8
O_CLOEXEC = 0x80000
FD_CLOEXEC = 1
DEFAULT_RIGHTS = {"search": True, "read": True, "write": True, "manage": True}
FULL_RIGHTS = {"search": True, "read": True, "write": True, "manage": True}
LANE = Path(__file__).resolve().parents[1]
import public_paths as _pp  # noqa: E402
ROOT = _pp.find_checkout_root(Path(__file__).resolve())
PUBLISHED_VFS = ROOT / "components" / "vfs" / "vfs.blood"


class FdError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind
        self.full_kind = f"FdError.{kind}"


class VfsError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind
        self.full_kind = f"VfsError.{kind}"


class OracleAssertionFailure(AssertionError):
    pass


class Trace:
    def __init__(self, record_events: bool = True):
        self.events: list[list] = []
        self.assertions = 0
        self.record_events = record_events

    def ev(self, *items):
        if self.record_events:
            self.events.append([jsonable(x) for x in items])

    def need(self, ok: bool, code: str):
        if not ok:
            raise OracleAssertionFailure(code)
        self.assertions += 1


def jsonable(value):
    if isinstance(value, tuple):
        return [jsonable(v) for v in value]
    if isinstance(value, list):
        return [jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in sorted(value.items())}
    return value


def same_handle(a, b) -> bool:
    return a is not None and b is not None and a[0] == b[0] and a[1] == b[1]


def same_id(a, b) -> bool:
    return a is not None and b is not None and a[0] == b[0] and a[1] == b[1]


class VfsModel:
    """Read-only published-VFS subset model mirroring components/vfs/vfs.blood."""

    def __init__(self, owner: int, config: dict | None = None, trace: Trace | None = None):
        config = config or {}
        max_nodes = config.get("max_nodes", 32)
        max_handles = config.get("max_handles", 32)
        max_mounts = config.get("max_mounts", 4)
        if owner == 0:
            raise VfsError("InvalidPrincipal")
        if not (1 <= max_nodes <= MAX_NODES and 1 <= max_handles <= MAX_HANDLES
                and 1 <= max_mounts <= MAX_MOUNTS):
            raise VfsError("InvalidConfig")
        self.trace = trace or Trace(False)
        self.owner = owner
        self.config = {
            "max_nodes": max_nodes,
            "max_handles": max_handles,
            "max_mounts": max_mounts,
        }
        self.nodes = [self._empty_node() for _ in range(MAX_NODES)]
        self.handles = [self._empty_handle() for _ in range(MAX_HANDLES)]
        self.node_count = 1
        self.handle_count = 1
        self.nodes[0] = {
            "state": "Live", "generation": 1, "kind": "Directory",
            "name": "", "parent": None,
        }
        self.handles[0] = {
            "state": "Live", "generation": 1, "holder": owner,
            "node": (1, 1), "rights": dict(DEFAULT_RIGHTS),
        }

    @staticmethod
    def _empty_node():
        return {"state": "Free", "generation": 0, "kind": "File",
                "name": "", "parent": None}

    @staticmethod
    def _empty_handle():
        return {"state": "Free", "generation": 0, "holder": 0,
                "node": (0, 0), "rights": {k: False for k in DEFAULT_RIGHTS}}

    def _next_generation(self, current: int) -> int:
        if current == U64_MAX:
            raise VfsError("GenerationExhausted")
        return current + 1

    def _require_handle(self, actor: int, handle) -> int:
        if actor == 0:
            raise VfsError("InvalidPrincipal")
        if handle is None:
            raise VfsError("StaleHandle")
        hid, gen = handle
        if hid == 0 or hid > MAX_HANDLES or hid > self.config["max_handles"]:
            raise VfsError("StaleHandle")
        idx = hid - 1
        rec = self.handles[idx]
        if rec["generation"] != gen:
            raise VfsError("StaleHandle")
        if rec["state"] == "Free":
            raise VfsError("StaleHandle")
        if rec["state"] == "Revoked":
            raise VfsError("RevokedHandle")
        if rec["holder"] != actor:
            raise VfsError("WrongHolder")
        return idx

    def _require_node(self, node):
        if node is None:
            raise VfsError("StaleObject")
        nid, gen = node
        if nid == 0 or nid > MAX_NODES or nid > self.config["max_nodes"]:
            raise VfsError("StaleObject")
        rec = self.nodes[nid - 1]
        if rec["state"] != "Live" or rec["generation"] != gen:
            raise VfsError("StaleObject")
        return nid - 1

    def _find_free_handle(self):
        for i in range(self.config["max_handles"]):
            if self.handles[i]["state"] in ("Free", "Revoked"):
                return i
        return None

    def _find_free_node(self):
        for i in range(self.config["max_nodes"]):
            if self.nodes[i]["state"] == "Free":
                return i
        return None

    def _find_child(self, parent_node, name: str):
        for i in range(self.config["max_nodes"]):
            rec = self.nodes[i]
            if rec["state"] == "Live" and rec["parent"] == parent_node and rec["name"] == name:
                return i
        return None

    def root_handle(self):
        return (1, 1)

    def create_file(self, actor: int, dir_handle, raw_name: bytes):
        return self._create_entry(actor, dir_handle, raw_name, "File")

    def create_dir(self, actor: int, dir_handle, raw_name: bytes):
        return self._create_entry(actor, dir_handle, raw_name, "Directory")

    def _create_entry(self, actor: int, dir_handle, raw_name: bytes, kind: str):
        didx = self._require_handle(actor, dir_handle)
        drec = self.handles[didx]
        dn = self.nodes[drec["node"][0] - 1]
        if dn["kind"] != "Directory":
            raise VfsError("NotDirectory")
        if not drec["rights"]["manage"]:
            raise VfsError("RightMissing")
        if raw_name is None:
            raise VfsError("InvalidName")
        name = raw_name.decode("ascii") if isinstance(raw_name, (bytes, bytearray)) else str(raw_name)
        if not name or len(name) > 16 or name in (".", "..") or "/" in name or "\x00" in name:
            raise VfsError("InvalidName")
        if self._find_child(drec["node"], name) is not None:
            raise VfsError("AlreadyExists")
        if self.node_count >= self.config["max_nodes"]:
            raise VfsError("NodeLimit")
        if self.handle_count >= self.config["max_handles"]:
            raise VfsError("HandleLimit")
        nidx = self._find_free_node()
        hidx = self._find_free_handle()
        if nidx is None:
            raise VfsError("NodeLimit")
        if hidx is None:
            raise VfsError("HandleLimit")
        ngen = self._next_generation(self.nodes[nidx]["generation"])
        hgen = self._next_generation(self.handles[hidx]["generation"])
        nref = (nidx + 1, ngen)
        self.nodes[nidx] = {
            "state": "Live", "generation": ngen, "kind": kind,
            "name": name, "parent": drec["node"],
        }
        self.handles[hidx] = {
            "state": "Live", "generation": hgen, "holder": actor,
            "node": nref, "rights": dict(drec["rights"]),
        }
        self.node_count += 1
        self.handle_count += 1
        self.trace.ev("vfs_create", kind, name, (hidx + 1, hgen))
        return (hidx + 1, hgen)

    def resolve_path(self, actor: int, start, path: str):
        sidx = self._require_handle(actor, start)
        srec = self.handles[sidx]
        if not srec["rights"]["search"]:
            raise VfsError("RightMissing")
        if path == "":
            raise VfsError("EmptyPath")
        if len(path) > 128 or "\x00" in path:
            raise VfsError("InvalidPath" if "\x00" in path else "PathTooLong")
        snode_idx = self._require_node(srec["node"])
        if self.nodes[snode_idx]["kind"] != "Directory":
            raise VfsError("NotDirectory")
        if path.startswith("/"):
            cur = 0
        else:
            cur = snode_idx
        parts = [p for p in path.split("/") if p not in ("", ".")]
        for part in parts:
            if part == "..":
                parent = self.nodes[cur]["parent"]
                if parent is not None:
                    cur = parent[0] - 1
                continue
            if len(part) > 16:
                raise VfsError("NameTooLong")
            child = self._find_child((cur + 1, self.nodes[cur]["generation"]), part)
            if child is None:
                raise VfsError("NotFound")
            cur = child
        return cur

    def open_path(self, actor: int, start, path: str, policy: dict | None = None,
                  requested: dict | None = None):
        sidx = self._require_handle(actor, start)
        srec = self.handles[sidx]
        if not srec["rights"]["search"]:
            raise VfsError("RightMissing")
        requested = requested or {"read": True}
        if not any(bool(requested.get(k, False)) for k in ("search", "read", "write", "manage")):
            raise VfsError("InvalidRights")
        if any(bool(requested.get(k, False)) and not srec["rights"][k]
               for k in ("search", "read", "write", "manage")):
            raise VfsError("RightsEscalation")
        policy = policy or {"symlink_budget": 40}
        budget = policy.get("symlink_budget", 40)
        if budget == 0 or budget > 40:
            raise VfsError("InvalidPolicy")
        nidx = self.resolve_path(actor, start, path)
        if self.handle_count >= self.config["max_handles"]:
            raise VfsError("HandleLimit")
        hidx = self._find_free_handle()
        if hidx is None:
            raise VfsError("HandleLimit")
        hgen = self._next_generation(self.handles[hidx]["generation"])
        nref = (nidx + 1, self.nodes[nidx]["generation"])
        self.handles[hidx] = {
            "state": "Live", "generation": hgen, "holder": actor,
            "node": nref, "rights": dict(requested),
        }
        self.handle_count += 1
        self.trace.ev("vfs_open", path, (hidx + 1, hgen))
        return {
            "handle": (hidx + 1, hgen),
            "report": {"target": nref, "kind": self.nodes[nidx]["kind"]},
        }

    def handle_info(self, actor: int, handle):
        idx = self._require_handle(actor, handle)
        rec = self.handles[idx]
        nidx = self._require_node(rec["node"])
        nrec = self.nodes[nidx]
        return {
            "node": rec["node"], "kind": nrec["kind"],
            "rights": dict(rec["rights"]),
        }

    def close_handle(self, actor: int, handle):
        idx = self._require_handle(actor, handle)
        if self.handles[idx]["state"] != "Live":
            raise VfsError("RevokedHandle")
        self.handles[idx]["state"] = "Revoked"
        self.handle_count -= 1
        self.trace.ev("vfs_close", handle)

    def counts(self):
        return {"nodes": self.node_count, "handles": self.handle_count}

    def audit(self):
        count = 0
        first = None

        def note(v):
            nonlocal count, first
            count += 1
            if first is None:
                first = v

        cfg = self.config
        if not (1 <= cfg["max_nodes"] <= MAX_NODES and 1 <= cfg["max_handles"] <= MAX_HANDLES):
            note("ConfigInvalid")
        live_nodes = sum(1 for i in range(MAX_NODES) if self.nodes[i]["state"] == "Live")
        live_handles = sum(1 for i in range(MAX_HANDLES) if self.handles[i]["state"] == "Live")
        if live_nodes != self.node_count:
            note("NodeCountMismatch")
        if live_handles != self.handle_count:
            note("HandleCountMismatch")
        for i in range(MAX_NODES):
            if self.nodes[i]["state"] == "Live" and i >= cfg["max_nodes"]:
                note("NodeCountMismatch")
        for i in range(MAX_HANDLES):
            if self.handles[i]["state"] == "Live" and i >= cfg["max_handles"]:
                note("HandleCountMismatch")
        return {"count": count, "first": first, "clean": count == 0}


def parse_published_vfs(path: Path = PUBLISHED_VFS):
    text = path.read_text(encoding="utf-8")
    anchors = [
        "pub const MAX_NODES: u64 = 64u64;",
        "pub const MAX_HANDLES: u64 = 64u64;",
        "pub enum VfsError {",
        "pub struct HandleId {",
        "pub fn Vfs.open_path(",
        "pub fn Vfs.handle_info(",
        "pub fn Vfs.close_handle(",
        "pub fn Vfs.audit(",
        "if current == U64_MAX {",
        "fail VfsError.GenerationExhausted",
        "v.handles[idx].state = HandleState.Revoked",
    ]
    for anchor in anchors:
        if anchor not in text:
            raise VfsError("SourceAnchorMissing")
    return {
        "path": "components/vfs/vfs.blood",
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "anchors": len(anchors),
    }


class FdTableModel:
    """Mechanical model of fdtable.blood over published VfsModel handles."""

    VIOLATIONS = [
        "InvalidConfig", "OwnerInvalid", "FdCapacityExceeded", "OfdCapacityExceeded",
        "FdCountMismatch", "OfdCountMismatch", "FdShape", "OfdShape",
        "FdOfdInvalid", "RefcountMismatch", "DuplicateBackingHandle",
        "BackingHandleInvalid", "VfsAuditFailed",
    ]

    def __init__(self, owner: int, config: dict | None = None, trace: Trace | None = None):
        config = config or {}
        max_fds = config.get("max_fds", MAX_FDS)
        max_ofds = config.get("max_ofds", MAX_OFDS)
        if owner == 0:
            raise FdError("InvalidPrincipal")
        if not (1 <= max_fds <= MAX_FDS and 1 <= max_ofds <= MAX_OFDS):
            raise FdError("InvalidConfig")
        self.owner = owner
        self.config = {"max_fds": max_fds, "max_ofds": max_ofds}
        self.trace = trace or Trace(False)
        self.fds = [self._empty_fd() for _ in range(MAX_FDS)]
        self.ofds = [self._empty_ofd() for _ in range(MAX_OFDS)]
        self.open_fds = 0
        self.live_ofds = 0

    @staticmethod
    def _empty_fd():
        return {"state": "Free", "generation": 0, "ofd": None, "cloexec": False}

    @staticmethod
    def _empty_ofd():
        return {"state": "Free", "generation": 0, "refs": 0, "offset": 0,
                "handle": None}

    def config_info(self):
        return dict(self.config)

    def fd_count(self) -> int:
        return self.open_fds

    def ofd_count(self) -> int:
        return self.live_ofds

    def cloexec_count(self) -> int:
        return sum(1 for i in range(self.config["max_fds"])
                   if self.fds[i]["state"] == "Open" and self.fds[i]["cloexec"])

    def _next_generation(self, current: int) -> int:
        if current == U64_MAX:
            raise FdError("GenerationExhausted")
        return current + 1

    def _require_fd(self, fd) -> int:
        if fd is None or not isinstance(fd, (tuple, list)) or len(fd) != 2:
            raise FdError("StaleFd")
        number, gen = fd
        if gen == 0 or number >= MAX_FDS or number >= self.config["max_fds"]:
            raise FdError("StaleFd")
        rec = self.fds[number]
        if rec["state"] == "Free":
            if rec["generation"] == gen:
                raise FdError("BadFd")
            raise FdError("StaleFd")
        if rec["generation"] != gen:
            raise FdError("StaleFd")
        return number

    def _require_ofd(self, ofd) -> int:
        if ofd is None or not isinstance(ofd, (tuple, list)) or len(ofd) != 2:
            raise FdError("StateInconsistent")
        idx, gen = ofd
        if idx >= MAX_OFDS or idx >= self.config["max_ofds"]:
            raise FdError("StateInconsistent")
        rec = self.ofds[idx]
        if rec["state"] != "Live" or rec["generation"] != gen:
            raise FdError("StateInconsistent")
        return idx

    def _find_free_fd(self, start: int):
        for i in range(start, self.config["max_fds"]):
            if self.fds[i]["state"] == "Free":
                return i
        return None

    def _find_free_ofd(self):
        for i in range(self.config["max_ofds"]):
            if self.ofds[i]["state"] == "Free":
                return i
        return None

    def _backing_live(self, vfs: VfsModel, ofd_idx: int):
        rec = self.ofds[ofd_idx]
        vfs.handle_info(self.owner, rec["handle"])

    def _require_fd_live(self, vfs: VfsModel, fd):
        idx = self._require_fd(fd)
        ofd_idx = self._require_ofd(self.fds[idx]["ofd"])
        self._backing_live(vfs, ofd_idx)
        return idx, ofd_idx

    def _handle_already_bound(self, handle) -> bool:
        for i in range(self.config["max_ofds"]):
            rec = self.ofds[i]
            if rec["state"] == "Live" and same_handle(rec["handle"], handle):
                return True
        return False

    def open(self, vfs: VfsModel, start, path: str, policy=None,
             rights=None, cloexec: bool = False):
        # Preflight table bounds/generations before opening a new VFS handle.
        fd_idx = self._find_free_fd(0)
        if fd_idx is None:
            raise FdError("DescriptorLimit")
        ofd_idx = self._find_free_ofd()
        if ofd_idx is None:
            raise FdError("OpenFileLimit")
        fd_gen = self._next_generation(self.fds[fd_idx]["generation"])
        ofd_gen = self._next_generation(self.ofds[ofd_idx]["generation"])
        opened = vfs.open_path(self.owner, start, path, policy,
                               rights or {"read": True})
        handle = opened["handle"]
        self.ofds[ofd_idx] = {
            "state": "Live", "generation": ofd_gen, "refs": 1,
            "offset": 0, "handle": handle,
        }
        self.fds[fd_idx] = {
            "state": "Open", "generation": fd_gen,
            "ofd": (ofd_idx, ofd_gen), "cloexec": bool(cloexec),
        }
        self.open_fds += 1
        self.live_ofds += 1
        self.trace.ev("open", path, (fd_idx, fd_gen), (ofd_idx, ofd_gen), bool(cloexec))
        return {"fd": (fd_idx, fd_gen)}

    def attach(self, vfs: VfsModel, handle, cloexec: bool = False):
        vfs.handle_info(self.owner, handle)
        if self._handle_already_bound(handle):
            raise FdError("HandleAlreadyOpen")
        fd_idx = self._find_free_fd(0)
        if fd_idx is None:
            raise FdError("DescriptorLimit")
        ofd_idx = self._find_free_ofd()
        if ofd_idx is None:
            raise FdError("OpenFileLimit")
        fd_gen = self._next_generation(self.fds[fd_idx]["generation"])
        ofd_gen = self._next_generation(self.ofds[ofd_idx]["generation"])
        self.ofds[ofd_idx] = {
            "state": "Live", "generation": ofd_gen, "refs": 1,
            "offset": 0, "handle": handle,
        }
        self.fds[fd_idx] = {
            "state": "Open", "generation": fd_gen,
            "ofd": (ofd_idx, ofd_gen), "cloexec": bool(cloexec),
        }
        self.open_fds += 1
        self.live_ofds += 1
        self.trace.ev("attach", handle, (fd_idx, fd_gen), (ofd_idx, ofd_gen), bool(cloexec))
        return {"fd": (fd_idx, fd_gen)}

    def dup(self, vfs: VfsModel, old):
        _idx, ofd_idx = self._require_fd_live(vfs, old)
        new_idx = self._find_free_fd(0)
        if new_idx is None:
            raise FdError("DescriptorLimit")
        new_gen = self._next_generation(self.fds[new_idx]["generation"])
        rec = self.fds[self._require_fd(old)]
        ofd_id = rec["ofd"]
        self.ofds[ofd_idx]["refs"] += 1
        self.fds[new_idx] = {
            "state": "Open", "generation": new_gen,
            "ofd": ofd_id, "cloexec": False,
        }
        self.open_fds += 1
        self.trace.ev("dup", old, (new_idx, new_gen), ofd_id)
        return {"fd": (new_idx, new_gen)}

    def _replace_target(self, vfs: VfsModel, source_ofd_idx: int,
                        source_ofd_id, new_number: int, cloexec: bool):
        target_rec = self.fds[new_number]
        target_was_open = target_rec["state"] == "Open"
        same = same_id(target_rec["ofd"], source_ofd_id)
        old_target_ofd_idx = None
        if target_was_open:
            old_target_ofd_idx = self._require_ofd(target_rec["ofd"])
            if not same:
                old_ofd = self.ofds[old_target_ofd_idx]
                # Preflight target backing authority before any generation,
                # VFS close, or table mutation, even when refs > 1.
                vfs.handle_info(self.owner, old_ofd["handle"])
        new_gen = self._next_generation(target_rec["generation"])
        if target_was_open and not same:
            old_rec = self.ofds[old_target_ofd_idx]
            if old_rec["refs"] == 1:
                # Match source teardown ordering: close VFS handle before
                # freeing the OFD record; a failure leaves table unchanged.
                vfs.close_handle(self.owner, old_rec["handle"])
                old_rec["state"] = "Free"
                old_rec["refs"] = 0
                old_rec["offset"] = 0
                old_rec["handle"] = None
                self.live_ofds -= 1
            else:
                old_rec["refs"] -= 1
            self.ofds[source_ofd_idx]["refs"] += 1
        elif not target_was_open:
            self.ofds[source_ofd_idx]["refs"] += 1
            self.open_fds += 1
        self.fds[new_number] = {
            "state": "Open", "generation": new_gen,
            "ofd": source_ofd_id, "cloexec": bool(cloexec),
        }
        return {"fd": (new_number, new_gen)}

    def dup2(self, vfs: VfsModel, old, new_number: int):
        # Primary order: same-number special case checks oldfd validity only.
        if old is not None and isinstance(old, (tuple, list)) and len(old) == 2 \
                and old[0] == new_number:
            self._require_fd_live(vfs, old)
            return {"fd": tuple(old)}
        # Different target: target-range check precedes source lookup.
        if new_number >= self.config["max_fds"] or new_number >= MAX_FDS:
            raise FdError("BadFd")
        _idx, source_ofd_idx = self._require_fd_live(vfs, old)
        source_rec = self.fds[self._require_fd(old)]
        return self._replace_target(vfs, source_ofd_idx, source_rec["ofd"],
                                    new_number, False)

    def dup3(self, vfs: VfsModel, old, new_number: int, flags: int):
        if (flags & ~O_CLOEXEC) != 0:
            raise FdError("InvalidFlags")
        if old is not None and isinstance(old, (tuple, list)) and len(old) == 2 \
                and old[0] == new_number:
            raise FdError("InvalidArgument")
        if new_number >= self.config["max_fds"] or new_number >= MAX_FDS:
            raise FdError("BadFd")
        _idx, source_ofd_idx = self._require_fd_live(vfs, old)
        source_rec = self.fds[self._require_fd(old)]
        return self._replace_target(vfs, source_ofd_idx, source_rec["ofd"],
                                    new_number, bool(flags & O_CLOEXEC))

    def dup_fd(self, vfs: VfsModel, old, min_number: int, cloexec: bool = False):
        _idx, ofd_idx = self._require_fd_live(vfs, old)
        if min_number >= self.config["max_fds"] or min_number >= MAX_FDS:
            raise FdError("InvalidArgument")
        new_idx = self._find_free_fd(min_number)
        if new_idx is None:
            raise FdError("DescriptorLimit")
        new_gen = self._next_generation(self.fds[new_idx]["generation"])
        rec = self.fds[self._require_fd(old)]
        ofd_id = rec["ofd"]
        self.ofds[ofd_idx]["refs"] += 1
        self.fds[new_idx] = {
            "state": "Open", "generation": new_gen,
            "ofd": ofd_id, "cloexec": bool(cloexec),
        }
        self.open_fds += 1
        self.trace.ev("fdupfd", old, min_number, bool(cloexec), (new_idx, new_gen))
        return {"fd": (new_idx, new_gen)}

    def close(self, vfs: VfsModel, fd):
        idx, ofd_idx = self._require_fd_live(vfs, fd)
        ofd_rec = self.ofds[ofd_idx]
        if ofd_rec["refs"] == 1:
            vfs.close_handle(self.owner, ofd_rec["handle"])
            ofd_rec["state"] = "Free"
            ofd_rec["refs"] = 0
            ofd_rec["offset"] = 0
            ofd_rec["handle"] = None
            self.live_ofds -= 1
        else:
            ofd_rec["refs"] -= 1
        self.fds[idx] = {
            "state": "Free", "generation": self.fds[idx]["generation"],
            "ofd": None, "cloexec": False,
        }
        self.open_fds -= 1
        self.trace.ev("close", fd)
        return {}

    def get_fd_flags(self, vfs: VfsModel, fd):
        self._require_fd_live(vfs, fd)
        rec = self.fds[self._require_fd(fd)]
        return {"flags": FD_CLOEXEC if rec["cloexec"] else 0}

    def set_fd_flags(self, vfs: VfsModel, fd, flags: int):
        self._require_fd_live(vfs, fd)
        idx = self._require_fd(fd)
        # Primary Linux fcntl.c: set_close_on_exec(fd, argi & FD_CLOEXEC).
        masked = flags & FD_CLOEXEC
        self.fds[idx]["cloexec"] = bool(masked)
        return {"flags": masked}

    def offset(self, vfs: VfsModel, fd):
        idx, ofd_idx = self._require_fd_live(vfs, fd)
        return {"offset": self.ofds[ofd_idx]["offset"]}

    def set_offset(self, vfs: VfsModel, fd, offset: int):
        _idx, ofd_idx = self._require_fd_live(vfs, fd)
        self.ofds[ofd_idx]["offset"] = offset
        return {"offset": offset}

    def advance_offset(self, vfs: VfsModel, fd, delta: int):
        _idx, ofd_idx = self._require_fd_live(vfs, fd)
        cur = self.ofds[ofd_idx]["offset"]
        if delta > U64_MAX - cur:
            raise FdError("OffsetOverflow")
        new = cur + delta
        self.ofds[ofd_idx]["offset"] = new
        return {"offset": new}

    def exec(self, vfs: VfsModel):
        # Preflight every live OFD backing handle before touching VFS or table.
        for i in range(self.config["max_ofds"]):
            rec = self.ofds[i]
            if rec["state"] == "Live":
                vfs.handle_info(self.owner, rec["handle"])
        # Close VFS handles of OFDs that will have no surviving non-CLOEXEC fd.
        for i in range(self.config["max_ofds"]):
            rec = self.ofds[i]
            if rec["state"] != "Live":
                continue
            survives = False
            ofd_id = (i, rec["generation"])
            for j in range(self.config["max_fds"]):
                f = self.fds[j]
                if f["state"] == "Open" and not f["cloexec"] and same_id(f["ofd"], ofd_id):
                    survives = True
            if not survives:
                vfs.close_handle(self.owner, rec["handle"])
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
            refs = 0
            for j in range(self.config["max_fds"]):
                f = self.fds[j]
                if f["state"] == "Open" and same_id(f["ofd"], ofd_id):
                    refs += 1
            rec["refs"] = refs
            if refs == 0:
                rec["state"] = "Free"
                rec["offset"] = 0
                rec["handle"] = None
                self.live_ofds -= 1
                released += 1
        self.trace.ev("exec", closed, released)
        return {"closed_fds": closed, "released_ofds": released}

    def fd_info(self, vfs: VfsModel, fd):
        idx, ofd_idx = self._require_fd_live(vfs, fd)
        f = self.fds[idx]
        o = self.ofds[ofd_idx]
        return {
            "fd": (idx, f["generation"]),
            "cloexec": f["cloexec"],
            "offset": o["offset"],
            "refs": o["refs"],
            "ofd": (ofd_idx, o["generation"]),
            "handle": o["handle"],
        }

    def audit(self, vfs: VfsModel | None = None):
        count = 0
        first = None

        def note(v):
            nonlocal count, first
            count += 1
            if first is None:
                first = v

        cfg = self.config
        if not (1 <= cfg["max_fds"] <= MAX_FDS and 1 <= cfg["max_ofds"] <= MAX_OFDS):
            note("InvalidConfig")
        if self.owner == 0:
            note("OwnerInvalid")
        actual_open = 0
        for i in range(MAX_FDS):
            rec = self.fds[i]
            if rec["state"] == "Open":
                actual_open += 1
                if i >= cfg["max_fds"]:
                    note("FdCapacityExceeded")
                if rec["generation"] == 0:
                    note("FdShape")
                if rec["ofd"] is None:
                    note("FdOfdInvalid")
                else:
                    oidx, ogen = rec["ofd"]
                    if oidx >= cfg["max_ofds"] or self.ofds[oidx]["state"] != "Live" \
                            or self.ofds[oidx]["generation"] != ogen:
                        note("FdOfdInvalid")
            elif rec["state"] == "Free":
                if rec["ofd"] is not None or rec["cloexec"]:
                    note("FdShape")
        if actual_open != self.open_fds:
            note("FdCountMismatch")
        live_ofds = 0
        handles = []
        for i in range(MAX_OFDS):
            rec = self.ofds[i]
            if rec["state"] == "Live":
                live_ofds += 1
                if i >= cfg["max_ofds"]:
                    note("OfdCapacityExceeded")
                if rec["generation"] == 0 or rec["refs"] == 0 or rec["handle"] is None:
                    note("OfdShape")
                else:
                    handles.append((i, rec["handle"]))
                    if vfs is not None:
                        try:
                            vfs.handle_info(self.owner, rec["handle"])
                        except VfsError:
                            note("BackingHandleInvalid")
            elif rec["state"] == "Free":
                if rec["refs"] != 0 or rec["handle"] is not None or rec["offset"] != 0:
                    note("OfdShape")
        if live_ofds != self.live_ofds:
            note("OfdCountMismatch")
        for i, rec in enumerate(self.ofds):
            if rec["state"] != "Live":
                continue
            ofd_id = (i, rec["generation"])
            actual_refs = sum(1 for j in range(MAX_FDS)
                              if self.fds[j]["state"] == "Open"
                              and same_id(self.fds[j]["ofd"], ofd_id))
            if actual_refs != rec["refs"]:
                note("RefcountMismatch")
        for a in range(len(handles)):
            for b in range(a + 1, len(handles)):
                if same_handle(handles[a][1], handles[b][1]):
                    note("DuplicateBackingHandle")
        if vfs is not None and vfs.audit()["count"] != 0:
            note("VfsAuditFailed")
        return {"count": count, "first": first, "clean": count == 0}

    # Fault-injection helper used only by host oracle/fixtures for generation
    # exhaustion tests; no public Blood API exposes table generations.
    def inject_generation(self, kind: str, slot: int, generation: int):
        if kind == "fd":
            self.fds[slot]["generation"] = generation
        elif kind == "ofd":
            self.ofds[slot]["generation"] = generation
        else:
            raise ValueError(kind)


def parse_fdtable_source(path: Path):
    text = path.read_text(encoding="utf-8")
    anchors = [
        "namespace fdtable;",
        "pub const MAX_FDS: u64 = 16u64;",
        "pub const MAX_OFDS: u64 = 16u64;",
        "pub const O_CLOEXEC: u64 = 524288u64;",
        "pub const FD_CLOEXEC: u64 = 1u64;",
        "pub enum FdError {",
        "pub struct FdTable {",
        "pub fn FdTable.open(",
        "pub fn FdTable.dup(",
        "pub fn FdTable.dup2(",
        "pub fn FdTable.dup3(",
        "pub fn FdTable.dup_fd(",
        "pub fn FdTable.close(",
        "pub fn FdTable.get_fd_flags(",
        "pub fn FdTable.set_fd_flags(",
        "pub fn FdTable.exec(",
        "pub fn FdTable.audit(",
        "flags & FD_CLOEXEC",
        "if flags != 0u64 && flags != O_CLOEXEC",
        "fail FdError.GenerationExhausted",
        "store.close_handle(t.owner,",
        "store.open_path(t.owner, dir, path, policy, rights)?",
        "store.handle_info(t.owner,",
    ]
    for anchor in anchors:
        if anchor not in text:
            raise FdError("SourceAnchorMissing")
    return {
        "path": str(path.name),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "anchors": len(anchors),
    }
