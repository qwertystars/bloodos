#!/usr/bin/env python3
"""Independent lightweight Python model of the bounded Blood byte pipe.

This model mirrors the documented contract of `pipe.blood`: fixed ring buffer,
explicit IPC-style endpoint authority (TaskId, HandleId, EndpointRef, Rights),
atomic small writes, nonblocking backpressure, close/EOF, broken-pipe, and
structural audit. It is host-model evidence only, not Blood compiler/runtime,
kernel, syscall, signal, blocking, or booted-OS evidence.

`BaselinePipe` and `ReviewPatchPipe` are explicit fault fixtures used to
preserve and classify earliest failure classes; `CloseDetachPipe` is the
explicit pre-fix close-detach fixture. They are not injected historical source
errors beyond those named fixture origins.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

MAX_PIPE_BYTES = 512
PIPE_BUF = 512
MAX_HANDLES = 16
U64_MAX = (1 << 64) - 1

RIGHT_SEND = "Send"
RIGHT_RECEIVE = "Receive"
RIGHT_MANAGE = "Manage"


class PipeError(Exception):
    """Typed Blood-equivalent failure represented by its variant name."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


@dataclass(frozen=True)
class Rights:
    send: bool = False
    receive: bool = False
    manage: bool = False

    @classmethod
    def all(cls) -> "Rights":
        return cls(send=True, receive=True, manage=True)

    @classmethod
    def send_only(cls) -> "Rights":
        return cls(send=True)

    @classmethod
    def receive_only(cls) -> "Rights":
        return cls(receive=True)

    @classmethod
    def none(cls) -> "Rights":
        return cls()

    def is_empty(self) -> bool:
        return not (self.send or self.receive or self.manage)

    def has(self, right: str) -> bool:
        if right == RIGHT_SEND:
            return self.send
        if right == RIGHT_RECEIVE:
            return self.receive
        if right == RIGHT_MANAGE:
            return self.manage
        raise ValueError(f"unknown right: {right}")

    def is_subset_of(self, parent: "Rights") -> bool:
        return (
            (not self.send or parent.send)
            and (not self.receive or parent.receive)
            and (not self.manage or parent.manage)
        )

    def to_dict(self) -> dict:
        return {"send": self.send, "receive": self.receive, "manage": self.manage}


@dataclass
class HandleRecord:
    generation: int = 0
    state: str = "Free"
    closed: bool = False
    holder: int = 0
    endpoint: tuple[int, int] = (0, 0)
    rights: Rights = field(default_factory=Rights.none)
    parent: Optional[tuple[int, int]] = None


def _next_generation(current: int) -> int:
    if current == U64_MAX:
        raise PipeError("GenerationExhausted")
    return current + 1


def _valid_capacity(capacity: int) -> bool:
    return 1 <= capacity <= MAX_PIPE_BYTES


class Pipe:
    """Corrected model matching `pipe.blood`."""

    def __init__(self):
        self.endpoint: tuple[int, int] = (1, 0)
        self.capacity: int = 0
        self.buffer: bytearray = bytearray(MAX_PIPE_BYTES)
        self.read_pos: int = 0
        self.write_pos: int = 0
        self.length: int = 0
        self.handles: list[HandleRecord] = [HandleRecord() for _ in range(MAX_HANDLES)]
        self.handle_count: int = 0

    @classmethod
    def empty(cls) -> "Pipe":
        return cls()

    @classmethod
    def new(cls, owner: int, capacity: int) -> tuple["Pipe", tuple[int, int]]:
        p = cls.empty()
        handle = p.init(owner, capacity)
        return p, handle

    @classmethod
    def open(cls, owner: int, capacity: int) -> tuple["Pipe", tuple[int, int], tuple[int, int]]:
        p = cls.empty()
        root = p.init(owner, capacity)
        read_handle = p.grant(owner, root, owner, Rights.receive_only())
        write_handle = p.grant(owner, root, owner, Rights.send_only())
        p.close(owner, root)
        return p, read_handle, write_handle

    # --- internal helpers ---
    def _handle_referenced_by_live(self, slot: int) -> bool:
        target = (slot + 1, self.handles[slot].generation)
        for i, rec in enumerate(self.handles):
            if rec.state != "Live":
                continue
            cur = (i + 1, rec.generation)
            for _ in range(MAX_HANDLES + 1):
                if cur == target:
                    return True
                idx = self._find_any_handle(cur)
                if idx is None:
                    break
                parent = self.handles[idx].parent
                if parent is None:
                    break
                cur = parent
        return False

    def _find_reusable_handle(self) -> Optional[int]:
        for i, rec in enumerate(self.handles):
            if rec.state == "Free":
                return i
            if rec.state == "Revoked" and (
                not rec.closed or not self._handle_referenced_by_live(i)
            ):
                return i
        return None

    def _find_any_handle(self, handle: tuple[int, int]) -> Optional[int]:
        hid, gen = handle
        if hid == 0 or hid > MAX_HANDLES:
            return None
        idx = hid - 1
        rec = self.handles[idx]
        if rec.generation != gen or rec.state == "Free":
            return None
        return idx

    def _find_live_handle(self, handle: tuple[int, int]) -> Optional[int]:
        idx = self._find_any_handle(handle)
        if idx is not None and self.handles[idx].state == "Live":
            return idx
        return None

    def _find_lineage_handle(self, handle: tuple[int, int]) -> Optional[int]:
        idx = self._find_any_handle(handle)
        if idx is None:
            return None
        rec = self.handles[idx]
        if rec.state == "Live" or (rec.state == "Revoked" and rec.closed):
            return idx
        return None

    def _handle_index(self, handle: tuple[int, int]) -> int:
        hid, gen = handle
        if hid == 0 or hid > MAX_HANDLES:
            raise PipeError("StaleHandle")
        idx = hid - 1
        rec = self.handles[idx]
        if rec.generation != gen:
            raise PipeError("StaleHandle")
        if rec.state == "Free":
            raise PipeError("StaleHandle")
        if rec.state == "Revoked":
            raise PipeError("RevokedHandle")
        return idx

    def _lineage_live(self, handle: tuple[int, int]) -> bool:
        cur = handle
        depth = 0
        while depth <= MAX_HANDLES:
            idx = self._find_lineage_handle(cur)
            if idx is None:
                return False
            parent = self.handles[idx].parent
            if parent is None:
                return True
            cur = parent
            depth += 1
        return False

    def _count_live_read_handles(self) -> int:
        return sum(1 for rec in self.handles if rec.state == "Live" and rec.rights.receive)

    def _count_live_write_handles(self) -> int:
        return sum(1 for rec in self.handles if rec.state == "Live" and rec.rights.send)

    def _read_closed(self) -> bool:
        return self._count_live_read_handles() == 0

    def _write_closed(self) -> bool:
        return self._count_live_write_handles() == 0

    def _closed(self) -> bool:
        return self._read_closed() and self._write_closed()

    def _drop_buffer_if_closed(self) -> None:
        if self._closed():
            self.length = 0
            self.read_pos = 0
            self.write_pos = 0

    def _require_handle(self, actor: int, handle: tuple[int, int], right: str) -> int:
        if actor == 0:
            raise PipeError("InvalidActor")
        idx = self._handle_index(handle)
        rec = self.handles[idx]
        if rec.holder != actor:
            raise PipeError("WrongHolder")
        if rec.endpoint != self.endpoint:
            raise PipeError("StaleHandle")
        if self._closed():
            raise PipeError("Closed")
        if not rec.rights.has(right):
            raise PipeError("RightMissing")
        if not self._lineage_live(handle):
            raise PipeError("RevokedHandle")
        return idx

    def _actor_has_manage_ancestor(
        self, actor: int, target: tuple[int, int], endpoint: tuple[int, int]
    ) -> bool:
        ti = self._find_any_handle(target)
        if ti is None:
            return False
        cur = self.handles[ti]
        depth = 0
        while depth <= MAX_HANDLES:
            if cur.parent is None:
                return False
            pi = self._find_lineage_handle(cur.parent)
            if pi is None:
                return False
            p_rec = self.handles[pi]
            if (
                p_rec.state == "Live"
                and p_rec.holder == actor
                and p_rec.rights.has(RIGHT_MANAGE)
                and p_rec.endpoint == endpoint
            ):
                return True
            cur = p_rec
            depth += 1
        return False

    def _is_target_or_descendant(self, candidate_slot: int, target: tuple[int, int]) -> bool:
        cur = (candidate_slot + 1, self.handles[candidate_slot].generation)
        depth = 0
        while depth <= MAX_HANDLES:
            if cur == target:
                return True
            idx = self._find_any_handle(cur)
            if idx is None:
                return False
            parent = self.handles[idx].parent
            if parent is None:
                return False
            cur = parent
            depth += 1
        return False

    # --- public API ---
    def init(self, owner: int, capacity: int) -> tuple[int, int]:
        if self.handle_count != 0:
            raise PipeError("Busy")
        if owner == 0:
            raise PipeError("InvalidActor")
        if not _valid_capacity(capacity):
            raise PipeError("InvalidCapacity")
        next_ep_gen = _next_generation(self.endpoint[1])
        next_h_gen = _next_generation(self.handles[0].generation)
        self.endpoint = (1, next_ep_gen)
        self.capacity = capacity
        self.read_pos = 0
        self.write_pos = 0
        self.length = 0
        self.handle_count = 0
        for i in range(MAX_HANDLES):
            gen = self.handles[i].generation
            self.handles[i] = HandleRecord(generation=gen)
        self.buffer = bytearray(MAX_PIPE_BYTES)
        handle = (1, next_h_gen)
        self.handles[0] = HandleRecord(
            generation=next_h_gen,
            state="Live",
            holder=owner,
            endpoint=self.endpoint,
            rights=Rights.all(),
            parent=None,
        )
        self.handle_count = 1
        return handle

    def grant(
        self,
        actor: int,
        parent: tuple[int, int],
        holder: int,
        rights: Rights,
    ) -> tuple[int, int]:
        if actor == 0 or holder == 0:
            raise PipeError("InvalidActor")
        p_idx = self._require_handle(actor, parent, RIGHT_MANAGE)
        p_rec = self.handles[p_idx]
        if rights.is_empty():
            raise PipeError("InvalidRights")
        if not rights.is_subset_of(p_rec.rights):
            raise PipeError("RightsEscalation")
        if rights.receive and self._read_closed():
            raise PipeError("Closed")
        if rights.send and self._write_closed():
            raise PipeError("Closed")
        if self.handle_count >= MAX_HANDLES:
            raise PipeError("HandleLimit")
        h_idx = self._find_reusable_handle()
        if h_idx is None:
            raise PipeError("HandleLimit")
        h_gen = _next_generation(self.handles[h_idx].generation)
        hid = (h_idx + 1, h_gen)
        self.handles[h_idx] = HandleRecord(
            generation=h_gen,
            state="Live",
            holder=holder,
            endpoint=self.endpoint,
            rights=rights,
            parent=parent,
        )
        self.handle_count += 1
        return hid

    def revoke(self, actor: int, handle: tuple[int, int]) -> int:
        if actor == 0:
            raise PipeError("InvalidActor")
        ti = self._handle_index(handle)
        target = self.handles[ti]
        if target.endpoint != self.endpoint:
            raise PipeError("StaleHandle")
        if target.holder != actor and not self._actor_has_manage_ancestor(
            actor, handle, self.endpoint
        ):
            raise PipeError("NotAuthorized")
        mark = [False] * MAX_HANDLES
        for i in range(MAX_HANDLES):
            rec = self.handles[i]
            if rec.state == "Live" and self._is_target_or_descendant(i, handle):
                mark[i] = True
        revoked = 0
        for i in range(MAX_HANDLES):
            if mark[i]:
                self.handles[i].state = "Revoked"
                self.handles[i].closed = False
                revoked += 1
        self.handle_count -= revoked
        self._drop_buffer_if_closed()
        return revoked

    def close(self, actor: int, handle: tuple[int, int]) -> None:
        if actor == 0:
            raise PipeError("InvalidActor")
        ti = self._handle_index(handle)
        target = self.handles[ti]
        if target.endpoint != self.endpoint:
            raise PipeError("StaleHandle")
        if target.holder != actor:
            raise PipeError("WrongHolder")
        self.handles[ti].state = "Revoked"
        self.handles[ti].closed = True
        self.handle_count -= 1
        self._drop_buffer_if_closed()

    def write(self, actor: int, handle: tuple[int, int], data: bytes) -> int:
        self._require_handle(actor, handle, RIGHT_SEND)
        if len(data) == 0:
            return 0
        if self._read_closed():
            raise PipeError("BrokenPipe")
        free = self.capacity - self.length
        if len(data) <= PIPE_BUF:
            if free < len(data):
                raise PipeError("Backpressure")
            for b in data:
                self.buffer[self.write_pos] = b
                self.write_pos = (self.write_pos + 1) % self.capacity
            self.length += len(data)
            return len(data)
        if free == 0:
            raise PipeError("Backpressure")
        count = min(len(data), free)
        for b in data[:count]:
            self.buffer[self.write_pos] = b
            self.write_pos = (self.write_pos + 1) % self.capacity
        self.length += count
        return count

    def read(self, actor: int, handle: tuple[int, int], out_len: int) -> bytes:
        self._require_handle(actor, handle, RIGHT_RECEIVE)
        if out_len == 0:
            return b""
        if self.length > 0:
            count = min(out_len, self.length)
            out = bytearray()
            for _ in range(count):
                out.append(self.buffer[self.read_pos])
                self.read_pos = (self.read_pos + 1) % self.capacity
            self.length -= count
            return bytes(out)
        if self._write_closed():
            return b""
        raise PipeError("WouldBlock")

    # --- read-only queries ---
    def buffered(self) -> int:
        return self.length

    def read_closed(self) -> bool:
        return self._read_closed()

    def write_closed(self) -> bool:
        return self._write_closed()

    def closed(self) -> bool:
        return self._closed()

    def live_read_handles(self) -> int:
        return self._count_live_read_handles()

    def live_write_handles(self) -> int:
        return self._count_live_write_handles()

    def status(self) -> dict:
        rc = self._read_closed()
        wc = self._write_closed()
        return {
            "capacity": self.capacity,
            "buffered": self.length,
            "read_closed": rc,
            "write_closed": wc,
            "closed": rc and wc,
            "live_handles": self.handle_count,
            "live_read_handles": self._count_live_read_handles(),
            "live_write_handles": self._count_live_write_handles(),
        }

    def snapshot(self) -> dict:
        out = self.status()
        out["endpoint"] = list(self.endpoint)
        out["audit_count"] = self.audit()["count"]
        return out

    def audit(self) -> dict:
        count = 0
        first = None

        def note(violation: str):
            nonlocal count, first
            if count == 0:
                first = violation
            count += 1

        if not _valid_capacity(self.capacity):
            note("CapacityInvalid")
        if self.endpoint[0] != 1 or self.endpoint[1] == 0:
            note("EndpointShape")
        if (
            self.length > self.capacity
            or self.read_pos >= self.capacity
            or self.write_pos >= self.capacity
        ):
            note("BufferShape")
        else:
            expected_write = (self.read_pos + self.length) % self.capacity
            if self.write_pos != expected_write:
                note("BufferShape")
        if self.handle_count > MAX_HANDLES:
            note("HandleLimitExceeded")
        live_handles = 0
        live_reads = 0
        live_writes = 0
        for i, rec in enumerate(self.handles):
            if rec.state != "Live":
                continue
            live_handles += 1
            if rec.rights.receive:
                live_reads += 1
            if rec.rights.send:
                live_writes += 1
            if (
                rec.generation == 0
                or rec.holder == 0
                or rec.closed
                or rec.rights.is_empty()
                or rec.endpoint != self.endpoint
            ):
                note("HandleShape")
            if rec.parent is not None:
                pi = self._find_any_handle(rec.parent)
                if pi is None:
                    note("HandleLineage")
                else:
                    p_rec = self.handles[pi]
                    if p_rec.state == "Live" or (
                        p_rec.state == "Revoked" and p_rec.closed
                    ):
                        if p_rec.endpoint != rec.endpoint:
                            note("HandleLineage")
                        if not rec.rights.is_subset_of(p_rec.rights):
                            note("HandleRightsEscalation")
                    else:
                        note("HandleLineage")
                self_id = (i + 1, rec.generation)
                if not self._lineage_live(self_id):
                    note("HandleLineage")
        if live_handles != self.handle_count:
            note("HandleCountMismatch")
        if live_reads == 0 and live_writes == 0 and self.length != 0:
            note("ClosedBufferNotEmpty")
        return {"count": count, "first": first}


class BaselinePipe(Pipe):
    """Explicit fault fixture: non-atomic small writes, no broken-pipe check,
    and write-close drops buffered bytes instead of draining to EOF."""

    def write(self, actor: int, handle: tuple[int, int], data: bytes) -> int:
        self._require_handle(actor, handle, RIGHT_SEND)
        if len(data) == 0:
            return 0
        free = self.capacity - self.length
        count = min(len(data), free)
        for b in data[:count]:
            self.buffer[self.write_pos] = b
            self.write_pos = (self.write_pos + 1) % self.capacity
        self.length += count
        return count

    def _drop_on_write_close(self) -> None:
        if self._write_closed():
            self.length = 0
            self.read_pos = 0
            self.write_pos = 0
        elif self._closed():
            self.length = 0
            self.read_pos = 0
            self.write_pos = 0

    def close(self, actor: int, handle: tuple[int, int]) -> None:
        if actor == 0:
            raise PipeError("InvalidActor")
        ti = self._handle_index(handle)
        target = self.handles[ti]
        if target.endpoint != self.endpoint:
            raise PipeError("StaleHandle")
        if target.holder != actor:
            raise PipeError("WrongHolder")
        self.handles[ti].state = "Revoked"
        self.handle_count -= 1
        for i in range(MAX_HANDLES):
            rec = self.handles[i]
            if rec.state == "Live" and rec.parent == handle:
                rec.parent = None
        self._drop_on_write_close()

    def revoke(self, actor: int, handle: tuple[int, int]) -> int:
        if actor == 0:
            raise PipeError("InvalidActor")
        ti = self._handle_index(handle)
        target = self.handles[ti]
        if target.endpoint != self.endpoint:
            raise PipeError("StaleHandle")
        if target.holder != actor and not self._actor_has_manage_ancestor(
            actor, handle, self.endpoint
        ):
            raise PipeError("NotAuthorized")
        mark = [False] * MAX_HANDLES
        for i in range(MAX_HANDLES):
            rec = self.handles[i]
            if rec.state == "Live" and self._is_target_or_descendant(i, handle):
                mark[i] = True
        revoked = 0
        for i in range(MAX_HANDLES):
            if mark[i]:
                self.handles[i].state = "Revoked"
                revoked += 1
        self.handle_count -= revoked
        self._drop_on_write_close()
        return revoked


class ReviewPatchPipe(BaselinePipe):
    """Explicit fault fixture: fixes atomic small writes/backpressure but still
    omits the broken-pipe check and drops buffered bytes on write close."""

    def write(self, actor: int, handle: tuple[int, int], data: bytes) -> int:
        self._require_handle(actor, handle, RIGHT_SEND)
        if len(data) == 0:
            return 0
        free = self.capacity - self.length
        if len(data) <= PIPE_BUF:
            if free < len(data):
                raise PipeError("Backpressure")
            for b in data:
                self.buffer[self.write_pos] = b
                self.write_pos = (self.write_pos + 1) % self.capacity
            self.length += len(data)
            return len(data)
        if free == 0:
            raise PipeError("Backpressure")
        count = min(len(data), free)
        for b in data[:count]:
            self.buffer[self.write_pos] = b
            self.write_pos = (self.write_pos + 1) % self.capacity
        self.length += count
        return count


class CloseDetachPipe(Pipe):
    """Explicit fault fixture: pre-fix close-detach behavior that clears live
    direct children's parent links and severs ancestor Manage lineage."""

    def close(self, actor: int, handle: tuple[int, int]) -> None:
        if actor == 0:
            raise PipeError("InvalidActor")
        ti = self._handle_index(handle)
        target = self.handles[ti]
        if target.endpoint != self.endpoint:
            raise PipeError("StaleHandle")
        if target.holder != actor:
            raise PipeError("WrongHolder")
        self.handles[ti].state = "Revoked"
        self.handles[ti].closed = False
        self.handle_count -= 1
        for i in range(MAX_HANDLES):
            rec = self.handles[i]
            if rec.state == "Live" and rec.parent == handle:
                rec.parent = None
        self._drop_buffer_if_closed()


CorrectedPipe = Pipe
