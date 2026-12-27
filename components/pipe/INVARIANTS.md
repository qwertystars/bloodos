# components/pipe invariants and derivation

This candidate carries the verified pure bounded Blood byte pipe over published
IPC concepts plus expanded public-API native coverage. Host model/static checks
are lightweight; carried evidence is warm-only host evidence from the original
recorded run plus an independently reproduced warm-only host run in the separate
reproduction lane, with runner differences documented and independent review
pending. It is not cold/QEMU, booted-OS, kernel enforcement, syscall ABI,
signal, blocking, concurrency, security, performance, hardware, or release
evidence.

## 1. Bounded storage and byte stream

- `MAX_PIPE_BYTES = 512`, `PIPE_BUF = 512`, `MAX_HANDLES = 16`.
- `Pipe` owns a fixed `[u8; 512]` ring buffer, `read_pos`, `write_pos`,
  `length`, one `ipc.EndpointRef`, and a fixed `[HandleRecord; 16]` table.
- Invariants: `1 <= capacity <= MAX_PIPE_BYTES`; `length <= capacity`;
  `read_pos < capacity`; `write_pos < capacity`;
  `write_pos == (read_pos + length) % capacity`; `handle_count` equals the
  number of live handle records.
- The stream is FIFO with no message boundaries. A read returns up to the
  caller's buffer length; a short read leaves the remainder buffered.

## 2. Explicit endpoint authority and lineage-preserving close

- Authority uses published `components/ipc` vocabulary: authenticated
  `ipc.TaskId` actor, generation-qualified `ipc.HandleId`, `ipc.EndpointRef`,
  and `ipc.Rights` (`Send` = write end, `Receive` = read end, `Manage` =
  grant/revoke authority).
- `Pipe.new(owner, capacity)` returns the creator's root all-rights handle.
  `Pipe.open(owner, capacity)` returns separate read-only and write-only
  handles and closes the temporary root handle.
- `grant(actor, parent, holder, rights)` requires a live held `Manage` parent,
  non-empty subset rights, valid holder, handle capacity, and generation
  availability. No ambient owner/root bypass exists. The end-specific
  `rights.receive && read_closed` / `rights.send && write_closed` checks are
  defensive: a live `Manage` parent able to pass the subset check already keeps
  that end open, while a fully closed pipe fails `Closed` in `require_handle`
  before the rights checks.
- `revoke(actor, handle)` allows the holder or a live `Manage` ancestor and
  cascades to all live descendants, traversing closed tombstones. `close(actor,
  handle)` allows only the holder and revokes only that handle. Close marks an
  internal `closed` tombstone flag while keeping public state
  `Revoked`/`RevokedHandle`; lineage traversal accepts live handles and closed
  tombstones but rejects revoked non-closed handles. Live descendants remain
  usable and a higher live `Manage` ancestor retains transitive revocation
  authority across one or multiple nested intermediate closes. This replaces
  the frozen close-detach behavior documented by the retired 2026-12-27
  `provenance/frozen/pipe_model.py` archive (available in Git history and the
  ignored retirement archive)
  (`e29406ae...`) and the frozen lineage fixture under `fixture/`.
- **Bounded tombstone reuse without stale lineage:** a closed tombstone may be
  reclaimed only when no live handle's parent chain references it (or it is
  already closed/unreferenced). While referenced it occupies its fixed slot, so
  slot exhaustion can fail `HandleLimit` even when `handle_count < MAX_HANDLES`;
  that failure is pre-mutation. Reuse increments the slot generation, so old
  handles fail `StaleHandle` and old parent links cannot resolve to a reused
  slot. Tombstones whose descendants close/revoke become reusable, including
  deep chains and branching trees; slots do not leak across cycles.
- Handle slots are generation-qualified. Reuse increments the generation;
  exhaustion fails `GenerationExhausted` rather than wrapping. Old handles fail
  `StaleHandle` or `RevokedHandle`. `Pipe.init` refuses while any handle is
  live (`Busy`), increments the endpoint generation, resets the buffer, clears
  tombstones, and returns a fresh root handle; old handles fail closed.
- **Fixture reconciliation:** the frozen `pipe-close-lineage` fixture
  `input.json` lists A with only `Manage` and B with `Read`. Under the actual
  attenuation rule A cannot grant `Read` it does not hold (`RightsEscalation`).
  The fixture is preserved unchanged and pinned; executable checks construct A
  with `Manage+Receive` and B with `Receive` (and separately A `Manage+Send` ->
  B `Send`) so expected-state semantics are exercised without weakening
  attenuation.

## 3. Atomic small writes and backpressure

- `write` validates authority first, then returns zero for a zero-length write
  (POSIX leaves zero-length non-regular-file write unspecified; this model
  follows the observed Linux zero return), then checks `read_closed` for
  `BrokenPipe`.
- For `len <= PIPE_BUF`: if free capacity is less than `len`, fail
  `Backpressure` with no mutation; otherwise append all bytes contiguously and
  return `len`. This is the atomic small-write guarantee.
- For `len > PIPE_BUF`: if free capacity is zero, fail `Backpressure`;
  otherwise append `min(len, free)` bytes and return that partial count. Under
  serialized execution this is one contiguous partial copy; concurrent
  interleaving is not modeled.
- `read` returns buffered bytes first; if empty and the write end is closed,
  returns zero (EOF); if empty and a write handle is live, fails `WouldBlock`.
  A zero-length read returns zero after authority checks without consuming
  data.

## 4. Close, EOF, and broken pipe

- A read end is open iff at least one live handle has `Receive`; a write end is
  open iff at least one live handle has `Send`. Closing/revoking the last
  write handle leaves buffered bytes readable; after draining, reads return
  zero EOF. Closing/revoking the last read handle makes writes fail
  `BrokenPipe` without mutation. When both ends are closed, buffered bytes are
  dropped and the pipe is closed. A live zero-length write on a broken pipe
  returns zero after authority checks; nonzero writes fail `BrokenPipe`.
- A live `Manage`-only handle may remain after both ends close; it can still
  close/revoke itself but cannot grant read/write rights or perform I/O
  (`Closed`/`RightMissing` as ordered below). Closed tombstones have no live
  rights and are excluded from end-open counts.

## 5. Deterministic earliest-failure ordering

Every failure is pre-mutation. The earliest failing check wins:

- `write`: invalid actor -> stale/revoked handle -> wrong holder -> endpoint
  mismatch -> closed pipe -> right missing -> lineage -> zero-length return ->
  broken pipe -> backpressure/partial capacity.
- `read`: invalid actor -> stale/revoked handle -> wrong holder -> endpoint
  mismatch -> closed pipe -> right missing -> lineage -> zero-length return ->
  buffered data -> EOF -> would block.
- `grant`: invalid actor/holder -> parent handle -> parent holder -> endpoint
  mismatch -> closed pipe -> parent `Manage` right -> lineage -> empty rights ->
  rights escalation -> closed-end check -> handle limit -> slot availability ->
  generation exhaustion.
- `revoke`: invalid actor -> handle -> endpoint mismatch -> holder or `Manage`
  ancestor authority (through closed tombstones) -> cascade.
- `close`: invalid actor -> handle -> endpoint mismatch -> holder match.
- `init`: busy (live handles) -> invalid actor -> invalid capacity -> endpoint
  generation exhaustion -> handle generation exhaustion.

## 6. Audit

`Pipe.audit()` is read-only and checks capacity, endpoint shape, ring-buffer
shape, handle limit/count, live handle shape (including that a live record is
not a closed tombstone), lineage (a live parent or a closed tombstone parent is
valid; revoked non-closed parents and stale generations are violations), rights
attenuation, and that a fully closed pipe has an empty buffer.
`AuditReport.count == 0` is the only healthy result; every native regression
ends with a clean audit.

## 7. Native public-API coverage, compile conventions, and unreachable boundary

- `pipe_tests.blood` has sixteen tests: the reviewed eleven test names/order
  (with required call-site `mut` output markers added; baseline snapshot
  preserved unchanged) plus five new public-API tests for deep/branching
  tombstone reclaim, nested closed ancestors, send-only close-lineage
  revocation, zero-length broken-pipe authority/ordering, and feasible
  generation boundaries (32 reuse cycles, 16 init cycles, slot-id/forged
  generation boundaries).
- Pinned Blood convention reconciliation: `let` bindings are mutable (no
  `let mut`); parameters are read borrows unless `mut`/`move`; call sites
  repeat `mut <arg>`; dot receivers are `mut` automatic. Accordingly
  `handle_referenced_by_live` binds
  `let next: Option<ipc.HandleId> = match ...` (expected-type annotation for the
  bare `Option.None` arm), `Pipe.read` keeps `mut p: Pipe` and `mut out: [u8]`,
  and all 38 `.read` call sites (7 demo, 31 tests) pass `mut <local-let>` with
  no caller array/mut parameters needing signature propagation. The reviewed
  dead private helper `find_live_handle` was removed after unused-binding
  review; no unused locals remain. The shell compile-convention and
  private-helper checks in `test.sh` plus Blood lint/VM tests are the active
  guards; the retired Python convention/unused-binding guards and their
  recorded negative-control/static outputs are preserved outside the lane
  under `.bloodos/work/python-retired/pipe/` and `evidence/`.
- **Demo root-Send semantics:** `Pipe.new` returns a live all-rights root, so
  the demo closes the creator root immediately after granting `read_b` and
  `write_c` (`p.close(alice, root)?`) and never uses it again. Closing only the
  root preserves both live children through the closed root tombstone; live
  read/write handle counts are then one each, closing `write_c` is the last
  write close and yields drain/EOF, and later closing `read_b` drops the buffer
  and records clean audits. The shell demo-contract check in `test.sh`
  permanently verifies root-close ordering/non-use, child usability, intended
  invariant tokens, and 7 call-site `mut` markers; the retired Python contract
  check and its pre-fix model/negative-control evidence are preserved outside
  the lane under `.bloodos/work/python-retired/pipe/` and `evidence/`.
- Tests use public `pipe` operations and public `ipc` value constructors only;
  no native test mutates private `Pipe` state. The static gate rejects
  private-state tokens in `pipe_tests.blood`, with negative-control coverage.
- [`UNREACHABLE.md`](UNREACHABLE.md) explicitly documents `u64::MAX` generation
  exhaustion for grant/init, first-reusable-exhausted-slot behavior, forged
  out-of-range/zero-generation handles as non-authority, private non-live
  tombstone corruption, and the unused `InvalidConfig` variant. Model synthetic
  state fixtures verify those failure guards separately and never form a native
  gate backdoor.

## 8. Non-claims

This is a bounded in-memory mechanism model, not a kernel, syscall ABI,
scheduler, blocking primitive, signal implementation, concurrency proof,
security proof, performance result, booted-OS component, or release evidence.
