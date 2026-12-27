# components/ipc — bounded no-heap endpoint and message-queue model

Status: pure Blood **mechanism prototype** (model scope only) for
capability-mediated endpoint IPC; independent verification is pending. Source,
lightweight static checks, pinned compiler `check`/`lint`, host VM tests, and the
standalone direct-x64 demo build/run have been exercised in the serial gate;
results are recorded in [`evidence/test-run.txt`](evidence/test-run.txt). This
is not a kernel, syscall/wire ABI, scheduler, compatibility result, booted-OS
evidence, or security enforcement claim.

Owned lane: `components/ipc/` only. No other lane, coordination register, research file,
architecture file, or shared toolchain cache is modified.

## Primary designs and project requirements

This model was shaped by primary OS IPC descriptions and the repository's logical contracts:

- **seL4 endpoints/capabilities.** seL4 uses synchronous rendezvous endpoints; Send/Receive
  rights live in capabilities (object reference plus rights) stored in kernel CNodes, and
  authority is delegated or revoked through capabilities rather than ambient IDs. Sources:
  seL4 FAQ "What are capabilities?", "How can threads communicate?", "How does
  message-passing work?", and "What are Notifications?"
  (<https://sel4.systems/About/FAQ.html>, accessed 2026-12-26); proof assumptions and system
  caveats are summarized in [`research/systems/primary-literature.md`](../../research/systems/primary-literature.md)
  P9. Adopted: capability-held rights, attenuation by delegation, revocation, finite
  per-object queues, no ambient owner bypass. Not adopted here: synchronous rendezvous,
  badged notifications, reply/wait call protocol, or a verified-kernel claim.
- **Fuchsia/Zircon channels and handles.** A channel is bidirectional with an ordered queue
  per endpoint; write atomically enqueues data and transfers handle ownership, close
  destroys unread messages in the closed endpoint's queue, handles carry rights that can be
  reduced, handle values may be reused and must not be used after close. Sources: Zircon
  Channel and Handles reference pages
  (<https://fuchsia.dev/fuchsia-src/reference/kernel_objects/channel>,
  <https://fuchsia.dev/fuchsia-src/concepts/kernel/handles>, accessed 2026-12-26).
  Adopted: ordered FIFO per endpoint, atomic ownership transfer of inline messages,
  teardown drops pending messages with accounting, right attenuation, generation-guarded
  slot reuse. Not adopted here: duplex paired endpoints, kernel wait queues, in-transit
  handle transfer through messages, or peer-closed signals.
- **L4 mechanism/policy split and EROS capability lineage.** Liedtke's minimal-mechanism
  argument and EROS's capability object model are summarized in
  [`research/systems/primary-literature.md`](../../research/systems/primary-literature.md)
  P6/P10. Adopted: the component supplies bounded bookkeeping only; blocking, priorities,
  time slicing, wakeup policy, timeouts, and policy decisions belong to the scheduler and
  authority service. No performance or verification conclusion is drawn from those systems.
- **BloodOS contracts.** [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §0
  requires explicit schema/version evolution, no hidden authority defaults, structured
  failures, generation/staleness checks, opaque handles, evidence/time separation, and no
  frozen ABI. [`architecture/PROPOSAL.md`](../../architecture/PROPOSAL.md) §2 leaves the final
  IPC mechanism, scheduling policy, and wire format open and separates small mechanisms from
  policy. This lane implements only an experimental mechanism model and preserves those
  non-commitments.

## What is modeled

| Mechanism | Semantics |
|---|---|
| Bounded storage | Fixed `[EndpointRecord; 16]`, `[HandleRecord; 64]`, `[MessageSlot; 32]`, `[WaitRecord; 32]` arrays inside `Realm`. `Config` caps each below the compile-time maxima; invalid/zero/oversized config fails `InvalidConfig`. No heap, `std`, `Vec`, FFI, libc, host service, or writable static state. |
| Endpoint ownership/locator | `create_endpoint(actor, capacity)` creates a live endpoint owned by `actor` and returns `CreatedEndpoint { endpoint, handle }`. `EndpointRef` is an authority-free `(slot, generation)` locator; using the endpoint requires a live `HandleId`. `close_endpoint` frees the slot while retaining/incrementing generation on reuse, so old refs report `Stale`. |
| Capability handles | The creator receives an all-rights (`Send`, `Receive`, `Manage`) handle. `grant(actor, parent, holder, rights)` requires the actor to hold the live `Manage` parent, rejects empty rights, and enforces subset attenuation (`RightsEscalation`). `revoke` lets the holder drop its own handle or a `Manage` ancestor holder revoke it, cascading to all live descendants. Handles are `(slot, generation)` records; revoked slots remain distinguishable until reuse, then increment generation, so stale/revoked/forged probes fail closed. |
| Message ownership | `Payload` is at most four inline `u64` words plus `len`; words beyond `len` must be zero (`InvalidPayload`). `send` copies the inline payload into an endpoint-owned FIFO slot only after every check passes; `receive` atomically moves the oldest message and its slot/word quota into the returned `Message`. There is no shared memory, pointer transfer, zero-copy view, or handle transfer. Pending messages belong to the endpoint and are dropped on teardown. |
| Quotas/backpressure | Per-endpoint `capacity`, realm `max_messages`, realm `word_budget`, `max_message_words`, `max_handles`, `max_waiters`, and `max_endpoints` are finite and audited. A full endpoint queue fails `Backpressure`; realm message/word/handle/waiter exhaustion fails `QuotaExceeded`/`HandleLimit`/`WaitLimit`; receive on empty fails `WouldBlock`; no failure mutates state. Message reservation uses a monotonic sequence; exhaustion fails `SequenceOverflow`. Slot generations fail `GenerationExhausted` instead of wrapping. |
| Wait/cancel | `wait(actor, handle, Send|Receive)` returns `.Ready` immediately without allocating if the queue/quota state is ready, otherwise `.Waiting { token }` for a generation-qualified passive token. Tokens reserve no queue, message, word, or payload state and never deliver messages. `wait_status` reports `.Ready`, `.Waiting`, `.Cancelled`, or stale errors; only the holder may inspect/cancel (`NotAuthorized` otherwise). `cancel_wait` transitions `Waiting -> Cancelled` only (queued messages and handles untouched); repeat cancel fails `AlreadyCancelled`; a reused waiter slot increments generation, making old tokens stale. Revoking a handle or closing its endpoint cancels affected waiting tokens. |
| Teardown/failure atomicity | `close_endpoint(actor, handle)` requires a live held `Manage` handle and a live endpoint. Success atomically drops that endpoint's queued messages, refunds message/word quota, revokes all live handles to the endpoint, cancels its waiting tokens, and frees the endpoint slot, returning exact counts in `CloseReport`. `fail_next_close_once(endpoint)` makes the next matching close fail `TeardownIncomplete` **before mutation** and consumes the fault, so an explicit retry observes identical pre-failure state then succeeds. All other failures are preflight-only and mutation-free. |
| Structural audit | `Realm.audit()` is read-only and checks config bounds, counters, endpoint/capacity shape, handle lineage/attenuation/liveness, message payload/sequence/endpoint accounting, wait authority, and quota invariants. A clean model reports `count == 0`; any finding is explicit, never a silent skip. |

### Failure ordering

`send` validates in this deterministic order: actor, payload size shape, handle/right/lineage/
endpoint, per-endpoint capacity (`Backpressure`), realm message quota, realm word quota,
sequence overflow, slot availability, slot generation. `receive` validates actor/handle/right/
endpoint before oldest-message selection. `grant` validates actor, parent `Manage` authority/
lineage, non-empty/subset rights, handle quota, slot/generation. `close_endpoint` validates
actor/handle authority/endpoint before consulting the one-shot teardown fault. Every helper
performs all checks before the first assignment.

## Scheduler and authority handoff

The trusted host/scheduler owns the following obligations; this component does not enforce
them outside its model boundary:

1. **Authenticated actor identity.** The caller supplies `TaskId`; the kernel/scheduler must
   derive it from trusted task state (not a client-provided number) and pass zero only for an
   absent/invalid caller. A real system must store handle tables/CNodes in kernel memory and
   mediate every creation, grant, revocation, send, receive, wait, cancel, and close. The
   `from_parts` constructors are documented model-probe only; production systems must not
   expose them to untrusted clients.
2. **Serialization and scheduling.** `Realm` is single-owner/non-concurrent. The scheduler
   must serialize operations (interrupt masking or a kernel IPC lock) and must not preempt
   inside one model operation. Fairness, priorities, deadlines, time slicing, wakeup
   ordering, and blocking are scheduler policy; this model provides no real blocking or time.
3. **Wait dispatch.** On `WaitOutcome.Waiting`, the scheduler may park the task with the
   token. On any queue/handle/endpoint change it re-evaluates `wait_status` using the
   authenticated task and token, and before dispatching it checks that the token is still
   `.Waiting`/`.Ready` and not `.Cancelled`; a real send/receive remains authoritative and
   may still return `Backpressure`, `QuotaExceeded`, `WouldBlock`, or a stale error. Cancel
   wins if serialized before dispatch; after dispatch it leaves the already-applied
   operation intact and reports `AlreadyCancelled`/stale. Wait is advisory and reserves
   nothing.
4. **Teardown coordination.** Before close, the scheduler decides policy for tasks blocked on
   the endpoint. `close_endpoint` revokes all handles and cancels all waits on success, so no
   subsequent operation can target it; the scheduler must stop dispatching tasks holding those
   handles and treat dropped messages as intentionally undelivered (the `CloseReport` gives
   accounting evidence). If teardown returns `TeardownIncomplete`, nothing changed: retry the
   same operation or keep the endpoint live, never assume partial cleanup.
5. **No hidden authority.** Creation grants the creator the root handle to its new endpoint
   only; there is no global root handle, ambient endpoint access, or name/path lookup.
   Authority to close or issue grants comes solely from a live held `Manage` handle (or
   explicit holder self-revocation). A future bootstrap service would receive explicit
   capabilities from a trusted root task, not from this model's caller identity.

## Trusted assumptions and limits

- Trusted: Blood value semantics/fixed arrays behave as written; `TaskId` is authentic;
  operations are serialized; callers do not use probe constructors or private representation;
  the kernel maps/protects this storage correctly; the scheduler eventually runs tasks and
  prevents starvation.
- Untrusted inputs are all payload words, actor/handle/token values, capacities, and config
  fields: all are bounds-checked before mutation. Payload tails must be zero so no hidden
  stack bytes enter the model.
- Handles are capabilities as **model records**, not cryptographically unguessable secrets.
  Slot generations defend against stale reuse and double-free-style confusion, not against a
  caller that can guess or forge raw IDs without kernel handle-table mediation.
- No claims about kernel/user isolation, memory protection, SMP/thread safety, interrupt
  safety, cache/TLB/DMA, timing channels, side channels, formal verification, real-time
  latency, throughput, or Ubuntu compatibility.
- No final ABI: struct names, array sizes, inline-word payloads, token fields, and error enum
  variants are experimental model choices, not byte layouts, syscall numbers, wire formats,
  or stable contracts. Any real interface must add schema/version negotiation and explicit
  compatibility tests per [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §0.

## Gaps (explicit)

- No kernel/syscall/process implementation, user/kernel mode transition, privilege checks,
  page mapping, DMA mediation, or scheduler; host-process model only.
- No real concurrency, preemption, atomic hardware instructions, lock-free queues, or
  multi-core memory ordering; interleavings are deterministic serialized operation orders.
- No synchronous call/reply protocol, vectors/scatter-gather, shared-memory/zero-copy rings,
  portals, handle transfer inside messages, in-transit handle ownership, peer-closed
  notification, priority/pulse semantics, timeouts/deadlines, or cancellation of an
  already-dispatched/in-flight operation.
- Wait readiness is advisory and send wait checks queue/message quota only (payload word
  quota is checked by the actual send). There is no fairness guarantee, wait queue ordering,
  or one-shot event/notification object.
- Teardown failure injection is deterministic pre-mutation refusal, not a crash-consistent
  durable journal or partial-cleanup recovery model; message/payload storage is inline
  bounded values, not memory pages owned by tasks.
- No persistence, durable audit log, tamper evidence, revocation generation epochs across
  reboot, authentication, secret brokering, or kernel-enforced unforgeable handle encoding.
- No I2/I5/G3/G6 conformance claim; the `components/sessions` model owns session-level
  delegation/revocation policy and is not wired into this lane.

## Files and verification

| Path | Role |
|---|---|
| [`ipc.blood`](ipc.blood) | No-heap core: bounded endpoints/handles/messages/waits and audit |
| [`ipc_tests.blood`](ipc_tests.blood) | Host-process negative, atomicity, generation-reuse and interleaving tests |
| [`demo.blood`](demo.blood) | Standalone no-`std` smoke path (`ipc.demo.main`) |
| [`package.blood`](package.blood) | Pure package `ipc`, `caps: []` |
| [`scripts/package.blood`](scripts/package.blood), [`scripts/static_check.blood`](scripts/static_check.blood) | Blood-native source-hygiene checker package (not a Blood compiler/type checker) |
| [`test.sh`](test.sh) | Blood-native static checks then compiler check/lint, VM tests, and standalone direct-x64 build/run |
| [`AGENTS.md`](AGENTS.md) | Lane ownership, invariants, handoff and check rules |
| [`evidence/static-check.txt`](evidence/static-check.txt) | Recorded output of the lightweight static checker |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Sanitized recorded output of the gated `test.sh` run |

Static source hygiene is a Blood-native source/tool package under `scripts/`
(`package.blood`, `static_check.blood`). `test.sh` stages and builds
`ipc_static_check.main` with the pinned compiler and runs it before the lane
checks; the retired Python checker is preserved under
`.bloodos/work/python-retired/component-static/` and the recorded
[`evidence/static-check.txt`](evidence/static-check.txt) remains historical
evidence from that retired checker.

Run the full lane check only through the serial heavy gate with the pinned toolchain read-only
and private scratch/cache under checkout `.bloodos/` (never external or `.bloodos/private`):

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./components/ipc/test.sh
# BLOODOS_IPC_STATIC_ONLY=1 ./components/ipc/test.sh runs only the static checker build/run phase.
```

`test.sh` stages lane sources in private `.bloodos/tmp` scratch with an empty scratch `.git`
boundary marker so the pinned compiler's cache-outside-checkout guard sees the private
`.bloodos/cache` pkg/cache directories outside its staged checkout; nothing is written to the
real repository's Git metadata. It then runs `blood check .`, `blood lint .`, `blood test
--engine vm .`, and the strict (`BLOOD_DEV_STRICT=1`) standalone direct-x64 demo build with
Clang absent from `PATH`, checking static linkage/no dynamic section/no writable load segment/
no libc strings and exit 0. The latest gated run is recorded in
[`evidence/test-run.txt`](evidence/test-run.txt) with host scratch paths sanitized.

Test coverage in [`ipc_tests.blood`](ipc_tests.blood) includes: FIFO ordering and copy
ownership across senders, send-only/receive-only attenuation and wrong-holder denial, empty
queue `WouldBlock`, full queue `Backpressure`, realm message/word quotas and oversized/
malformed payload atomicity, stale endpoint/handle/message/wait generation reuse, grant
escalation/rights checks, revocation cascade and unrelated-handle preservation, immediate
versus blocked wait readiness, cancel-before-send and receive-before-cancel interleavings,
wait revocation isolation, multi-endpoint quota sharing/wait wakeup, teardown accounting,
one-shot teardown failure atomicity and retry, authorization failures, and config/identity/
capacity/handle/waiter/endpoint limits with `audit().count == 0` after every scenario.

Scratch/build outputs must stay under checkout `.bloodos/` and be cleaned; no `__pycache__`,
compiled binaries, or generated artifacts belong in this lane except the recorded static-check
output. Native output still links libc per [`research/blood/REPORT.md`](../../research/blood/REPORT.md)
§4; do not claim an all-Blood runtime. No third-party code or license changes are introduced.
