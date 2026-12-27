# verification/ipc/ — independent verification tests for `components/ipc/`

**Status:** independent tests executed under the authorized serialized heavy-job
campaign; **7/7 VM tests passed** and sanitized evidence is recorded in
[`evidence/test-run.log`](evidence/test-run.log). A first-run harness defect (the
shell boundary scan matched forbidden words inside documentation comments) was
fixed to a comment/string-stripped scan; component sources were unchanged. Scope
remains host-process model evidence only, not kernel/syscall/wire ABI, scheduler,
booted-OS, or security-enforcement evidence.

This lane independently reviews the published `components/ipc/` bounded no-heap IPC
model against its public README/AGENTS invariants and the BloodOS contract
`architecture/INTERFACES.md` §0 (no hidden authority, structured failures, staleness/
generation checks, opaque handles, deterministic fault/evidence separation). Tests use
only the public API and are written separately from `components/ipc/ipc_tests.blood`.
The component sources are not modified or copied into this lane.

## Files

- `tests/independent_tests.blood` — namespace `ipc.verify`, seven deterministic tests:
  1. **Attenuated handles:** subset-only grants, empty/escalation/wrong-holder/right-
     missing/unauthorized-revoke failures without mutation, send-only leaf behavior,
     Manage-ancestor subtree revocation, and unrelated ancestor/root survival.
  2. **Stale and cross-endpoint reuse:** revoked descendant handle slot reused for a
     second endpoint invalidates the old ID; closing the first endpoint does not revoke
     the reused handle on the other endpoint; endpoint/handle slots reuse IDs with
     incremented generations; forged/out-of-range/zero-generation probes fail closed.
  3. **Bounded quotas:** per-endpoint queue Backpressure ordering, shared realm message/
     word quotas, zero-word empty payloads at an exhausted word budget, exact word
     refund on receive, malformed/oversized/hidden-tail payload atomicity, and FIFO
     preservation across endpoints.
  4. **Bounded tables:** endpoint/handle/waiter limits fail without consuming slots or
     advancing generations; immediate-ready waits bypass the waiter limit; cancelled
     waiter slot reuse and revoked handle slot reuse increment generations; freeing an
     endpoint allows ID reuse at the next generation.
  5. **Revoked blocked operations:** revoking a Manage parent cascades to a child with a
     blocked/ready receive wait, cancels that wait, leaves an unrelated sibling's blocked
     send wait and queued message intact, rejects revoked operations, and preserves
     exact teardown accounting.
  6. **Cancellation interleavings:** wait-before-send and send/receive-before-cancel make
     tokens Ready but still passive; cancellation never consumes/reserves queue capacity
     or messages; token slot reuse makes old tokens `StaleWait`; two simultaneous blocked
     tokens cancel independently.
  7. **Teardown-fault atomicity:** preflight failures do not consume an armed one-shot
     `TeardownIncomplete`; closing a different endpoint succeeds without consuming it;
     the matching close fails with identical counters/queue/wait state and retry yields
     exact drop/revoke/cancel accounting; a fault on a stale generation does not affect a
     reused endpoint slot.
- `test.sh` — gated-lane harness. It validates checkout-contained `.bloodos` scratch/
  toolchain overrides, runs shell-native metadata checks and hashes inputs, scans for
  forbidden heap/foreign/libc/asm/ffi use with awk after comment/string stripping, stages
  the actual component plus the independent test file in a private workspace, and runs
  `blood check`, `blood test --list`, and `blood test --engine vm`. Scratch and private
  cache are removed on exit.
- `evidence/README.md` — evidence index; `evidence/test-run.log` records the gated run.

**Python retirement (2026-12-27, complete):** active lane Python scripts/tests were removed so no
active lane command invokes Python. `test.sh` uses shell-native static checks instead of
the component Python `static_check.py`; delimiter-balance, unique-public-operation, and
test-wiring checks from that retired script are no longer invoked here (reduced coverage).
The three frozen historical vendor Python reference-model copies formerly under
`waitset-timed/vendor/` were removed on 2026-12-27 and preserved under
`.bloodos/work/python-retired/frozen/verification/ipc/waitset-timed/vendor/` and Git
history; historical `pins.json`/baseline fixture/traces retain pre-retirement hashes, and
`waitset-timed/scripts/static_preflight.sh` warns on those retired inputs while verifying
all remaining pinned files.

## Independent static review notes

Read-only inspection of `components/ipc/ipc.blood`, `ipc_tests.blood`, README, AGENTS,
and package/lint metadata found no logic defect in the requested areas under the
documented model assumptions. Authority checks precede mutation; failures are preflight-
only or consume only the fault slot; generation checks reject stale IDs before holder/
rights checks; revocation and teardown cancel only affected waits and preserve unrelated
queues; audit recomputes counts/shape/lineage/quota invariants.

One low-severity model observation (not a claimed gate failure and not asserted as a
pass/fail test): `Realm.fail_next_close_once` accepts an arbitrary `EndpointRef` and
stores it without validation. An armed locator that is stale or never matches a live
endpoint remains dormant in `fail_close_once` after unrelated or successful closes, and
`Realm.audit()` does not report it. It cannot trigger `TeardownIncomplete` for a different
generation/ID, cannot bypass handle authority, and is only reachable through the explicit
model fault-injection API; the stale-generation isolation behavior is exercised in test 7.

Also explicit from the component's own scope: `EndpointRef`/`HandleId`/`MessageId`/
`WaitToken.from_parts` are probe-only constructors, `TaskId` authenticity and operation
serialization belong to the trusted host/scheduler, and wait tokens are advisory. These
tests are deterministic serialized host-process model checks only — not kernel/syscall/
wire ABI, concurrency/preemption, scheduler, booted-OS, or security-enforcement evidence,
and not I2/I5/G3/G6 conformance.

## Running (only when the serialized heavy-job slot is explicitly authorized)

From the checkout root, inside an authorized serialized heavy-job scope obtained through
the coordination-owned mandatory gate (`coordination/scripts/heavy_job.py`):

```sh
./verification/ipc/test.sh > verification/ipc/evidence/test-run.log 2>&1
```

The lane script itself invokes no Python. The first gated run failed before compilation
on the boundary-scan comment false positive; after fixing that harness scan only, the
rerun passed 7/7 tests and recorded sanitized evidence under `evidence/test-run.log`.
