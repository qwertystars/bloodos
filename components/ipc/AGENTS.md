# ipc component agent rules

Read this and [`README.md`](README.md) before editing this lane.

## Scope and non-claims

- Own only `components/ipc/`. Do not edit `architecture/`, `coordination/`, `research/`,
  other `components/`, the root README/AGENTS, or the shared toolchain cache.
- No commits, system changes, package installs, delegation, compiler/heavy/live jobs without
  explicit authorization/serial slot. Source and lightweight static checks only until then.
- This is a **bounded no-heap mechanism model**, not kernel enforcement, syscall/wire ABI,
  scheduler, booted OS, security proof, or I2/I5/G3/G6 conformance. Do not add kernel
  architecture commitments, numeric performance claims, or frozen binary layouts here.
- Primary designs and project constraints are cited in `README.md`; keep the distinction
  between adopted mechanisms and omitted features explicit.

## Invariants to preserve

- **No heap/ambient dependencies in core and demo:** `ipc.blood` and `demo.blood` must stay free
  of `std`, `Vec`/`Box`/`String`, heap allocations, FFI/libc/assembly/syscalls, writable
  static state, and test syntax. Keep `package.blood` pure `caps: []`.
- **Fixed bounds:** `Realm` owns fixed arrays sized by `MAX_ENDPOINTS`/`MAX_HANDLES`/
  `MAX_MESSAGES`/`MAX_WAITERS`; `Config` validates every bound below those maxima. Never
  silently grow tables or weaken bounds checks.
- **Generation-safe reuse:** endpoint, handle, message, and waiter slots use generation
  numbers that increment on reuse; exhaustion fails `GenerationExhausted` rather than
  wrapping. Revoked handle records remain distinguishable until reuse; old handles/refs/tokens
  must fail closed. `from_parts` is probe-only and must stay documented as non-production.
- **Explicit ownership boundary:** messages are bounded inline payloads copied into the
  destination endpoint's FIFO queue on send; receive transfers message + quota atomically;
  teardown drops pending messages with accounting. Do not introduce shared pointers,
  zero-copy mutable views, handle transfer, or hidden ownership without updating docs/tests.
- **Authority:** creation returns only the creator's root all-rights handle. Grants require a
  live held `Manage` parent, nonempty subset rights, and a live holder; revocation cascades to
  all descendants and only holder/self or a `Manage` ancestor may revoke. Closing requires a
  live held `Manage` handle. Never add ambient owner/root bypass or path/name authority.
- **Quota/backpressure atomicity:** full endpoint queue is `Backpressure`; realm message and
  word quotas, handle/waiter/endpoint limits, payload shape/size, sequence overflow, and
  generation exhaustion all fail before any assignment. Every mutating failure leaves all
  counters, slots, queues, handles, and waits unchanged. `close_endpoint`'s injected
  `TeardownIncomplete` is pre-mutation and one-shot; retry succeeds.
- **Wait/cancel:** tokens are passive readiness hints and reserve nothing. Reject wrong
  holder; cancel only transitions the token state, never delivers/consumes messages; repeat
  cancel fails `AlreadyCancelled`; revocation/teardown cancels affected waits; reused waiter
  slots increment generation. Scheduler handoff obligations in `README.md` stay explicit.
- **Audit:** preserve `Realm.audit()` coverage and keep every test ending with a clean audit.
  Add negative/interleaving tests for any semantic change; never weaken tests to pass.

## Checks and scratch

- Static source-hygiene check is the Blood-native scripts package
  (`scripts/package.blood`, `scripts/static_check.blood`). `test.sh` stages and
  builds `ipc_static_check.main` with the pinned compiler and runs it before the
  lane checks; `BLOODOS_IPC_STATIC_ONLY=1 ./components/ipc/test.sh` runs only
  that phase. The former Python checker is preserved under
  `.bloodos/work/python-retired/component-static/`; keep the historical
  `evidence/static-check.txt` unchanged and do not hand-edit evidence.
- Full compiler checks run only through the serial heavy gate from checkout root:
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/ipc/test.sh`. Use the
  pinned read-only toolchain and private `.bloodos/{tmp,cache}` scratch via `test.sh`; it
  validates workspace containment, stages sources with a scratch-only `.git` boundary marker
  under `.bloodos/tmp`, never touches `.bloodos/private`, real Git metadata, or external
  paths, and cleans scratch on exit. It runs static checks, `blood check .`, `blood lint .`,
  `blood test --engine vm .`, and strict standalone direct-x64 build/run/binary checks. Stop
  at the first failure; record results sanitized of host scratch paths.
- Scratch/build outputs stay under checkout `.bloodos/` and are cleaned; leave no
  `__pycache__`, binaries, or generated files in the lane except recorded evidence.
- Lint allowances in `blood-lint.json` are scoped to `unwired_export` (library API exercised by
  tests/demo) and `large_copy_struct` (immutable config/snapshot/report values passed by value
  in the model). Do not widen allowances without a documented lane reason.
