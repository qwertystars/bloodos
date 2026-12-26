# components/sessions — session ownership and bounded delegation model

Status: runnable native Blood **library prototype / policy model**. It is not an
enforcement mechanism, not a booted OS result, and it makes no kernel, syscall,
compositor, or architecture commitment.

Owned lane: `components/sessions/` only. No central coordination, research, root
README, or other component is modified by this lane.

Pinned basis:

- T3OS `v0.0.6`, commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f`:
  [`research/t3os/REPORT.md`](../../research/t3os/REPORT.md),
  [`research/t3os/CATALOG.md`](../../research/t3os/CATALOG.md),
  [`research/t3os/SOURCES.md`](../../research/t3os/SOURCES.md).
- Blood pre-alpha `v0.0.23` probes and compiler/runtime limits:
  [`research/blood/REPORT.md`](../../research/blood/REPORT.md) §§3–4.

## What is modeled

1. **Session ownership.** A `HeadlessAgent` session starts headless with no display.
   A `Human` session owns the main display (`:99` in the default config). A private
   display belongs to exactly one headless session. Ownership cannot be transferred
   by a capability; only the owner releases it (or the human session ending a
   headless session). Display numbers are reusable, but every allocation increments
   a `generation`, so stale handles/capabilities cannot reach a reused display.
2. **Least-privilege delegation and revocation.** Cross-session access requires a
   capability issued by the display owner, or a delegated capability issued from
   one the actor holds. Rights are an explicit four-flag set (`View`, `Input`,
   `Share`, `Delegate`). Delegation must attenuate rights, never outlive its
   parent expiry, stay within `max_delegation_depth` (root owner grant is depth 1),
   use a nonzero bounded TTL, and stay within a live-capability quota. Revoking a
   capability revokes its whole descendant subtree; closing a session revokes its
   held/issued capabilities and all capabilities targeting its display.
3. **Explicit failure state and atomic invalidation.** Operations return typed
   `Failure` variants. Every transition to `SessionState.Failed` — display-start
   failure (`.DisplayStartFailed`) or teardown failure (`.TeardownIncomplete`) —
   atomically revokes all held, issued, and display-targeted capabilities and their
   descendant subtrees before/with marking the session failed. Capability lineage
   authorization additionally enforces liveness of each holder and issuer along the
   chain (defense in depth). Teardown failure keeps the display explicitly `Held`
   with its memory accounted until a cleanup retry succeeds; display-start failure
   rolls back allocation and does not consume a display generation. `Realm.audit()`
   reports structural violations as a non-empty `Vec<Violation>`; no failure is
   hidden as a healthy/skip state.
4. **Bounded logical time with typed failures.** `Realm.tick` and `Realm.advance`
   fail with `Failure.ClockOverflow` before mutating the clock if the next logical
   time would exceed `u64::MAX`; `checked_expiry` fails with
   `Failure.ExpiryOverflow` before allocating or mutating a grant/delegation when
   `clock + ttl` would overflow. Expiry remains exact at `now >= expires_at`;
   failed arithmetic never wraps, resurrects an expired capability, or consumes a
   capability ID or record.
5. **Concurrency/interference semantics.** State is a deterministic logical-clock
   machine with interleaved operations across sessions. Display reuse, held
   displays, capability revocation/subtree invalidation, expiry, quota, fault
   injection, and a seeded randomized interleaving suite test interference. This
   models concurrency decisions; it does not make the `Realm` value thread-safe.

## Assumptions investigated against pinned T3OS evidence

| Pinned T3OS assumption or observation | Model response | Still absent in the model |
|---|---|---|
| `headless.main-display`: main `:99` viewer/opt-in shared screen; agent screens live separately. `headless.shell-hook`: shells start headless and explicit shared opt-in exists. | Headless starts with no display; human owns main; no implicit agent access to main or human access to private screens. Shared/exposure access is a `Share` right only via a capability. | No actual `DISPLAY`/`BASH_ENV` injection, X socket, compositor, or multi-harness environment contract. |
| `concurrency.space-daemon`: `:101–:140`, max 40 spaces, 6G per-slice cap but no global cap; space lives with connection; screen numbers reused after sweep; session key relies on agent env. | Private range is configurable (`max_displays`, default 40, `:101` start); finite global `memory_budget_units`; generation-qualified handles; teardown failure keeps a display held; revocation does not depend on an agent harness key. | No process sweeping, Xvnc, systemd slices, real connection death detection, or actual daemon lifecycle. |
| `security.sudo-root-sandbox-model`: agents share one uid with passwordless root, can read/change every file and other agents' work; machine is the sandbox. | No ambient agent authority; capabilities are holder-scoped; ownership is explicit and revocation immediate in the model. | No uid/namespace/LSM/cgroup enforcement, filesystem/network/secret isolation, or credential broker; the model's IDs are not unforgeable security tokens. |
| `security.tmp-socket-untrusted-input`: `/tmp` control socket uses owner/symlink checks but same-user processes can still connect; no `SO_PEERCRED` in the daemon. | Capability checks separate holder, issuer, display owner, and rights; wrong-holder/forged/stale/revoked uses fail explicitly. | No socket peer-credential authentication or capability handle secrecy; a real host would need broker-issued unforgeable handles and peer credentials. |
| `security.remote-access-vnc-tailscale`: one 8-character VNC password opens all screens; Tailscale sharing. | `Share` is an explicit per-display right that can be withheld, bounded, expired, and revoked. | No VNC/Tailscale/auth transport implementation or real remote identity. |
| `eval.doctor-readiness-and-notbuilt`: unbuilt capabilities can appear as SKIP. | Absent resource/capability conditions are typed failures; failed/held sessions and audit violations are explicit. | No runtime doctor integration or release/health gate. |

Blood assumption checked in `research/blood/REPORT.md` §§3–4: native object codegen
works in-process, but final native link needs Clang/LLD and native output links
libc; `--engine vm` tests need no Clang. This lane uses the cached v0.0.23 compiler
read-only and a separate scratch cache; the demo binary is a normal native
Blood/ELF program, not a freestanding or OS artifact.

## Interfaces

Source: [`sessions.blood`](sessions.blood) (package `sessions`, namespace `sessions`,
pure `caps: []`). Tests: [`sessions_tests.blood`](sessions_tests.blood). Smoke
entry: [`demo.blood`](demo.blood) (`sessions.demo.main`).

### Data and snapshots

| Type | Meaning |
|---|---|
| `Config` | Finite bounds/defaults: `max_sessions=64`, `max_displays=40`, `main_display=99`, `first_agent_display=101`, `display_memory_units=6`, `memory_budget_units=240`, `max_delegation_depth=2`, `max_capabilities=128`, `max_ttl_ticks=1000`. |
| `SessionKind` | `.HeadlessAgent` or `.Human`. |
| `Right` / `Rights` | `.View`, `.Input`, `.Share`, `.Delegate`; `Rights` has `none`, `view_only`, `control`, `all`, `is_empty`, `has`, `is_subset_of`. |
| `SessionId`, `CapId` | Opaque `u64` wrappers with `from_raw`/`raw` for model probes; **not** cryptographically unguessable tokens. |
| `Display` | `{ number, generation }` handle; `generation` changes on every allocation. |
| `Session`, `SessionState`, `SessionFailure` | Snapshot and explicit lifecycle: `.Live`, `.Failed { reason }`, `.Closed`; reasons `.DisplayStartFailed`, `.TeardownIncomplete`. |
| `DisplayStatus` | `.Free`, `.Owned { owner }`, `.Held { owner }`, `.Stale` (unknown number or generation mismatch). |
| `Capability` | Snapshot of `{ id, parent, issuer, holder, display, rights, depth, created_at, expires_at, revoked }`. |
| `Failure`, `Violation` | Explicit operation failures and structural audit findings; time failures include `ClockOverflow` and `ExpiryOverflow`. |

### Operations and queries

| Operation | Contract |
|---|---|
| `Realm.new(config)` | Validates config; creates main + private display records free. Fails `.InvalidConfig`. |
| `Realm.create_session(kind)` | Enforces `max_sessions`; human atomically takes main display or fails `.MainDisplayInUse`; headless starts `display: None`. |
| `Realm.open_display(session)` | Live headless session only; chooses first free private display in range; enforces `max_displays` and memory budget; injected start fault atomically revokes the session's held/issued grants and descendants, rolls back allocation, sets session `.Failed(.DisplayStartFailed)`, and fails `.DisplayStartFailed`. |
| `Realm.close_session(actor, target)` | Self (`actor == target`) or live human ending a headless agent; agents cannot end humans/siblings. Validates all targets/display indices first, then atomically revokes held/issued/display-targeted capabilities and descendants before changing state. Teardown failure leaves `.Failed(.TeardownIncomplete)` + `Held` display; retry releases it. |
| `Realm.grant(owner, target, display, rights, ttl_ticks)` | Display owner only; nonempty rights; `1..=max_ttl_ticks`; depth 1; live-capability quota; returns `CapId`. |
| `Realm.delegate(actor, parent, target, rights, ttl_ticks)` | Actor must hold a live `parent` with `Delegate` right; rights subset of parent; depth `parent.depth + 1 <= max_delegation_depth`; expiry clipped to `min(now + ttl, parent.expires_at)`; quota. |
| `Realm.revoke(actor, cap)` | Actor must be display owner, issuer, or holder; revokes target + all descendants; returns newly revoked count; fails `.AlreadyRevoked`/`.NotAuthorized`. |
| `Realm.check(actor, display, right)` | Succeeds for live owner or any live capability of `actor` for that exact display generation and right; otherwise reports matching dead-capability reason or `.AccessDenied`. |
| `Realm.use_capability(actor, cap, right)` | Explicit token validation: actor live + holder match + lineage live + right + current owned display generation; returns `Display`. |
| `Realm.tick() -> () fails { Failure }` / `advance(ticks) -> () fails { Failure }` | Advances the logical virtual clock; overflow fails `.ClockOverflow` without mutation; expiry is checked lazily against `expires_at`. |
| `Realm.fail_next_display_start(session)` / `fail_next_teardown(session)` | One-shot targeted fault injection for deterministic tests (no real waits/outages). |
| Queries | `now`, `config`, `session`, `session_state`, `display_of`, `display_status`, `memory_used`, `capability`, `capabilities_of`, `active_capabilities`, `active_sessions`, `active_displays`. |
| `Realm.audit()` | Structural invariant audit: unique ids, capacity bounds, memory accounting, session/display pairing, kind ownership, capability shape/lineage/attenuation/expiry/revocation/liveness, no live caps on held/stale displays. Empty is healthy. |

`open_display` charges `display_memory_units` for private displays only; the human
main display is not charged. `max_capabilities` counts capabilities that are both
unrevoked and unexpired at the current logical tick. Closing/failed sessions remain
as `.Closed`/`.Failed` records for explicit inspection; only `.Closed` sessions free
their active-session slot.

## Verification

Run from `components/sessions/` with the cached compiler read-only and a **separate**
scratch cache/db. Direct `blood` commands must source
`.bloodos/toolchains/bloodos-toolchain/env.sh` or set `BLOODOS_TOOLCHAIN`,
`BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`; keep `BLOODOS_WORKSPACE_ROOT` limited
to this checkout or an isolated checkout under `.bloodos/` (never private/symlink/
traversal/external overrides) (also set `chmod 700` on the scratch cache/db because Blood ignores
group/world-writable cache directories):

```sh
REPO="${BLOODOS_WORKSPACE_ROOT:-$(git rev-parse --show-toplevel)}"
TOOL="${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}"
SCR="$REPO/.bloodos/tmp/bloodos-sessions-work"
CACHE="$REPO/.bloodos/cache/bloodos-sessions-work"
mkdir -p "$SCR/cache" "$SCR/db" "$SCR/pkgcache" "$CACHE"
chmod 700 "$SCR" "$SCR/cache" "$SCR/db" "$SCR/pkgcache" "$CACHE"
export TMPDIR="$SCR" TMP="$SCR" TEMP="$SCR"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
export BLOOD="$TOOL/v0.0.23/blood"
export BLOODOS_TOOLCHAIN="$TOOL"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$SCR/pkgcache"

"$BLOOD" --db "$SCR/db" check .
"$BLOOD" --db "$SCR/db" lint .
"$BLOOD" --db "$SCR/db" test --engine native .
"$BLOOD" --db "$SCR/db" test --engine vm .
"$BLOOD" --db "$SCR/db" test --engine native -k randomized --seeds 0:64 .
"$BLOOD" --db "$SCR/db" build --dev sessions.demo.main -o "$SCR/sessions-demo"
"$SCR/sessions-demo"   # exits 0 after smoke scenario + audit
```

Observed in this lane (Blood `0.0.23`):

- `check .`: `ok: check`.
- `lint .`: `ok: 0 lint findings` (component-scoped allowances in
  [`blood-lint.json`](blood-lint.json) are documented in [`AGENTS.md`](AGENTS.md)).
- Native tests: `18 executed, 18 passed, 0 failed, 0 refused`; randomized property
  passes its 8 default seeds.
- VM tests: `18 executed, 18 passed`.
- Randomized seeds `0:64`: `pass cases=64`.
- Native demo build/run: exit `0`; ELF64 PIE dynamically linked against libc (the
  normal cached Blood native link path, not a freestanding artifact).

Negative tests are explicit in `sessions_tests.blood`: display limit, memory
budget, session limit, duplicate human main, display start/teardown faults, stale
handles, wrong holder, missing rights, rights escalation, depth overflow, TTL bounds,
clock/expiry overflow, capability quota, revocation/expiry, unauthorized monitor/close,
and missing entities. Regression tests adapted from the independent counterexamples
(`regression counterexample: failed display start revokes pre-existing caps and audits
clean`, `regression counterexample: descendant capability cannot survive failed issuer`)
plus deep-descendant start/teardown revocation tests assert atomic invalidation,
liveness enforcement, unrelated-grant preservation, and an empty `audit()`.
Concurrency/interference is covered by display reuse, held-display blocking,
sibling/human isolation, revocation cascade, and the seeded randomized interleaving
test with an independent liveness-aware `expected_allowed`/`expected_use` oracle.

The pre-fix independent report and evidence under
[`verification/sessions/`](../../verification/sessions/REPORT.md) remain unchanged as
historical independent evidence; this lane only changed `components/sessions/` and
re-ran the independent counterexample tests in scratch (2/2 pass now).

## I2 implications

Against [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §I2, the
model now exercises two previously weak points as **model semantics only**:

- **Failed/revoked lineage liveness:** I2 requires revocation to take effect for
  subsequent operations and across descendants/children/sessions. A failed transition
  no longer leaves live grants or usable descendants: all relevant grants and their
  subtrees are revoked atomically, and authorization walks each capability lineage
  checking holder/issuer liveness in addition to revocation, expiry, rights, and
  current display ownership. This closes the model invariant leak
  (`CapabilityDeadHolder`/`CapabilityDeadIssuer`) reported in the unchanged
  `verification/sessions/REPORT.md`.
- **Explicit, non-partial failure arithmetic:** I2 expects explicit mandatory failure
  outcomes rather than ambiguous traps. Clock and expiry overflow now produce typed
  `ClockOverflow`/`ExpiryOverflow` failures before mutation, so time cannot wrap or
  resurrect expired grants and failed operations leave session/display/capability
  state and ID counters unchanged. Names remain model variants, not a stable I2 ABI;
  authentication/unforgeable handles, OS-level enforcement, in-flight cancellation,
  durable audit records, session generation/schema staleness, and the remaining I2
  gaps listed below are still absent.

## Gaps (explicit)

- **Model, not enforcement.** No kernel, syscall ABI, compositor, uid/namespace/LSM,
  cgroup, socket peer credential (`SO_PEERCRED`), secret broker, or real X/VNC
  implementation. `SessionId`/`CapId` values and the `Realm` are ordinary Blood
  values; a hostile process in the same trust domain is outside this model.
- **No real concurrency/thread safety.** Interleavings are deterministic sequential
  transitions and randomized sequences, not live threads or preemption; a production
  supervisor would need synchronization and atomic transitions.
- **No environment/display distribution.** The model does not inject `DISPLAY`,
  strip inherited displays, patch shells/harnesses, allocate X servers, sweep
  processes, or control Chrome profiles. It models the ownership/capability policy
  those mechanisms would consult.
- **No real transport or remote identity.** `Share` is only a right in the model;
  there is no VNC/Tailscale/authenticated stream, network policy, or per-user
  credential vault.
- **No persistence/recovery or audit log.** Logical clock and one-shot faults replace
  real time/outages; there is no durable journal, replay after daemon restart,
  snapshot/rollback, or tamper-evident audit trail.
- **No kernel architecture commitment.** This component deliberately leaves boot,
  process model, IPC/ABI, scheduling, and isolation primitives to the architecture
  lane; it is a pure user-space policy prototype using the cached Blood pre-alpha
  compiler/runtime (native build still links Clang/libc as noted in
  `research/blood/REPORT.md` §4).
