# Independent verification of `components/sessions/`

Scope: read-only verification of [`components/sessions/`](../../components/sessions/README.md)
against architecture contract I2 in
[`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §I2 and the pinned
T3OS reference evidence in [`research/t3os/`](../../research/t3os/REPORT.md). The only
repository writes are under `verification/sessions/`. All builds and tests ran in a
private scratch copy under `~/.cache/tmp/opencode/` with an isolated cache/db, using
the cached Blood compiler read-only. No host system changes, commits, package
installs, or delegation were performed.

**Evidence boundary:** this is independent verification of a user-space **policy
model prototype**. Passing model tests do **not** establish kernel, compositor,
process, uid/LSM/cgroup, socket, secret, or remote-session enforcement, and do not
establish a booted/all-Blood OS result. The component itself makes this non-claim in
[`components/sessions/README.md`](../../components/sessions/README.md) §Gaps.

## Reproduction

```sh
./verification/sessions/run.sh
```

The script records input hashes and logs under [`evidence/`](evidence/). It copies
`components/sessions/` into a fresh private scratch directory, runs syntax/lint/
native/VM/randomized/demo checks, overlays the independent tests from [`tests/`](tests/),
runs expected-green tests and expected-red counterexample/boundary probes, verifies
that `components/sessions/` hashes did not change, and removes a scratch directory on exit.
Pinned inputs and cached compiler hash are in
[`evidence/inputs-sha256.log`](evidence/inputs-sha256.log); the unchanged check is
[`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log); the run summary is
[`evidence/summary.txt`](evidence/summary.txt).

### Observed results

| Check | Result | Evidence |
|---|---|---|
| Component `check .` | `ok: check` | [`baseline-check.log`](evidence/baseline-check.log) |
| Component `lint .` | `ok: 0 lint findings` | [`baseline-lint.log`](evidence/baseline-lint.log) |
| Component native tests | 12 executed, 12 passed | [`baseline-test-native.log`](evidence/baseline-test-native.log) |
| Component VM tests | 12 executed, 12 passed | [`baseline-test-vm.log`](evidence/baseline-test-vm.log) |
| Component randomized seeds `0:64` | 64/64 cases pass | [`baseline-random.log`](evidence/baseline-random.log) |
| Demo native build + run | build ok, process exit 0 | [`baseline-demo-build.log`](evidence/baseline-demo-build.log), [`baseline-demo-run.log`](evidence/baseline-demo-run.log) |
| Independent adversarial native suite | 10 executed, 10 passed | [`adversarial-test-native.log`](evidence/adversarial-test-native.log) |
| Independent adversarial VM suite | 10 executed, 10 passed | [`adversarial-test-vm.log`](evidence/adversarial-test-vm.log) |
| Independent randomized seeds `0:64` | 64/64 cases pass | [`adversarial-random.log`](evidence/adversarial-random.log) |
| Observed defect characterization | 1/1 passes (asserts current defective behavior) | [`observation-test.log`](evidence/observation-test.log) |
| Counterexample policy tests | **2/2 fail as expected** (2 audit violations; descendant usable) | [`counterexample-test.log`](evidence/counterexample-test.log) |
| Clock-overflow boundary probe | **expected trap** (`integer_overflow` in `Realm.advance`) | [`boundary-test.log`](evidence/boundary-test.log) |
| Component source unchanged | all seven tracked input hashes `OK` | [`inputs-unchanged.log`](evidence/inputs-unchanged.log) |

The component's own claimed checks reproduce exactly on this cached Blood v0.0.23
(`94a976ef...e3d654`): its 12 tests, 8 default randomized cases per property, VM
engine, and demo all behave as documented in
[`components/sessions/README.md`](../../components/sessions/README.md) §Verification.
The additional independent green suite covers 10 policy tests, including its own
seeded randomized interleaving with 64 cases. The component's own randomized oracle
is not reused: our oracle in
[`tests/adversarial_tests.blood`](tests/adversarial_tests.blood) separately checks
ancestor rights, revocation/expiry, holder/issuer liveness, root display-owner
matching, and display status.

## Independent adversarial coverage

All green tests are in [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood).
They call only the public `sessions` API, use the virtual logical clock and targeted
one-shot faults, assert `audit().len() == 0` after operations, and run on both native
and VM engines.

| Requested area | Independent test(s) | What is checked |
|---|---|---|
| Cross-owner authorization | `adversarial cross-owner authorization denies non-owners and protects ownership`, `adversarial human main-display teardown fault holds main until self retry` | Non-owner cannot grant on main/private displays; explicit grant gives access without transferring ownership or root-grant authority; delegation cannot grant; stranger cannot revoke; holder can revoke own cap; agents cannot close human/sibling; human can close agents and retry their failed teardown; agent cannot close failed human; human self-cleans main display. |
| Stale handles | `adversarial stale display handles and stale capabilities fail closed after reuse` | Free/reopen increments generation; old handle reports `Stale`, fails `check`/`grant`, closed session fails; old cap is `Revoked`; fresh generation works; stale handle after second free fails. |
| Quota/expiry | `adversarial capability quota counts only live records and expiry is exact`; `adversarial delegation clips TTL, enforces depth/attenuation, and expires descendants` | Exact `max_capabilities` boundary; TTL 0/>max rejected; expiry at exact tick; expired/revoked records free quota; root expiry clips descendants; depth 4 rejected; rights escalation/empty rights rejected; missing `Delegate` rejected; wrong holder rejected. |
| Cascade revocation | `adversarial revocation cascades subtree, keeps ancestors, and refuses repeats/strangers`; `adversarial deterministic interleaving keeps only authorized display access` | Middle revocation returns 2 and leaves root/other branch usable; leaf-first returns 1; revoking ancestor later returns only newly revoked count; unrelated actor `NotAuthorized`; repeat `AlreadyRevoked`; both `check` and `use` denied after revocation. |
| Teardown failure | `adversarial teardown fault holds display/memory, revokes caps, and requires retry`; `adversarial human main-display teardown fault holds main until self retry` | One or repeated injected teardown faults leave explicit `Failed(.TeardownIncomplete)`/`Held`, keep memory and active display accounted, block reuse/session slot, revoke held/issued/display-targeted caps; authorized human retry releases; generation increments only on later reuse; stale old handle fails. |
| Interleavings | `adversarial deterministic interleaving keeps only authorized display access`; `adversarial randomized interleavings match independent oracle and stay audited (seed)` | Mixed grant/delegate/revoke/tick/close/reuse and teardown-fault sequence; 220-step seeded random operations with independent check/use oracle and `audit()` after every step; cleanup returns counts to zero. |
| Audit invariants | Every green test plus `adversarial display start fault rolls back without consuming a display generation` | Audit empty after normal sequences, expired/revoked records, failed display start without pre-existing caps, held/retry, closed/reused displays; failed-start rollback does not consume display generation; failed session keeps its session slot until closed. |
| Counterexamples | [`tests/counterexample_tests.blood`](tests/counterexample_tests.blood), [`tests/observation_tests.blood`](tests/observation_tests.blood) | See defect 1 below. |

## Defect 1 — failed display start leaves pre-existing capabilities active and usable

Severity/scope: **model state/audit invariant defect in the public API**. This is not
an OS enforcement defect because the component is not an enforcement mechanism, but
it falsifies the component's own failed-state rollback and structural audit contract.

Reachable sequence (asserted in
[`tests/observation_tests.blood`](tests/observation_tests.blood)):

1. Create a `Human`, agents `a` and `b`.
2. `grant(human, a, main, {view, delegate}, ttl)` then
   `delegate(a, root, b, view, ttl)` — both live capabilities.
3. `fail_next_display_start(a)`, then `open_display(a)` returns
   `Err(DisplayStartFailed)` and `a` becomes
   `Failed { reason: DisplayStartFailed }`.
4. Observed: `audit()` is non-empty with exactly **2 violations**,
   `active_capabilities() == 2`, `use_capability(b, child, View)` **succeeds**
   (`Ok(main)`), and `check(b, main, View)` succeeds. `use_capability(a, root, View)`
   fails only because `require_live_session(a)` rejects the failed actor.
5. Explicitly closing `a` repairs state: audit becomes 0 and both caps become
   `Revoked`.

Root cause pointers:

- [`sessions.blood` `Realm.open_display`](../../components/sessions/sessions.blood)
  lines 537–540 set `Failed(DisplayStartFailed)` and return without calling
  `revoke_session_capabilities`; compare `Realm.close_session` which revokes first
  before changing state/failing teardown (lines 555–617 and helper lines 1281–1309).
- [`sessions.blood` `Realm.audit`](../../components/sessions/sessions.blood) lines
  1041–1057 require every unrevoked capability holder and issuer to be `Live`;
  these checks yield `Violation.CapabilityDeadHolder` and
  `Violation.CapabilityDeadIssuer` in step 4.
- [`sessions.blood` `validate_cap_lineage` / `authorize_cap`](../../components/sessions/sessions.blood)
  lines 1228–1260 validate record revocation/expiry and display ownership but not
  session liveness of the actor/issuer/ancestor holder, so the descendant capability
  remains usable by live `b` after issuer `a` is `Failed`.

Expected policy from the component's own audit contract and I2 liveness/revocation
semantics: on resource-start failure the failed session must not retain or issue
usable capabilities; either revoke its held/issued/display-targeted capabilities
before marking `Failed` (mirroring `close_session`) or deny lineage authorization
through non-live sessions, and add regression tests. The failing policy tests are
[`tests/counterexample_tests.blood`](tests/counterexample_tests.blood); the first
fails with `2 != 0` at the audit assertion and the second fails because the
descendant use/check is still allowed. Evidence:
[`evidence/counterexample-test.log`](evidence/counterexample-test.log),
[`evidence/observation-test.log`](evidence/observation-test.log).

This defect is **not** repaired in this verification lane because only
`verification/sessions/` is owned.

## Limit 2 — logical clock overflow traps rather than returning a typed failure

`Realm.advance` ([`sessions.blood`](../../components/sessions/sessions.blood) lines
348–350) and `Realm.tick` (lines 343–345) have no overflow guard or failure return,
even though `checked_expiry` guards `clock + ttl` overflow. With `advance(std.u64.MAX)`
then `advance(1)`, the native engine traps `integer_overflow` in `Realm.advance`
instead of wrapping/resurrecting expiry (it does not silently wrap in this build) or
failing explicitly. This is an extreme-input model limit, not a normal-time policy
counterexample. Probe:
[`tests/boundary_clock_tests.blood`](tests/boundary_clock_tests.blood), log
[`evidence/boundary-test.log`](evidence/boundary-test.log).

## Comparison to architecture I2

Reference: [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §I2
(lines 91–160), plus gates G3/G6 in
[`architecture/GATES.md`](../../architecture/GATES.md) (contract conformance only;
this lane does not pass any release gate).

### Implemented and independently exercised as a model

- Display-scoped rights (`View`, `Input`, `Share`, `Delegate`), non-empty rights,
  subset attenuation, holder-scoped `use_capability`, owner-only root grant, and
  delegation lineage with TTL clipping/parent expiry, depth bound, and live quota.
- Revocation authorization by owner/issuer/holder, descendant cascade, repeat
  rejection, and next-operation denial (`check`, `use_capability`) in sequential
  transitions.
- Session display ownership, main vs private display separation, generation-qualified
  handle discrimination, explicit failure states with held resource accounting, and
  structural `audit()` invariants on reachable *green* paths.
- Typed failures rather than silent no-ops for tested invalid operations; default
  deny for non-owners without a capability; human can stop/close headless agents;
  agents cannot stop humans/siblings or access without explicit capability.

### Gaps against I2 (explicit, not claimed as passed)

| I2 requirement | Model state / gap |
|---|---|
| `Principal` with kind human/agent/service/domain/system and authentication evidence | Only `SessionKind.Human` / `HeadlessAgent`; no service/domain/system principal or authentication/identity evidence; model operations take caller-supplied `SessionId` and trust it. |
| Opaque **unforgeable** capability handle; authority not reconstructible from ID | `CapId`/`SessionId` expose `from_raw`/`raw` ([`sessions.blood`](../../components/sessions/sessions.blood) lines 113–139); documented as not unforgeable tokens. No crypto/broker/peer credential; forged guessable IDs are outside this model's security boundary. |
| Capability status and resource scope/operations | Rights are four display flags only; no filesystem/network/secret/portal/service operation scope or general resource budget. |
| `SessionSpec`, environment profile, untrusted-input labels, supervisor policy | Absent. No `DISPLAY`/BASH_ENV/environment injection or portal handles; no untrusted-content taint/labels. |
| Session lifecycle `starting/running/suspended/stopping/stopped/failed` | Only `Live/Failed/Closed`; no suspend/stop modes, kill, attach/detach, or human↔agent handoff (and no audit cursor). |
| Session generation + schema version; stale session detection | Only display `(number,generation)`. No session generation/state-schema identity or `SESSION_STALE` after update/migration. |
| `authenticate`, `inspect_session`, `request_consent`, `PolicyDecision.ask`, `read_audit` | Absent. No UI/consent flow, no `allow/deny/ask`, no audit query/cursor/paging. |
| Revocation cancels/limits in-flight operations | Sequential transitions only; no in-flight/concurrent operations, threads, preemption, or cancellation. Revocation is immediate for subsequent sequential calls. |
| Revocation descendants/forks/children/sessions | Cascades descendants and session close revokes held/issued/display-targeted caps; no process/child/fork concept. Failed-start leak above violates liveness. |
| Secret broker; no secrets in env/argv/unlabeled files | Absent entirely; no secret resource or broker. |
| Untrusted input never grants capability; agent global stop/revoke/audit | No untrusted labels/content; human can close human-supervised agent sessions and revoke caps; no OS-global stop/audit. |
| AuditRecord append-only with actor/lineage/outcome/time/evidence and tamper detection | `Realm.audit()` is a structural invariant checker returning `Vec<Violation>`, not a security audit log. No records, lineage/evidence IDs, timestamps, tamper-evidence, or log persistence. |
| Mandatory failure codes | Internal `Failure` enum has analogous display/session/right failures (`AccessDenied`, `NotAuthorized`, `RightMissing`, `Revoked`, `Expired`, `CapabilityLimit`, `SessionClosed`, etc.) but no `UNAUTHENTICATED`, `OUT_OF_SCOPE`, `CONSENT_REQUIRED`, or session-generation `SESSION_STALE`; names are model variants, not a stable ABI or negotiated contract. |
| Human and agent share same operations/UI backend parity | Same API functions are callable with any live session id, but human has main-display ownership and supervisor close over agents; no UI backend or parity test, and caller identity is assumed rather than authenticated. |
| Red-team against malicious repo/comment/web/plugin/agent-memory inputs; no root | No such inputs, content pipeline, filesystem/network/secret access, or root/sudo concept; this cannot falsify I2's prompt-injection/root falsifiers. |

## Comparison to pinned T3OS reference

References: [`research/t3os/REPORT.md`](../../research/t3os/REPORT.md) §1/§3/§5,
[`research/t3os/CATALOG.md`](../../research/t3os/CATALOG.md) records
`headless.main-display`, `concurrency.space-daemon`, `headless.shell-hook`,
`security.sudo-root-sandbox-model`, `security.tmp-socket-untrusted-input`,
`security.remote-access-vnc-tailscale`, and `eval.doctor-readiness-and-notbuilt`.

| T3OS reference finding | Model response | Still absent in model |
|---|---|---|
| Main `:99` viewer screen vs on-demand per-agent `:101–:140` Xvnc spaces, 40-space cap, number reuse after sweep, session key from agent env. | Default main `:99` owned by human; headless starts with no display; private range starts `:101`, max 40; generation increments on every allocation so reused numbers reject stale handles/caps; no harness-key dependency for authority. | No Xvnc/Openbox/panel/X socket/VNC viewer, no actual `:101–:140` servers, no MCP/connection lifecycle, no process sweep, no `DISPLAY`/`BASH_ENV`/SessionStart hook, no real session-id env. |
| Per-slice 6G cap with no global cap (`40 * 6G` possible) and daemon connection lifecycle. | Abstract `display_memory_units=6` with global `memory_budget_units=240` (40×6) and per-display accounting, checked on open/held/retry. | Units are not bytes/6 GiB, no cgroup/systemd slice, no real process memory/CPU/disk caps, no daemon/process lifecycle, no teardown of actual processes or Chrome profiles. |
| Shared uid/root via NOPASSWD sudo; agents can read/change everything; machine is sandbox; no per-agent secrets isolation. | Authority is explicit holder-scoped capabilities with rights/expiry/revocation; no ambient root concept; default deny for non-owner cross-display access. | No uid/namespace/LSM/cgroup/filesystem/network/secret isolation; no broker/unforgeable handles; IDs forgeable and caller-supplied; model cannot contain a hostile process. |
| `/tmp` control socket owner/symlink checks but no socket peer credentials; same-user trust. | Capability checks separate display owner/issuer/holder/wrong actor and fail closed; explicit grants not inherited by ownership. | No socket, path, symlink, peer-credential (`SO_PEERCRED`), or real identity check; no process enforcement. |
| One shared 8-char VNC password opens all screens; Tailscale/LAN plaintext sharing; no per-screen auth. | `Share` is an explicit per-display right withheld/attenuated/expired/revoked (model only); no implicit sharing. | No VNC/Tailscale/T3 remote transport, authentication, TLS, key rotation/expiry, session recording, or network policy. |
| Doctor hides unbuilt capabilities as `SKIP`; failures can look healthy; open defects in computer-use/installer/update. | Resource/state failures are typed; teardown faults keep explicit `Failed(.TeardownIncomplete)` + `Held` display/memory until retry; startup faults roll back; `audit()` exposes structural violations. | No doctor/health integration; no startup-failure rollback of pre-existing caps (defect 1 above); no actual GUI tool/computer-use action verification; no update/install/recovery/rollback, persistence, or hardware/filesystem/network compat. |
| T3OS is scripts over Ubuntu, not an independent OS; its performance claims lack published eval artifacts. | This lane independently reproduces only policy-model behavior on cached Blood; no performance/OS equivalence claim. | No kernel, syscalls, driver, boot, init, compositor, toolchain self-host, Android/Linux compat, or all-Blood artifact. |

## Model-versus-enforcement limits

- **Not enforcement.** `components/sessions/` is a pure user-space Blood policy model
  (`package.blood` `caps: []`). It makes no kernel, syscall ABI, compositor, X11/
  Wayland, uid/namespace/LSM, cgroup, filesystem, network, secret-broker, or
  socket-peer-credential enforcement commitment. `SessionId`/`CapId` are ordinary
  values; a hostile process in the same trust domain is outside the model.
- **Not booted/all-Blood evidence.** Tests/demo run on the cached Blood v0.0.23
  toolchain; native build/test uses the cached Clang/LLD extraction on `PATH` and
  native output links host libc (as recorded in
  [`research/blood/REPORT.md`](../../research/blood/REPORT.md) §4). No booted guest,
  kernel privilege separation, or self-host closure is demonstrated here.
- **No real concurrency.** `Realm` transitions are sequential deterministic
  operations and seeded sequences; there are no live threads, preemption, races, or
  atomic transitions. The randomized test is an interleaving oracle over sequential
  steps, not thread-safety proof.
- **No real time/durability.** Virtual logical clock, one-shot `fail_next_*` faults,
  and lazy expiry replace wall time/outages; no persistence, crash recovery, journal,
  reboot, or tamper-evident audit log.
- **Audit is structural only.** `audit()` cannot be negative-tested by injecting
  corrupted state because all `Realm` fields are private and no corruption hook
  exists; its positive checks are exercised throughout green tests, and reachable
  violation is demonstrated in defect 1.
- **Scope of compared T3OS evidence.** Research files are pinned reference research
  (including independent mocked/namespace checks), not a base for claiming BloodOS
  implements equivalent behavior. This verification does not run upstream T3OS,
  live Xvnc/Claude/Codex/Tailscale/network/hardware, or any booted OS.

## Evidence index

- Reproduction script: [`run.sh`](run.sh)
- Independent green tests: [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood)
- Defect counterexamples: [`tests/counterexample_tests.blood`](tests/counterexample_tests.blood)
- Defect characterization: [`tests/observation_tests.blood`](tests/observation_tests.blood)
- Clock boundary probe: [`tests/boundary_clock_tests.blood`](tests/boundary_clock_tests.blood)
- Logs: [`evidence/summary.txt`](evidence/summary.txt),
  [`evidence/inputs-sha256.log`](evidence/inputs-sha256.log),
  [`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log),
  baseline/adversarial/observation/counterexample/boundary logs in
  [`evidence/`](evidence/).
