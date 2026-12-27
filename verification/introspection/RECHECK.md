# Recheck: `components/introspection/` after F1–F3 fixes (static review + gated run)

**Scope owner:** `verification/introspection/` only. This recheck began as a lightweight
static review of the updated component and then ran the prepared harness once under the
coordination heavy-job gate. No component, architecture, coordination, sessions, or host
files were edited; no commits or delegation were performed; no Git writes occurred.

**Gated execution result:** the coordination heavy-job gate preflight reported
`MemAvailable=12.04 GiB` (`>= 9.00 GiB` admission requirement, 5 GiB reserve after the 4 GiB
job budget), and the gated run of `./verification/introspection/test_recheck.sh` exited `0`.
The historical Python `privacy_redaction_check.py` helper was later replaced by the
shell-native [`historical_preserved_check.sh`](historical_preserved_check.sh) for the
same frozen-manifest check. Actual results:
`recheck_conformance_tests.blood` passed **6/6 VM and 6/6 native**; the observation suite
passed **4/4 VM and 4/4 native**; all four expected-fail recheck probes failed with one
assertion each (`default_identical_history` and `default_omitted_config_key` and
`summary_degraded_projection` `assertion_failed`; `audit_sequence_leak` `3 != 2`), confirming
R1–R4; the historical-artifact hash check passed. Logs are under
[`evidence-recheck/`](evidence-recheck/) (see [`heavy-run.txt`](evidence-recheck/heavy-run.txt)).
No verification-test adjustments were needed for the prepared sources.

**Preservation:** the historical verification artifacts from the first pass
([`REPORT.md`](REPORT.md), [`test.sh`](test.sh), [`tests/`](tests/),
[`probes/`](probes/), [`evidence/`](evidence/)) were left byte-for-byte unchanged. Hashes
captured before and checked after adding this recheck are in
[`evidence-recheck/historical-preserved.sha256`](evidence-recheck/historical-preserved.sha256)
and [`evidence-recheck/historical-preserved-unchanged.log`](evidence-recheck/historical-preserved-unchanged.log).

**Inputs statically inspected:** updated `components/introspection/introspection.blood`
SHA-256 `65e8268fe132474413b61f2ceb8686e8e4dae01af83c2b90601e130db0604ffe`,
`introspection_tests.blood` `ac68146372fc2f44cf9ba41eb76da8c3ee56d119d96dee39df8c3864445c7957`,
`demo.blood` `303928...`, real `components/sessions/sessions.blood` unchanged
`ba8aa75f...`; full input hashes in
[`evidence-recheck/static-review-inputs.sha256`](evidence-recheck/static-review-inputs.sha256).
Component-recorded evidence at inspection time is
[`components/introspection/evidence/test-run.txt`](../../components/introspection/evidence/test-run.txt)
(18/18 tests, demo) and
[`components/introspection/evidence/conformance-probes.txt`](../../components/introspection/evidence/conformance-probes.txt)
(original F1–F3 probes pass). Those are the component lane's recorded runs; the independent
recheck execution below used the separately prepared verification tests/probes.

## Static review of the F1–F3 fixes (status updated after gated run)

| Area | Static observation | Recheck status |
|---|---|---|
| **F1 explicit binding** | `Caller` now carries private `service_key`, `catalog_len`, `catalog_hash`, `session`, `bound_generation`, `bound_epoch` (`introspection.blood:514–523`). `Service.bind` stamps the issuing service key and catalog prefix hash (`878–903`); `caller_belongs_to_service` checks key, prefix hash, session generation/epoch (`1273–1292`). `Service.new_with_key` accepts an explicit host key (`567–584`). Cross-service query rejection maps to `Unauthenticated` and audits `actor=None` (`evaluate`/`Service.query`). | **Confirmed in gated run for explicit-key and differing-history services (green F1 test passed VM/native); residual default-constructor gaps R1/R2 confirmed open.** |
| **F2 capability metadata** | `fill_capability_scope` (`2408–2460`) `.Capability(cid)` now calls the same `denied_error` for absent and unauthorized ids (helper at `1145–1147`), yielding `ScopeDenied`, `detail=0`, `capability=None`, `DocKey.ScopeDenied`. Own capability records still expose `AuthorityState`. | **Confirmed fixed in gated run (green F2/F3 test passed VM/native).** |
| **F3 hidden-display oracle** | `authorize_target` returns a single `AuthDecision.Denied` variant (`1320–1381`); revoked/expired/stale/Input-only capability reasons are collapsed to uniform `denied_error` (`evaluate` target denial). Display reuse and plain/display targets now share denial metadata; own authority state remains visible via capability records and `SessionStale/Stopped/Failed`. | **Confirmed fixed in gated run (uniform denials passed VM/native, including display reuse).** |
| **Generation epoch/reuse** | `advance_generation` records used generation ids and treats already-used ids as a no-op, increments `generation_epoch` (`811–821`). Callers/sessions carry epoch; open/grant/delegate reject stale participants; `grant_for`/`delegate_for` validate caller/target. | **Confirmed in gated run (green generation test passed VM/native).** |
| **Pagination/epoch/shared-list audit** | Session/display pages build diagnostics/evidence from `paged_vis`; capability/docs pages use policy-wide/no-target diagnostics; `scoped_epoch` derives from visible sessions/state rather than `revision`; shared-list audit uses `first_authorizing_cap`; `AuditRecord` has per-actor `id` and global `sequence`. | **Confirmed in gated run (green projection/audit/epoch tests passed VM/native); residual audit sequence leakage R3 and projection caveat R4 confirmed open.** |

## Findings (static review; R1–R4 confirmed by gated run)

### R1 — Default `Service.new` identical-history services remain mutually accepted

**Where:** `Service.new` derives `service_key` deterministically from config + manifest
generation (`introspection.blood:547–565`, `default_service_key` at `986–996`);
`catalog_prefix_hash` mixes key/len/id/generation/epoch/kind (`998–1022`).

**Finding:** two services constructed with `Service.new(same config, same manifest)` and
identical session-catalog creation history produce the same `service_key` and catalog prefix
hash. A `Caller` bound in A is accepted in B even if their session state/display differs.
This is explicitly documented in the updated README/AGENTS as a residual requiring
`Service.new_with_key` for strict multi-instance isolation, and the component's own F1 test
checks only explicit keys for identical histories. It is recorded as a documented residual
rather than a regression, but a host using the default constructor still silently shares
identity.

**Prepared checks:** observation test
`observation recheck R1` in
[`tests_recheck/observation_recheck_tests.blood`](tests_recheck/observation_recheck_tests.blood)
(passes current behavior) and expected-fail probe
[`probes_recheck/default_identical_history_conformance.blood`](probes_recheck/default_identical_history_conformance.blood)
(intended strict isolation; expected to fail).

### R2 — Default key collisions extend beyond “identical config/manifest” histories

**Where:** `default_service_key` (`986–996`) mixes only `manifest.generation` plus
`config.main_display`, `first_agent_display`, `max_sessions`, `max_displays`,
`max_ttl_ticks`, `max_capabilities`. It omits config `display_memory_units`,
`memory_budget_units`, and `max_delegation_depth`, and ignores manifest policy fields
(`main_display`, `first_agent_display`, `max_sessions`, `max_displays`). `catalog_prefix_hash`
(`998–1022`) also omits session state, displays, memory, sensitive markers, config, and
manifest fields.

**Finding (stronger than the documented caveat):** two default services with **different**
config/manifest policy in those omitted fields but identical catalog creation history still
share `service_key` and prefix hash, and accept each other's callers. The README caveat says
the collision applies to “identical config/manifest and identical session catalog histories”;
that condition is incomplete. Static evidence is in
[`evidence-recheck/static-review.txt`](evidence-recheck/static-review.txt) item 1–2.

**Prepared checks:** observation test `observation recheck R2` and expected-fail probe
[`probes_recheck/default_omitted_config_key_conformance.blood`](probes_recheck/default_omitted_config_key_conformance.blood)
(differs in `display_memory_units`, `memory_budget_units`, `max_delegation_depth`, and
manifest `max_sessions` while keeping hashed fields and catalog history equal).

### R3 — `audit_records_for` still leaks cross-caller activity via global `sequence`

**Where:** `Service.audit_records_for` validates the caller and filters by
`actor == Some(caller.session)` (`introspection.blood:860–873`), and per-actor `id` is
dense (`next_actor_audit_id` at `1301–1309`). However each returned `AuditRecord` also
contains `sequence` set to global `s.audit.len() + 1` on every query (`915`, `942`; field at
`465`). Other actors' queries, hidden-target queries, and unauthenticated attempts advance
that global sequence; a caller's own records therefore have sequence gaps that disclose
other callers' activity count/ordering.

**Additional audit notes:** `audit_records_for` reads are not audited (documented);
`audit_records()` remains trusted-host unfiltered (documented); denied capability-selector
queries lose the requested capability id in the audit record because denial gives
`target=None`, `capability=None` (privacy/audit tradeoff). These do not invalidate the
per-actor `id` scoping fix, which is separately tested green.

**Prepared checks:** observation test `observation recheck R3` and expected-fail probe
[`probes_recheck/audit_sequence_leak_conformance.blood`](probes_recheck/audit_sequence_leak_conformance.blood)
(expects no cross-caller gap in the caller-scoped `sequence` view).

### R4 — `Depth.Summary` hides error diagnostics while reporting `Completeness.Complete`

**Where:** `apply_depth` clears `running`, `capabilities`, `diagnostics`, `redactions`,
`evidence`, `docs`, and `next_cursor` for `Depth.Summary`, but leaves `completeness` unchanged
(`introspection.blood:2032–2044`). Authorization and page validation occur before projection,
so Summary inherits F2/F3 non-disclosure and page checks.

**Finding:** with a manifest mismatch and/or failed/stale sessions, Full returns error/critical
diagnostics, while Summary returns `diagnostics=[]`, `running=[]`, `completeness=Complete`,
and no aggregate diagnostic severity/count indicator (only `total_items` of the scope). The
updated README documents that callers needing stale/failed detail must use Full, so this is a
projection truthfulness tradeoff rather than an unannounced behavior; however against I5's
“stale/unavailable never displayed as healthy” invariant, Summary can look healthy while
Full reports errors. It may be acceptable if consumers are required to use Full for health,
but that contract should be explicit/encoded (e.g. a degraded marker or conservative
completeness).

**Prepared checks:** observation test `observation recheck R4` and expected-fail probe
[`probes_recheck/summary_degraded_projection_conformance.blood`](probes_recheck/summary_degraded_projection_conformance.blood)
(expects Summary not to report `Complete` when Full has error diagnostics).

## Executed targeted checks and results

Executed once under the heavy-job gate after `preflight` reported OK. The
current script is run only inside an already-verified heavy-job scope and no
longer invokes Python directly:

```sh
./verification/introspection/test_recheck.sh
```

| Check | Actual result | Log |
|---|---|---|
| Recheck green suite check | `ok: check` | [`recheck-check.log`](evidence-recheck/recheck-check.log) |
| Recheck green suite VM | 6 executed, 6 passed, 0 failed | [`recheck-test-vm.log`](evidence-recheck/recheck-test-vm.log) |
| Recheck green suite native | 6 executed, 6 passed, 0 failed | [`recheck-test-native.log`](evidence-recheck/recheck-test-native.log) |
| Observation suite check | `ok: check` | [`observation-recheck-check.log`](evidence-recheck/observation-recheck-check.log) |
| Observation suite VM | 4 executed, 4 passed, 0 failed | [`observation-recheck-vm.log`](evidence-recheck/observation-recheck-vm.log) |
| Observation suite native | 4 executed, 4 passed, 0 failed | [`observation-recheck-native.log`](evidence-recheck/observation-recheck-native.log) |
| Probe R1 default identical-history | failed as expected: 1 assertion (accepted cross-service caller) | [`default_identical_history_conformance-test.log`](evidence-recheck/default_identical_history_conformance-test.log) |
| Probe R2 omitted config/manifest key collision | failed as expected: 1 assertion (accepted cross-service caller) | [`default_omitted_config_key_conformance-test.log`](evidence-recheck/default_omitted_config_key_conformance-test.log) |
| Probe R3 audit sequence leak | failed as expected: 1 assertion (`3 != 2`) | [`audit_sequence_leak_conformance-test.log`](evidence-recheck/audit_sequence_leak_conformance-test.log) |
| Probe R4 Summary degraded projection | failed as expected: 1 assertion (Complete despite error diagnostics) | [`summary_degraded_projection_conformance-test.log`](evidence-recheck/summary_degraded_projection_conformance-test.log) |
| Historical evidence preservation | all historical files OK | [`historical-preserved-unchanged.log`](evidence-recheck/historical-preserved-unchanged.log) |

**F1–F3 result mapping:** the gated green suite's F1 test confirmed cross-service rejection
for differing-history default services, explicit-key isolation for identical-history
services, own-service append stability, and `actor=None` audit on foreign rejection. The
green F2/F3 test confirmed uniform `ScopeDenied/detail=0/capability=None` denials for absent,
hidden, revoked, and display-reused targets/capabilities while preserving own
`AuthorityState.Revoked` visibility. R1/R2 remain default-constructor identity gaps; R3 is
the caller-scoped audit global-sequence leak; R4 is the Summary completeness/projection
truthfulness gap.

Files executed under `verification/introspection/` (historical files untouched):

- [`tests_recheck/recheck_conformance_tests.blood`](tests_recheck/recheck_conformance_tests.blood)
- [`tests_recheck/observation_recheck_tests.blood`](tests_recheck/observation_recheck_tests.blood)
- [`probes_recheck/`](probes_recheck/) (four expected-fail probes)
- [`test_recheck.sh`](test_recheck.sh)
- `evidence-recheck/` logs and hashes

No verification-test adjustments were required after execution. The recheck scratch
directory under `~/.cache/tmp/opencode/bloodos-introspection-recheck/` was removed by the
harness trap; logs remain under `verification/introspection/evidence-recheck/`.

## Scope and non-claims

The component remains a host user-space structured-query policy model over the real
`components/sessions/` model. The gated run confirms the tested F1 explicit-key path and
F2/F3 uniform-denial fixes on Blood VM and native engines, but does not establish OS
enforcement, authentication, unforgeable handles, durable/tamper-evident audit,
I5/I2/G3/G6 conformance, or any booted guest result. R1–R4 remain open as recorded above.
