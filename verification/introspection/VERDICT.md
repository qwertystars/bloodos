# Verdict: `components/introspection/` R1–R4 fixes and F1–F3 regression recheck

**Scope owner:** `verification/introspection/` only. No edits were made outside this lane;
no Git writes, commits, host changes, package installs, or delegation were performed.
Historical verification artifacts ([`REPORT.md`](REPORT.md), [`test.sh`](test.sh),
[`tests/`](tests/), [`probes/`](probes/), [`evidence/`](evidence/),
[`RECHECK.md`](RECHECK.md), [`test_recheck.sh`](test_recheck.sh),
[`tests_recheck/`](tests_recheck/), [`probes_recheck/`](probes_recheck/),
[`evidence-recheck/`](evidence-recheck/)) were left byte-for-byte unchanged, verified in
[`evidence-r2/historical-preserved-unchanged.log`](evidence-r2/historical-preserved-unchanged.log).

**Verdict:** **R1, R2, R3, and R4 are fixed and independently confirmed** on the updated
component (`introspection.blood` SHA-256
`bacf206b02b8c4f3abb00eea1b9f5e95bd5a3741fdd9843656dd962f2b4a9246`, real
`components/sessions/sessions.blood` unchanged
`ba8aa75fd17d94fcfb22fd59e68717474d4f6e90aabce7bf41b4e3c6d9608db3`).
**F1–F3 regression behavior is preserved** for explicit-key service binding and uniform
non-disclosing denials/own authority state. Scope/trust caveat: reusing one explicit key
across two services intentionally shares identity for matching raw session id/generation/
epoch; uniqueness remains a host trust obligation.

## Execution

Run through the default coordination heavy-job gate only, after preflight. The
updated script runs only inside an already-verified heavy-job scope and no longer
invokes Python directly; historical manifest checking uses the shell-native
[`historical_preserved_check.sh`](historical_preserved_check.sh):

```sh
./verification/introspection/test_r2.sh
```

Preflight: `MemAvailable=12.04 GiB` (`>= 9.00 GiB` admission requirement; 5 GiB reserve
after 4 GiB job budget); preflight and run exited `0`. Output:
[`evidence-r2/preflight.txt`](evidence-r2/preflight.txt),
[`evidence-r2/heavy-run.txt`](evidence-r2/heavy-run.txt). Scratch workspace under
`~/.cache/tmp/opencode/bloodos-introspection-r2/` was removed by trap.

One verification-only assertion was corrected during the gated run: in R2, a headless
caller's `AllVisible` view after appending another session is still self-only (`running.len()
== 1`), not `2`; the final logs below are from the corrected run. No component files or
historical verification artifacts were changed.

## Actual results

| Check | Actual result | Log |
|---|---|---|
| R1–R4 / F1–F3 conformance suite check | `ok: check` | [`conformance-check.log`](evidence-r2/conformance-check.log) |
| Test inventory | 5 tests listed | [`conformance-list.log`](evidence-r2/conformance-list.log) |
| Conformance suite VM | **5/5 passed** | [`conformance-test-vm.log`](evidence-r2/conformance-test-vm.log) |
| Conformance suite native | **5/5 passed** | [`conformance-test-native.log`](evidence-r2/conformance-test-native.log) |
| Key-reuse observation suite check | `ok: check` | [`observation-check.log`](evidence-r2/observation-check.log) |
| Key-reuse observation VM / native | **1/1 VM / 1/1 native passed** | [`observation-test-vm.log`](evidence-r2/observation-test-vm.log), [`observation-test-native.log`](evidence-r2/observation-test-native.log) |
| Private `Caller` literal compile probe | rejected: `privacy_violation` | [`private_caller_construct_probe.log`](evidence-r2/private_caller_construct_probe.log) |
| Private `Caller` field-read compile probe | rejected: `sealed_field_read` | [`private_caller_field_probe.log`](evidence-r2/private_caller_field_probe.log) |
| Historical evidence preservation | all hashes `OK` | [`historical-preserved-unchanged.log`](evidence-r2/historical-preserved-unchanged.log) |

### R1 — default constructor fails closed (confirmed)

`tests_r2/r2_conformance_tests.blood` test
`R1 default unbound Service.new fails closed across caller-facing operations` passed on both
engines: `Service.new` is unbound (`identity = None`); `bind` returns `Unauthenticated` even
for live registered sessions; a `Caller` issued by a keyed service cannot query the unbound
service (same raw session id/generation/epoch collision) and `audit_records_for`,
`grant_for`, and `delegate_for` all fail `Unauthenticated`; the denied foreign query is
audited on the unbound service with `actor=None`.

### R2 — explicit distinct keys isolate histories (confirmed)

Test `R2 explicit distinct keys isolate identical and differing-policy histories` passed
VM/native: distinct explicit keys isolate services with identical config/manifest/session
history, across differing omitted `display_memory_units`/`memory_budget_units`/
`max_delegation_depth` config and manifest `max_sessions` policy; cross-service attempts are
`Unauthenticated` with `detail=0`, `capability=None`, and `actor=None` audit, while own-key
callers work and remain valid after append-only session creation. No config/manifest/history
hash is used as identity.

**Key-reuse trust scope (confirmed):**
[`tests_r2/observation_r2_tests.blood`](tests_r2/observation_r2_tests.blood) passed VM/native
and shows that reusing the same explicit key across two services intentionally shares
identity for matching raw session id/generation/epoch: A's human-bound caller was accepted on
B as B's headless session id 1 despite different config/manifest/kind, while a caller for a
raw session id absent from B was rejected `Unauthenticated`. Key uniqueness is a host trust
obligation and keys are ordinary model `u64` values, not authentication secrets.

### R3 — caller-scoped audit projections/validation (confirmed)

Test `R3 audit_records_for projects dense ids and sequences and validates callers` passed
VM/native: with interleaved agent/human/agent queries (host insertion sequences 1,2,3),
`audit_records_for(agent)` returned only the agent's records with dense `id` **and
`sequence` 1,2** (no cross-caller gap), the human's view had id/sequence 1, host
`audit_records()` retained global insertion sequences 1,2,3, scoped reads did not append or
mutate host sequences, and unbound/foreign/stale/stopped callers were rejected with
`Unauthenticated`/`SessionStale`/`SessionStopped`.

### R4 — degraded projection truthfulness (confirmed)

Test `R4 Summary degrades truthfully with diagnostic counts and stays projected` passed
VM/native: with manifest mismatch (2 Error diagnostics) plus a failed-display session (1
Error), Full returned 3 errors and Summary reported
`Completeness.Degraded { error_diagnostics: 3, critical_diagnostics: 0 }` while clearing
running/capabilities/diagnostics/redactions/evidence/docs and `next_cursor`, preserving
`total_items`/identity/timestamps and enforcing page bounds. The hidden-agent case reported
only the 2 visible policy errors (failed hidden session excluded), and a healthy service's
Summary stayed `Completeness.Complete`. Capability/docs Summary scopes cleared records while
retaining scoped `total_items`.

### F1–F3 regressions (confirmed)

- **F1:** explicit-key/differing-history cross-service callers rejected `Unauthenticated`
  (R2 test); Caller fields remain externally sealed (negative compile probes).
- **F2/F3:** `F1 F2 F3 regression: uniform non-disclosing denials preserve own authority
  state` passed VM/native: absent, hidden, plain, other-display, revoked, and recycled-display
  targets/capabilities all returned uniform `ScopeDenied`, `detail=0`, `capability=None`,
  `DocKey.ScopeDenied`; own revoked capability remained visible with
  `AuthorityState.Revoked`; foreign capability lists omitted foreign ids.

## Artifacts

- Tests: [`tests_r2/r2_conformance_tests.blood`](tests_r2/r2_conformance_tests.blood),
  [`tests_r2/observation_r2_tests.blood`](tests_r2/observation_r2_tests.blood)
- Harness: [`test_r2.sh`](test_r2.sh)
- Logs/hashes: [`evidence-r2/`](evidence-r2/) — including
  [`inputs.sha256`](evidence-r2/inputs.sha256),
  [`run-inputs.sha256`](evidence-r2/run-inputs.sha256),
  [`preflight.txt`](evidence-r2/preflight.txt),
  [`heavy-run.txt`](evidence-r2/heavy-run.txt), and all suite/probe logs linked above.

## Scope and non-claims

This is host Blood v0.0.23 VM/native verification of a user-space structured-query policy
model over `components/sessions/`; native output links host libc per
`research/blood/REPORT.md` §4. It is **not** OS enforcement, real authentication,
unforgeable handles, a secret broker, durable/tamper-evident audit, a booted guest result,
or I5/I2/G3/G6 conformance. The full I5 action/watch/explain/persistence surfaces remain
unimplemented as documented by the component lane.
