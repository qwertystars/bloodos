# clock_samples — bounded conversion-to-scheduler adapter candidate

Status: **lean public-safe publication candidate shaped for
`verification/scheduler/clock-samples/`, ready for independent review and
publisher promotion; not promoted or committed.** It carries the exact
corrected self-contained Blood stage (8 payload files) with 8 native tests and
standalone demo, pinned dependency bindings, the single corrected warm-only
host run receipts, and the separately preserved earlier failed build receipts.
This publication lane ran no compiler, preflight/heavy scope, or Git write.

## What this is

A bounded, no-heap Blood adapter wrapping the frozen `timeconv.CounterConverter`
with the published fixed `scheduler.Scheduler`/`clock` deadline queue:

- requires scheduler `ns_per_tick == 1`;
- aligns scheduler `now_ns()`, `now()`, and converter `now_ns()` at `start_ns`;
- makes every `sample` an atomic transaction using converter/scheduler trial
  clones committed only after both conversion and tick succeed;
- refuses conversion/scheduler failures atomically, preserving residual,
  clock, tasks, and deadline order for deterministic retry;
- preserves wrap/resync, generation, stable deadline ties, and attached wake
  ordering.

This is a logical policy/adapter model only. It is not a hardware clocksource,
kernel clock/timer IRQ owner, scheduler enforcement, booted OS, security proof,
performance result, compatibility claim, or release evidence.

## Files

| Path | Role |
|---|---|
| `clock_samples.blood` | Bounded no-heap adapter source (byte-identical to `stage/clock_samples.blood`) |
| `clock_samples_tests.blood` | 8 native Blood regression tests, 97 assertions (byte-identical to stage) |
| `demo.blood` | Standalone no-heap demo (`clock_samples.demo.main`) using verified explicit `match a.deadline(due)` instead of derived Option equality |
| `package.blood`, `blood-lint.json` | Pure package `clock_samples`, `caps: []`, scoped lint allowances `large_copy_struct`/`unwired_export` only |
| `stage/` | Exact corrected self-contained stage: 8 payload files + `MANIFEST.sha256` + `stage.json`; dependencies `time_conversion.blood`, `clock.blood`, `scheduler.blood` are pinned beside the adapter |
| `evidence/warm-only/` | Sanitized real receipts from the single corrected warm-only host run (check/lint/test-list/VM/standalone demo) |
| `evidence/earlier-build-failure/` | Sanitized real receipts and patch/failed-demo from the earlier warm-only run that stopped at standalone build |
| `PROVENANCE.md` | Source/dependency/receipt pins, sanitization map, failure progression, public-safety boundary |
| `STATUS.md` | Candidate state, verification scope, open blockers/non-claims |
| `pins.json` | Machine-readable candidate/dependency/receipt hashes (raw and sanitized) |
| `MANIFEST.sha256` | Root candidate manifest covering all files except itself, including `stage/MANIFEST.sha256` |

No Python verifier, host model, vendor model, or script is bundled here; the
candidate is intentionally lean and Blood-source-first. Existing owner-lane
verification tools were reused read-only and are recorded in the publication
lane's verification evidence.

## Exact stage and dependency bindings

- Stage manifest `stage/MANIFEST.sha256`:
  `977a98e0d6f30835064da9cb3485ea184937271239894af3e9207dab74de36e7`
- Stage metadata `stage/stage.json`:
  `3bba5db8d67c20dd59cf03589942c1e2cb27eb34273432b4e5c16693a7090aeb`
- `time_conversion.blood` `3aa085890935d2bcc5cb7d51231847500696687a2133f3ba4c9332680af89459`
  (frozen team-time-conversion-fix portable package stage)
- `clock.blood` `ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85`
  and `scheduler.blood` `81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79`
  (published fixed `verification/scheduler/deadline-queue/inputs/fixed/` at
  commit `383c135acea09165d4d05d652aa663241a0fad809652a07dc3de9d8756e9457e`)
- Adapter source `clock_samples.blood`
  `8cb395000e537905a72f9ea9c6a889994e47a29ae207dd7980268011965b52b8`
- Tests `clock_samples_tests.blood`
  `7f7a3a04482baf95ff20b7484ad4972e9551dd03de1589b1d9b02b4aa04c6255`
- Demo `demo.blood`
  `e3c2bf8134371dd66d3115ce0be1c1a02a7b0850b2ec2c2b62a2249feebd0a08`
- Package `package.blood` `be30ea117192bb0adcfdf54fdc0da83cbe4a2b49a63d3c90b661131df46592fb`
- Lint config `blood-lint.json` `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`

## Carried warm-only evidence

- **Single corrected warm-only host run:** pinned Blood `0.0.23
  (#304e45c1, store vintage #ce5d0f30)`, `check` ok, `lint` exit 0 with the
  preserved single published `clock.MonotonicClock: advice
  lint[unmarked_copy]` (advice is non-blocking; no `affine`/`unmarked_copy`
  allowance added), exactly the 8 native identities, VM 8/8 passed, standalone
  direct-x64 build of `clock_samples.demo.main` succeeded, static ELF64 with
  no dynamic section/writable LOAD/foreign libc strings, demo exit 0, demo
  binary SHA-256 `6d722fb2253b5725ff5d924479d16a2e74337fd92ef467133341a7d1f686f4e1`.
  Scope line is preserved verbatim:
  `scope=warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim`.
- **Earlier failed run preserved separately:** it passed `check`, lint with
  the same actual published advice, exactly the 8 identities, and VM 8/8, then
  stopped at standalone build rc 1 with missing provider symbol
  `blood$std.Eq_for_Option_...` due to `demo.blood` comparing
  `a.deadline(due) == Option.None`. The corrected run used the verified
  explicit match `match a.deadline(due) { .None => {}, .Some(_) =>
  need(false)?, }`; the earlier failed demo and patch are preserved under
  `evidence/earlier-build-failure/`.
- Only **one corrected warm run** is recorded; no retry of that corrected
  run and no independent reproduction/rerun is claimed by this publication
  candidate. Receipts are sanitized copies of real logs; no host/checkout/user
  path, raw scratch path, numeric PID/run id, or raw scope/uid appears.

## Review / build commands (publisher context)

The candidate is shaped for destination `verification/scheduler/clock-samples/`
and is clean-copy path-relocatable. Compile and test **only from the staged
root** `verification/scheduler/clock-samples/stage/` (the root package files
are review copies; dependencies are staged beside the adapter):

```sh
cd verification/scheduler/clock-samples/stage
sha256sum -c MANIFEST.sha256

# Any authorized warm-only compiler slot must use the mandatory gate and
# pinned toolchain; stage-only commands:
blood --db <db-dir> check .
blood --db <db-dir> lint .
blood --db <db-dir> test --engine vm .
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
  BLOOD_DEV_STANDALONE=1 blood --db <db-dir> build --dev \
  clock_samples.demo.main -o <art-dir>/clock-samples-demo-x64
<art-dir>/clock-samples-demo-x64
```

Root manifest check from `verification/scheduler/clock-samples/`:
`sha256sum -c MANIFEST.sha256` (covers all files except itself, including
`stage/MANIFEST.sha256`). Do not edit pinned stage bytes without regenerating
manifest/pins and recording new provenance; this publication lane performed no
compiler or Git write.

## Open blockers / non-claims

See `STATUS.md` and `PROVENANCE.md`. Independent review/promotion remains a
publisher action (destination shape is `verification/scheduler/clock-samples/`);
the carried evidence is warm-only host-process model/VM/standalone-demo evidence
only, with no QEMU/guest/kernel/hardware/security/performance/compatibility/
release claim.
