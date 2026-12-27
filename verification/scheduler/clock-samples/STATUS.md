# STATUS — clock_samples publication candidate

Date: 2026-12-27. State: **lean public-safe candidate shaped for
`verification/scheduler/clock-samples/` with stage-only compile/test commands,
prepared for independent review/publisher promotion; exact corrected stage,
8 tests/97 assertions, standalone demo, pinned dependency bindings, sanitized
real corrected-run receipts, and separated earlier failed-build receipts
included.** Not promoted, committed, or pushed.

## Verified identities

- Stage manifest `977a98e0d6f30835064da9cb3485ea184937271239894af3e9207dab74de36e7`;
  stage.json `3bba5db8d67c20dd59cf03589942c1e2cb27eb34273432b4e5c16693a7090aeb`.
- Adapter `8cb395000e537905a72f9ea9c6a889994e47a29ae207dd7980268011965b52b8`;
  tests `7f7a3a04482baf95ff20b7484ad4972e9551dd03de1589b1d9b02b4aa04c6255`;
  demo `e3c2bf8134371dd66d3115ce0be1c1a02a7b0850b2ec2c2b62a2249feebd0a08`.
- Dependencies `time_conversion.blood` `3aa08589…f89459`, `clock.blood`
  `ea2a4678…1e85`, `scheduler.blood` `81b6c3ad…6c79`.
- Corrected run binary SHA-256
  `6d722fb2253b5725ff5d924479d16a2e74337fd92ef467133341a7d1f686f4e1`.

## Carried evidence scopes

- **Single corrected warm-only host run:** check ok; lint exit 0 with exact
  preserved `clock.MonotonicClock: advice lint[unmarked_copy]` advice; exact 8
  native identities; VM 8/8; standalone static ELF64 demo exit 0; scratch
  cleaned. Scope verbatim:
  `warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim`.
- **Earlier failed warm-only run:** same passing prefix, standalone build rc 1
  due missing `std.Eq_for_Option` provider symbol from derived Option equality
  in demo; preserved separately with failed demo and patch; not retried after
  correction.

## Verification and provenance notes

- Destination shape is `verification/scheduler/clock-samples/`; compile/test
  commands are stage-only from `verification/scheduler/clock-samples/stage/`
  (see `README.md`). Root `MANIFEST.sha256` covers all files except itself,
  including `stage/MANIFEST.sha256`.
- `pins.json` binds both raw source receipts and sanitized public receipts for
  the corrected run and earlier failed run. An earlier verification transcript
  failed because its loop compared the sanitized earlier `run.txt` hash
  (`9702f0…`) against the raw earlier `run.txt` (`14ec41…`); that was a checker
  comparison error, not a candidate or provenance inconsistency. The failed
  transcript is preserved externally unchanged and a separate clean
  verification record binds both raw and sanitized earlier receipts.

## Open blockers / caveats

1. **Independent review and publisher promotion are still required:** this is
   an ignored-lane candidate only; no tracked file, commit, or push was
   written, and destination shape `verification/scheduler/clock-samples/`
   awaits publisher promotion.
2. **No independent reproduction/rerun:** evidence is one corrected warm-only
   host run plus one earlier failed run; no fresh compiler/VM/QEMU/guest/kernel/
   hardware/security/performance/compatibility/release evidence.
3. **Metadata caveat:** `stage/stage.json` retains the exact tested-stage
   `scope` wording produced before the gated run ("warm-only gated handoff
   pending"); it is preserved byte-for-byte to keep the exact corrected stage
   manifest, while the carried run receipts and docs record the actual PASS
   scope.
4. **No bundled verifier:** by design this lean candidate has no Python tools
   or host models; independent recheck should reuse existing owner-lane
   verification tools against the candidate stage/receipts.
5. Test-body `Option` comparison assertions remain in
   `clock_samples_tests.blood` (19 lines) and passed VM 8/8; they are not on
   the standalone demo main reachability path, whose equality lines are
   primitive only and whose Option check uses explicit match.

## Non-claims

Logical adapter/model evidence only. Not a hardware clocksource, kernel clock/
timer IRQ/preemption owner, scheduler enforcement, booted OS, QEMU/guest,
security, compatibility, performance, or release claim.
