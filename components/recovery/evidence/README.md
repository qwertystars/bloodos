# components/recovery/ evidence

`test-run.log` is captured from `./components/recovery/test.sh` using the preserved pinned
Blood v0.0.23 compiler (`blood --version` in the log) and a private `BLOOD_CACHE_DIR` under
`~/.cache/tmp/opencode/bloodos-recovery/cache`; the shared toolchain cache was not used as a
cache target. `independent-probe.log` and `d2-probe.log` record the unchanged verification-lane
conformance probes (`check_replay_ambiguous_conformance.blood` and
`explicit_recovery_conformance.blood`) run against this component in isolated private-scratch
packages, with source hashes and pinned compiler version. Verification artifacts were not
edited.

**Verified scope and non-claims:** these are deterministic host-process / BLOOD VM-engine
(and native host demo) results for a native Blood byte/model component. They establish the
record frame, golden bytes, malformed/corruption refusal, two-slot selection across simulated
torn writes, shared store classification and effective recovery decision, blocked
equal-sequence ambiguity, explicit recovery marker replay gating (including superseded
markers), full status-pair/sequence-ordering matrix behavior, replay/idempotency conflicts,
and generation/state pairing checks in the model. They do **not** establish durable storage
behavior, atomic sectors, `fsync`/write ordering, filesystem/journal integration, guest/QEMU
boot, real hardware power-cut recovery, tamper resistance, or G4 passage. See `../README.md`
and [`../../../architecture/GATES.md`](../../../architecture/GATES.md) for the open gates.

Reproduce:

```sh
./components/recovery/test.sh
```

The saved log was produced with commands recorded in `README.md` and includes `blood check`,
`blood test --engine vm .` (15/15 passed), and demo build/run (`demo_exit=0`). The independent
probe logs record `blood check` and passing runs for the unchanged D1 probe (`1/1`) and D2
probe (`4/4`) copied alongside the component sources into private scratch.
