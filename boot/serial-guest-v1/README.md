# serial-guest-v1 standalone tracked serial guest overlay

Status: public-safe **standalone versioned overlay** carrying accepted warm-toolchain
QEMU-emulator serial-guest artifacts, verified hashes, isolated staging, strict namespace
checks and static acceptance evidence for namespace `serial-guest-v1`. It is distinct from
tracked v3 (`boot/out/v3`), preserved v2 (`boot/out/`) and preserved legacy-v1
(`boot/out/legacy-v1/`). This directory is **not auto-applied**: tracked `boot/test.sh`,
`boot/kernel/`, `boot/out/`, `boot/expected-sha256sums*`, docs, profiles and historical
evidence remain untouched. All edits in this integration are confined to
`boot/serial-guest-v1/`.

Scope is QEMU 10.2.1 emulator plus fixed synthetic/static controls using the warm pinned Blood
compiler/std-store. The 2026-12-27 acceptance run was self-run, **not** independent review; no
physical hardware UART, baud/timing, IRQ/FIFO/DMA, booted OS, concurrency/preemption or cold
toolchain-rebuild claim is made.

## Contents

| Path | Role |
|---|---|
| `README.md` | This guide: scope, layout, commands, limits and coordination follow-ups |
| `PROVENANCE.json` | Generated public provenance record binding inputs, artifacts, pin, driver and preserved versions |
| `expected-sha256sums.serial-guest-v1` | Accepted artifact pin; bytes identical to `artifacts/SHA256SUMS` |
| `artifacts/boot-image.elf`, `artifacts/kernel-payload.elf`, `artifacts/SHA256SUMS` | Exact accepted `serial-guest-v1` ELF32 boot image, ELF64 Blood payload and manifest |
| `overlay/` | 19-file source overlay applied only to an isolated staging copy (see below) |
| `fixtures/mailbox_abi.json` | Serial RPC mailbox ABI fixture retained from verified source inputs |
| `negative-fixtures/` | Fixed synthetic serial boundary/exhaustion ELF generator plus ack/budget guest fixture packages |
| `scripts/overlay_common.py` | Shared read-only integrity/scratch-containment helpers |
| `scripts/stage_isolated.py` | Lightweight isolated staging: copies tracked inputs, applies overlay, installs artifacts/pin at intended namespace paths, verifies hashes |
| `scripts/verify_overlay.py` | Lightweight strict static acceptance runner (no build/QEMU/heavy job) |
| `scripts/check_source.py` | Source/fixture/published-driver/overlay mirror and 261-byte template model checker |
| `scripts/verify_serial_v1_evidence.py` | Independent full 261-byte RPC loop, branch target, capture and Read/Write arm/driver/input-provenance verifier |
| `scripts/cross_version_controls.py` | Namespace/pin substitution negative controls against `check_serial_v1_artifact.py` |
| `scripts/extract_mailbox_arms.py` | Arm disassembly extractor used by reproduction |
| `scripts/run_controls.sh`, `scripts/reproduce.sh` | Full heavy-gated QEMU control/reproduction commands (deferred; see below) |
| `scripts/generate_manifests.py` | Owning generator for `provenance/*.sha256` and `PROVENANCE.json` |
| `provenance/overlay-files.sha256`, `provenance/inputs.sha256` | Generated overlay tree and checkout-relative input hash manifests |
| `evidence/SUMMARY.md` | Public-safe summary of frozen self-run acceptance and limits |
| `evidence/com1-capture.log` | Exact 146-byte CRLF COM1 capture from accepted image |
| `evidence/mailbox-read-arm-disasm.txt`, `evidence/mailbox-write-arm-disasm.txt` | Independently extracted Read/Write mailbox publication arm disassemblies (re-entry, store order, return) |

## Published driver and overlay source

`overlay/boot/kernel/serial.blood` is byte-identical to the tracked published driver
`components/serial/serial.blood` (SHA-256
`43e226f47fd87f74c4e9f3f9d2aee94ad187dc625dc0eea1b1617a22a7cfc503`; component model published
at `cec1ce7`, independent model verification at `8ab3163`). The guest runs the real published
`serial.Driver` logic through a bounded synchronous mailbox RPC loop; the host Blood emitter
owns the fixed exact-byte `in al,dx` / `out dx,al` operations, guards full 64-bit port values
inside COM1 `0x3f8..0x3ff` before I/O, and exits distinctly on port-window, unknown-request,
RPC-cap, or guest-fatal conditions. No guest-side port intrinsics, TestUart, FFI, C/assembly,
libc, dynamic linker or foreign code are added. `fixtures/mailbox_abi.json` retains its
source-draft `status: "source-only-unbuilt"` field from verified inputs; current artifacts are
warm-toolchain QEMU verified without becoming a hardware claim.

Overlay files are a complete set of changed/new files relative to the tracked baseline for the
isolated serial path: boot kernel serial mirror/guest/protocol and `main.blood` integration,
versioned `boot/test.sh` (`BLOODOS_BOOT_ARTIFACT_VERSION`, v3 default, `serial-guest-v1`
opt-in, namespace guard), emitter `port_emit.blood`/protocol/`main.blood`, hardening fixture
and static-verifier updates, qemu serial-readiness harness, namespace checker, and the three
affected boot docs. No private tree, scratch tree, or unreviewed patch is copied; all inputs
come from the tracked checkout plus the frozen verified publication.

## Hashes and preserved versions

Accepted artifacts (also in `artifacts/SHA256SUMS` and `expected-sha256sums.serial-guest-v1`,
file SHA-256 `54a5a3a2c1ef531d4c00c07b03077900e2b76d1989e3659d36fc0e3f8807e621`):

- `boot-image.elf` SHA-256
  `acfaaee8b30281ea501cdf2d66647884b34c10830749d8a61546b8ff0ab38f98`
- `kernel-payload.elf` SHA-256
  `193c2a4bb84fbf9a23878664846d8d88a004994fbede4973c237a315cb1ccd1d`

Preserved versions verified byte-exact by `scripts/overlay_common.py` and never modified here:

- v3 pin/manifest `321f39c9...`; artifacts `bd5be4d7...`, `67550f54...` at `boot/out/v3/`
- v2 pin/manifest `101e3b3b...`; artifacts `809ddf3f...`, `fa6144fd...` at `boot/out/`
- legacy-v1 manifest `256035da...`; artifacts `7d0b9297...`, `56c97a2e...` at `boot/out/legacy-v1/`

## Commands

Run from the checkout root. Scratch paths must stay inside checkout `.bloodos` (never the
private subtree, symlinks or external paths).

### Lightweight isolated staging (no build/QEMU)

```sh
python3 -B boot/serial-guest-v1/scripts/stage_isolated.py \
  --stage-dir .bloodos/tmp/serial-guest-v1-stage
```

Verifies overlay/input manifests, artifacts/pin, preserved versions and published-driver
mirrors; copies tracked `boot/`, `toolchain/`, `components/memory/`, `components/serial/` and
`verification/boot/v3/verify_static.py` into a fresh scratch stage; applies `overlay/`; installs
artifacts/pin at intended isolated paths `boot/out/serial-guest-v1/` and
`boot/expected-sha256sums.serial-guest-v1`; re-verifies the staged tree and preserved versions.
It fails closed on existing unmarked stage directories (`--replace` is explicit for marked
stages) and writes nothing outside the stage.

### Lightweight strict verification (no build/QEMU/heavy job)

```sh
python3 -B boot/serial-guest-v1/scripts/verify_overlay.py
```

Creates a fresh scratch stage under `.bloodos/tmp` (removed on success), then runs: manifest/
public-safety/symlink checks; artifact, pin, driver-mirror and preserved-version hash checks;
the source/template model checker; the independent artifact/evidence verifier (exact 146-byte
capture, full 261-byte RPC loop and branches, Read/Write arms, input provenance); static
fixture validation, offline early-map reference cases, emitted W^X/page-table/handoff check on
the published image, QEMU status wrapper regression and synthetic negative-control generation
in the staged tree; strict namespace guard for `serial-guest-v1` and preserved `v3`; all
cross-version substitution negatives; Python/bash syntax checks; and post-run proof that the
tracked checkout was unchanged.

### Full gated reproduction (deferred heavy path; not run by this authoring task)

```sh
boot/serial-guest-v1/scripts/reproduce.sh .bloodos/tmp/serial-guest-v1-repro
```

Self-gates through `coordination/scripts/heavy_job.py` with fresh preflight and runs a fresh
isolated reproduction using only the exact pinned warm compiler/std-store (fails closed if the
warm cache is missing; never cold-provisions). It stages fresh A/B/C copies, verifies A/B
builds against the preserved v3 namespace fail only on the expected v3 namespace/pin mismatch
and match each other and the published artifacts byte-for-byte, runs strict
`BLOODOS_BOOT_ARTIFACT_VERSION=serial-guest-v1` acceptance expecting `91 passed, 0 failed`,
captures the exact COM1 line, extracts both arms, runs all 21 boundary/exhaustion/fatal
controls and independent verifiers, and writes only to the scratch output directory. This
script was **not executed** in the authoring task (builds/QEMU/heavy jobs prohibited); its
syntax and static staging paths are checked, and the frozen 2026-12-27 publication records the
analogous gated run.

## Verification status

- Frozen self-run 2026-12-27 (warm toolchain, heavy gate, isolated stages): A/B builds
  byte-identical to published artifacts; C strict `serial-guest-v1` acceptance
  `91 passed, 0 failed`; 21/21 serial/QEMU controls; exact 146-byte capture; full loop/arm
  checks; preserved v3 pins/artifacts unchanged. Public-safe summary and evidence are in
  `evidence/`. This is self-run evidence, not independent review.
- Authoring-task lightweight check 2026-12-27: `scripts/verify_overlay.py` passed all static
  integrity, staging, namespace/cross-version, evidence and public-portability checks without
  builds/QEMU/heavy jobs; a copied clean minimal checkout under scratch passed the same
  lightweight verification without access to the frozen scratch publication. Full gated
  reproduction remains deferred.
- Preserved tracked v3/v2/legacy-v1 artifacts/pins, docs, profiles and historical evidence
  were not modified; only `boot/serial-guest-v1/` is added.

## Remaining limits and non-claims

- QEMU emulator + warm pinned toolchain + synthetic/static controls only; no hardware UART,
  physical timing/baud, IRQ/FIFO/DMA, baud accuracy, booted OS, concurrency/preemption, or
  general kernel/OS claim. No independent review of this overlay/artifacts yet.
- No cold provisioning/build from tarball+patch; reproduction requires the exact pinned warm
  cache and fails closed otherwise.
- Guest-side COM1 invalid-port fatal is statically verified as defense-in-depth and
  unreachable through fixed `Config.com1()`/validated driver offsets; no dynamic guest-side
  invalid-port injection exists.
- The 100000-poll slow/stuck UART timeout path is source/static bounded; a live slow-LSR
  timeout QEMU run was not executed. Exhaustion controls cover both guest `rpc_limit` and
  emitter global caps (worst-case math `100011 + 256*100001 + 100000 = 25800267`).
- `overlay/verification/boot/v3/verify_static.py` carries the frozen staged 7-segment/mailbox/
  RPC-loop update, but its default paths/pin still target `boot/out/v3` and it was not logged
  as a standalone serial-guest-v1 run in frozen evidence; authoritative full-loop checking is
  `scripts/verify_serial_v1_evidence.py`.
- `fixtures/mailbox_abi.json` `status` wording remains source-draft (`source-only-unbuilt`)
  for verified-input fidelity; artifacts are warm-toolchain QEMU verified, not hardware.
- `scripts/reproduce.sh` and `scripts/run_controls.sh` full QEMU paths were not run here; only
  syntax/static staging was verified. Overlay is not merged into tracked `boot/test.sh`,
  `boot/out/`, or docs; future merge needs boot-owner action and coordination registration.

## Required coordination follow-ups (not applied here; outside owned path)

- `coordination/manifest.json`: index `boot/serial-guest-v1/README.md`, `PROVENANCE.json`,
  `evidence/SUMMARY.md`, accepted artifacts/pin and verification scripts with roles.
- `coordination/status.json`: update boot/serial status entries to record the additive
  standalone `serial-guest-v1` overlay and self-run warm-QEMU guest readiness evidence
  (preserving v3/v2, non-independent-review/non-hardware labels); update
  `component_models.serial` verification/gap wording and reconcile any stale statement that
  serial verification is excluded/unrun, keeping `RC-COMP-SERIAL-01` open for
  hardware/independent/enforcement gaps.
- `coordination/root-causes.json`: attach overlay evidence pointers to `RC-COMP-SERIAL-01`
  and/or `RC-BOOT-V3-01` (or add a dedicated serial-guest-v1 root cause), leaving cold,
  hardware, guest-side invalid-port and independent-review gaps open.
- Boot-lane docs (`boot/README.md`, `boot/AGENTS.md`) owned by boot lane: add a pointer to
  this overlay while preserving frozen v3/v2/historical claims and pins.
- `coordination/evidence/orchestration/input-profiles.json`: no hand edit; regenerate only
  through its owning generator if a preserve path/suite changes. Adding this directory does
  not change existing `boot/out`, `boot/kernel` or `components/serial` tree hashes.
- Request independent review before making any independent-verification or release claim.

## Licenses and hygiene

Upstream Blood compiler/std are MIT (`toolchain/LICENSE.blood`); QEMU is an external GPLv2
test emulator only and is not redistributed; overlay sources are this repository's milestone
source. No private/scratch trees, host-local paths, usernames or unreviewed patches are copied
into this directory; `.bloodos/` scratch is never required at runtime for lightweight
verification.
