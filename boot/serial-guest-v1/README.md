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

**Python tooling retired.** All 15 lane Python files (scripts, overlay helpers,
negative-fixture generator, and overlay verification copies) were removed under
the no-Python-files rule and preserved under
the task retirement archive. The shell entry points
(`overlay/boot/test.sh`, `scripts/reproduce.sh`, `scripts/run_controls.sh`) are
now fail-closed retirement stubs that invoke no interpreter or external helper.
Frozen pre-retirement artifacts, evidence, generated provenance manifests, and
`PROVENANCE.json` remain unchanged; a Blood replacement staging/verification/
reproduction path is pending.

## Contents

| Path | Role |
|---|---|
| `README.md` | This guide: scope, layout, commands, limits and coordination follow-ups |
| `PROVENANCE.json` | Generated public provenance record binding inputs, artifacts, pin, driver and preserved versions |
| `expected-sha256sums.serial-guest-v1` | Accepted artifact pin; bytes identical to `artifacts/SHA256SUMS` |
| `artifacts/boot-image.elf`, `artifacts/kernel-payload.elf`, `artifacts/SHA256SUMS` | Exact accepted `serial-guest-v1` ELF32 boot image, ELF64 Blood payload and manifest |
| `overlay/` | Source overlay applied only to an isolated staging copy; its Python verification copies were retired (see below) |
| `fixtures/mailbox_abi.json` | Serial RPC mailbox ABI fixture retained from verified source inputs |
| `negative-fixtures/` | Fixed synthetic serial boundary/exhaustion ELF generator source (retired Python copy removed) plus ack/budget guest fixture packages |
| `scripts/run_controls.sh`, `scripts/reproduce.sh` | Fail-closed retirement stubs for the removed heavy-gated QEMU control/reproduction paths |
| `provenance/overlay-files.sha256`, `provenance/inputs.sha256` | Frozen pre-retirement generated overlay tree and checkout-relative input hash manifests (generator retired) |
| `evidence/SUMMARY.md` | Public-safe summary of frozen self-run acceptance and limits |
| `evidence/com1-capture.log` | Exact 146-byte CRLF COM1 capture from accepted image |
| `evidence/mailbox-read-arm-disasm.txt`, `evidence/mailbox-write-arm-disasm.txt` | Independently extracted Read/Write mailbox publication arm disassemblies (re-entry, store order, return) |

Removed Python helpers (preserved under
the task retirement archive): overlay integrity/staging/
verification, source/evidence/cross-version/arm-extraction checks, manifest/
provenance generation, the negative-fixture generator, and the staged
`overlay/` verification/hardening/serial-readiness/namespace-checker copies.
Frozen manifests and `PROVENANCE.json` retain their pre-retirement references
until a Blood replacement generator exists.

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

Preserved versions (verified byte-exact by the retired overlay helper and never
modified here; no active lane command now checks them):

- v3 pin/manifest `321f39c9...`; artifacts `bd5be4d7...`, `67550f54...` at `boot/out/v3/`
- v2 pin/manifest `101e3b3b...`; artifacts `809ddf3f...`, `fa6144fd...` at `boot/out/`
- legacy-v1 manifest `256035da...`; artifacts `7d0b9297...`, `56c97a2e...` at `boot/out/legacy-v1/`

## Commands

Run from the checkout root. Scratch paths must stay inside checkout `.bloodos` (never the
private subtree, symlinks or external paths).

### Lightweight isolated staging (retired)

The former staging script was removed with the other lane Python tooling and
preserved under the task retirement archive. It historically
verified overlay/input manifests, artifacts/pin, preserved versions, and
published-driver mirrors; copied tracked `boot/`, `toolchain/`,
`components/memory/`, `components/serial/`, and the retired v3 static-verifier
copy into a fresh scratch stage; applied `overlay/`; installed artifacts/pin at
intended isolated paths `boot/out/serial-guest-v1/` and
`boot/expected-sha256sums.serial-guest-v1`; and re-verified the staged tree and
preserved versions. No active staging command remains; a Blood replacement is
pending.

### Lightweight strict verification (retired)

The former strict static verification runner and its Python helpers were removed
and preserved under the task retirement archive. They
historically created a fresh scratch stage under `.bloodos/tmp` and ran manifest/
public-safety/symlink checks; artifact, pin, driver-mirror, and preserved-version
hash checks; source/template model checks; independent artifact/evidence checks
(exact 146-byte capture, full 261-byte RPC loop and branches, Read/Write arms,
input provenance); static fixture validation, offline early-map reference cases,
emitted W^X/page-table/handoff checks, QEMU status regression, synthetic
negative-control generation, strict namespace guards, cross-version substitution
negatives, syntax checks, and post-run checkout-unchanged proof. No active lane
verification command remains; frozen evidence is historical only.

### Full gated reproduction (retired heavy path; not run by this authoring task)

```sh
./boot/serial-guest-v1/scripts/reproduce.sh
```

This command exits 2 with a retirement diagnostic and invokes no interpreter,
compiler, QEMU, or heavy gate. The former reproduction path self-gated through
the mandatory heavy-job gate and ran a fresh isolated reproduction using only the
exact pinned warm compiler/std-store (fails closed if the warm cache was missing;
never cold-provisions). It staged fresh A/B/C copies, verified A/B builds against
the preserved v3 namespace failed only on the expected v3 namespace/pin mismatch
and matched each other and the published artifacts byte-for-byte, ran strict
`BLOODOS_BOOT_ARTIFACT_VERSION=serial-guest-v1` acceptance expecting
`91 passed, 0 failed`, captured the exact COM1 line, extracted both arms, ran all
21 boundary/exhaustion/fatal controls and independent verifiers, and wrote only
to the scratch output directory. That historical script was **not executed** in
the authoring task and is preserved under
the task retirement archive; a Blood replacement reproduction
path is pending.

## Verification status

- Frozen self-run 2026-12-27 (warm toolchain, heavy gate, isolated stages): A/B builds
  byte-identical to published artifacts; C strict `serial-guest-v1` acceptance
  `91 passed, 0 failed`; 21/21 serial/QEMU controls; exact 146-byte capture; full loop/arm
  checks; preserved v3 pins/artifacts unchanged. Public-safe summary and evidence are in
  `evidence/`. This is self-run evidence, not independent review.
- Historical authoring-task lightweight check 2026-12-27 (verifier now retired): the removed
  `scripts/verify_overlay` Python runner had passed all static integrity, staging, namespace/
  cross-version, evidence and public-portability checks without builds/QEMU/heavy jobs; a
  copied clean minimal checkout under scratch passed the same lightweight verification without
  access to the frozen scratch publication. Full gated reproduction remains deferred; no
  active lane command reruns that check until a Blood replacement exists.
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
- The retired staged `overlay/` verification copy historically carried the frozen
  7-segment/mailbox/RPC-loop update, but its default paths/pin targeted `boot/out/v3` and it was
  not logged as a standalone serial-guest-v1 run in frozen evidence; the authoritative
  pre-retirement full-loop checker was the historical serial evidence verifier. Both Python
  files were removed and preserved under the task retirement archive.
- `fixtures/mailbox_abi.json` `status` wording remains source-draft (`source-only-unbuilt`)
  for verified-input fidelity; artifacts are warm-toolchain QEMU verified, not hardware.
- `scripts/reproduce.sh` and `scripts/run_controls.sh` are fail-closed retirement stubs; their
  historical full QEMU paths were not run here and only syntax/static staging was verified
  before retirement. Overlay is not merged into tracked `boot/test.sh`, `boot/out/`, or docs;
  future merge needs boot-owner action, coordination registration, and a Blood replacement
  verification path.

## Required coordination follow-ups (not applied here; outside owned path)

- `coordination/manifest.json`: index `boot/serial-guest-v1/README.md`, `PROVENANCE.json`,
  `evidence/SUMMARY.md`, accepted artifacts/pin, and the remaining Blood/evidence files (the
  retired Python verification scripts no longer exist as active files).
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
