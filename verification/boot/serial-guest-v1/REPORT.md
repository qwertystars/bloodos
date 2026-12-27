# Independent static recheck — published serial-guest-v1 (0f5708c)

Date: 2026-12-27. Subject: `boot/serial-guest-v1/` as published at commit
`0f5708c` (`Publish audited serial-guest-v1 overlay and coordination`).
This package is independent of the overlay's own verifier scripts and is
reproducible from a clean public checkout at `0f5708c`.

**Status (historical): the retired Python verifier `verify.py` in this lane
recorded `STATIC RECHECK PASS: 126 checks; failures=0`; its evidence remains at
[`evidence/static-recheck.log`](evidence/static-recheck.log).**
The Python verifier was removed on 2026-12-27 under the Python retirement policy
(copy archived under `.bloodos/work/python-retired/verification-misc/`). No
build, Blood compiler, QEMU, heavy-job scope, network, Git write, or external
scratch was used by the historical recheck. The historical verifier's only write
was an optional contained scratch tree under checkout
`.bloodos/work/team-serial-evidence` for namespace negative fixtures, removed
before exit (and its newly created empty parents too).

## Scope distinction: original warm runtime vs this recheck

The original 2026-12-27 acceptance was **self-run warm-runtime evidence** from
the serial work: warm pinned Blood compiler/std-store under the fixed heavy-job
scope with QEMU 10.2.1 emulator and fixed synthetic/static controls. Its logs
are preserved in `evidence/original-warm-runtime/`; they are not re-executed by
this package.

This package independently **rechecks statically** the published artifacts,
source/fixture mirrors, preserved historical logs, loop/arm bytes, namespace
guard, and RPC/poll bounds. Only the lightweight namespace-substitution guard
is executed fresh here, against fresh scratch fixture trees (no compiler, no
QEMU).

| Item | Original warm-runtime evidence (preserved) | This package |
|---|---|---|
| A/B/C isolated builds | Fresh A/B builds refused only by preserved v3 namespace/pin (rc 1, `88 passed, 2 failed`); C strict `serial-guest-v1` acceptance `91 passed, 0 failed` (`build-*-rc.txt`, `acceptance-result.txt`) | Not rebuilt. Historical A/B/C artifact manifests are byte-identical to tracked pin/artifacts; source mirrors verified against pinned hashes. |
| COM1 readiness capture | Direct accepted-image capture: QEMU exit 85, exact 146-byte CRLF line, empty stdout/stderr; absent-UART `-serial none`: exit 85 (`com1-capture*`, `absent-uart*`) | Byte-exact 146-byte validator independently parses fields/keys and rejects CRLF/length/flag mutations. |
| Serial/QEMU controls | 21/21 ordered controls with exact zero/one-byte captures and fatal/accepted exits (`qemu-controls.log`) | Not re-run. Static validator checks all 21 lines against the independently derived exit/capture table; negative log mutation fixture rejected. |
| Mailbox arms | Both arms extracted from compiled payload (`mailbox-*-arm-disasm.txt`) | Independent instruction parser verifies store order, kinds, inflight values, fresh `0x2008000` prologue, return boundary, ABI agreement, and byte parity with historical extracts. |
| Exit semantics | Fatal exits 249/251/253/255, success 85, accepted fixtures 97, extra cap/timeout results (`qemu-controls.log`, `extra-results.txt`) | Independent 261-byte loop encoder/decoder, fatal immediate decode, `(value<<1)|1` mapping, and exact historical result-table match. |
| Version substitution | 8/8 namespace/pin/artifact substitution controls PASS (`cross-version-controls.log`) | Preserved pins/artifacts verified exact and disjoint; the delivered namespace guard is executed on fresh scratch trees: valid v3/serial accepted, 6 substitution/missing/symlink fixtures rejected. |
| RPC and poll limits | Emitter exact cap (`cap-exact` 97, `cap-over` 251), driver timeout loop simulations 100000 polls, production-step fixture results (`bounds-analysis.txt`, `extra-bounds-closure.txt`, `extra-results.txt`) | Independent source constants/ordering, 261-byte loop template, ABI formula, guest/emitter boundary helpers, and negative-fixture source checks. |
| Live 100000-poll slow/stuck UART timeout | **Unexecuted** in original evidence: fixed QEMU backends return immediate floating-bus or fast ready; timeout path was source/static and compiled driver-simulated | **Unexecuted** here; only source/bounds static checks. |
| Guest-side invalid-port fatal | **Unexecuted dynamically**: statically unreachable through fixed `Config.com1()` + driver offsets 0..7; emitter authority was dynamically controlled in original run | **Unexecuted** here; static instruction/source proof only. |
| Full gated reproduction (`reproduce.sh`) | Analogous frozen run evidence preserved; authoring task did not execute full script | **Unexecuted** here; static staging/parity checks only. |

## Independent checks performed (126 PASS / 0 FAIL)

1. **Public safety and preservation:** package has no symlinks or host/private
   markers; all 39 preserved historical files match `evidence/original-warm-runtime/SHA256SUMS`;
   a 32-entry public-safe historical source/fixture hash manifest matches tracked
   bytes exactly.
2. **Source and artifact parity:** tracked pin/artifacts (`acfaaee8...`,
   `193c2a4b...`, manifest/pin `54a5a3a2...`) match tracked files, overlay
   `provenance/overlay-files.sha256` (19 files) and `inputs.sha256` (47 files),
   PROVENANCE fields, published driver mirror (`43e226f4...`), negative-fixture
   mirrors, and historical A/B/C SHA256SUMS files. Preserved v3/v2/legacy-v1
   pins/artifacts stay byte-exact.
3. **Exact COM1 bytes:** tracked and historical captures are the exact 146-byte
   CRLF line (`BLOODOS_SERIAL v=1 ... err=0x00\r\n`); independent parser checks
   all 12 key=value fields in order. Historical direct/absent-UART results record
   QEMU exit 85 and empty stdout/stderr. Four in-memory malformed-capture
   negative fixtures are rejected.
4. **Both mailbox arms:** independent disassembly parser confirms Read arm
   stores `+8,+0x10,+0x18,+0x28(2),+0(1)` and Write arm stores
   `+8,+0x10,+0x18,+0x28(1),+0(2)` in order, each with the fresh `0x2008000`
   slice-header re-entry prologue and a return boundary. ABI fixture field
   offsets/kinds/inflight agree. Two arm-negative fixtures are rejected.
5. **Exit semantics:** protocol values `0x7c/0x7d/0x7e/0x7f` map independently
   to QEMU exits `249/251/253/255`; boot main returns 0 while publishing requests
   and 42 on completion (exit 85); accepted fixture return `0x30` maps to 97.
   The published image's 261-byte RPC loop matches an independently emitted
   encoder/branch model with one `EC`, one `EE`, and fatal immediates in
   `limit, unknown, port, guest` order; zero-return routes to `fatal_guest`.
   Historical 21-control and extra timeout/boundary result tables match exactly.
6. **Version substitution:** serial namespace pin/artifact hashes are disjoint
   from preserved v3/v2/legacy hashes; historical 8/8 guard log is exact; fresh
   scratch fixtures accepted valid v3 and valid `serial-guest-v1`, and rejected
   v3-pin-by-serial, serial-pin-by-v3, serial-out-boot-by-v3,
   v3-boot-by-serial, serial-pin-missing, and serial-pin-symlink.
7. **RPC and poll limits including negative fixtures:** independent source/ABI
   parse gives `DEFAULT_POLL_BUDGET=100000` (`MAX_POLL_BUDGET=1000000`), init 11
   fixed requests (9 writes, 2 SCR reads) + 100000 LSR polls = 100011, TX
   100000+1 = 100001 per byte, flush 100000, and global cap
   `100011 + 256*100001 + 100000 = 25800267`. Guest checks appear before both
   request-kind publications; emitter increments `rpc_count` before strict-ja
   against the cap; timeout tests use `>=` at the 100000th LSR read; loop is
   261 <= 272 bytes. `ack-guest`, `budget-guest`, and the 15-case synthetic
   negative fixture generator contain the expected static triggers; historical
   `synthetic_controls_ok 15`, build/emit/control results, bounds analysis, and
   extra-bounds closure match independently derived arithmetic. Negative
   boundary self-tests reject a 99999 poll budget, off-by-one cap, wrong init
   fixed count, and off-by-one emitter/guest decisions. The preserved initial
   failed extra-fixture compile attempt (`extra-attempt1-*`) remains separate
   from the passing rerun.

## Files

- Retired `verify.py` — independent stdlib-only static verifier (126 checks);
  removed from the tracked tree after Python retirement (copy archived under
  `.bloodos/work/python-retired/verification-misc/`).
- `evidence/original-warm-runtime/` — 39 byte-preserved historical logs/evidence
  files from the 2026-12-27 independent reproduction, plus `SHA256SUMS`.
  Selection is public-safe only; raw scope/preflight/build logs containing
  transient UID/session identifiers or scratch paths remain unmodified in the
  original private scratch and were not copied.
- `evidence/historical-source-hashes.txt` — public-safe derived mapping of 32
  frozen source/fixture hashes to tracked public paths (only entries matching
  tracked bytes included).
- `evidence/static-recheck.log` — captured output of this package's verifier.

## Reproduce from a clean public checkout

The original Python verifier is retired, so the 126-check static recheck is not
actively reproducible without re-authoring it in Blood. Preserved evidence can
be hash-checked natively from the evidence directory:

```sh
( cd verification/boot/serial-guest-v1/evidence/original-warm-runtime && \
  sha256sum -c SHA256SUMS )
```

The historical verifier accepted an optional `--scratch-dir PATH` inside checkout
`.bloodos/work/team-serial-evidence`; that option retired with the verifier.
Reduced coverage: the historical static log remains preserved but not re-executed.

## Non-claims and remaining limits

This is a static independent recheck of published bytes and preserved evidence,
not an independent rebuild or QEMU re-execution. Original acceptance was self-run
by the serial work (not independent review) with QEMU 10.2.1 emulator, warm
pinned toolchain, and fixed synthetic controls. No physical hardware UART,
baud/timing accuracy, IRQ/FIFO/DMA, booted OS, concurrency/preemption,
cold-toolchain rebuild, all-Blood, Ubuntu equivalence, or release claim follows.
The live 100000-poll slow/stuck UART timeout and dynamic guest invalid-port
injection remain unexecuted; full `reproduce.sh`/gated QEMU controls are not
re-run here. No new defect was found in the checked published scope; documented
limits in `boot/serial-guest-v1/README.md` and `evidence/SUMMARY.md` remain
unchanged.
