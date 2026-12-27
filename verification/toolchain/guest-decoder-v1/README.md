# Verification — guest decoder v1 (`toolchain/guest-decoder-v1`)

Status: historical independent host-side static recheck PASS (57/57 checks,
failures=0) from a clean public `git archive HEAD` export with no compiler,
Blood VM execution, QEMU, heavy scope, Git write, external scratch, delegation,
or waits. Generated evidence is in
[`evidence/independent-verify.log`](evidence/independent-verify.log) and
[`evidence/independent-verify.json`](evidence/independent-verify.json).

**Python retirement note (2026-12-27):** `verify.py`,
`scripts/independent_decoder.py`, and `scripts/make_fixtures.py` were removed
from the tracked tree (copies archived under
`.bloodos/work/python-retired/verification-misc/`). The 83-fixture set,
`fixtures/manifest.json`, and historical evidence are preserved; the independent
checker and fixture generator are no longer runnable (reduced coverage). The
package's own Python scanner at `evaluation/bloodos_eval/x86_code_purity.py` is
outside this lane and was not modified here.

## Scope and independence

This package is separate from `toolchain/guest-decoder-v1/` and does not import
or run the package's verifier scripts as authority. It:

- independently computes package pins from the clean export (overlay files,
  overlay/sha sums, patch series and combined patch, 82 frozen fixture files,
  baseline/support/historical/published pins, version separation);
- reproduces the six overlay files independently with `patch` from clean
  baseline sources for both the `00`–`03` series and the combined patch, and
  independently regenerates the combined diff;
- audits `x86.blood` tables/guard/opcode-map text and test declarations,
  including the startup-tail correction (`scan_tail.instructions == 3u64`,
  `4u64` absent), against the retired independent decoder
  (`scripts/independent_decoder.py`) and the package's Python scanner/model;
- owns a separate 83-fixture ELF64 set (`fixtures/`, historically generated
  deterministically by the retired `scripts/make_fixtures.py`) covering startup tail, 16 REX-only + canonical
  GOT positives, all 11 legacy prefix bytes and mixed legacy/REX orders (18
  negative GOT fixtures), non-GOT prefix positives, syscalls, branch targets,
  ambiguous `66` branches, truncated/overlong forms, invalid ModRM groups,
  unsupported ISA, GOT resolution, and dynamic-return static limit;
- compares decoded instruction boundaries for all accepted independent and
  package fixtures and actual pinned payloads against independent decoding, the
  package Python scanner/model, and GNU `objdump` raw-binary disassembly;
- independently rechecks the package's 82 frozen fixtures and actual pinned
  payloads (v3/v2 kernel payloads, preserved legacy-v1 payload with intentional
  `syscall`, guest-tasks real payload with a raw `0f05` inside `jmp rel32`, guard
  payload, and v2/v3 boot-image payload windows vs rejected full boot images);
- preserves reused gated evidence separately in `reused-gated-evidence/` with
  exact source parity; it is not re-run or claimed as independent.

## Findings

- No defect found in the pinned overlay at the clean source export; the package
  tree in the worktree matches the clean export.
- Startup-tail bytes `0f 0b f4 eb fe` (`ud2; hlt; jmp $`) decode as **3**
  instructions in the independent model, the package scanner/model, and
  `objdump`; source test pins `3u64` and has no stale `4u64`.
- Canonical `ff 15` and all 16 REX-only prefix forms accept; all 11 legacy prefix
  bytes (`26 2e 36 3e 64 65 66 67 f0 f2 f3`) and 7 mixed legacy/REX orders reject
  `indirect_branch`; legacy prefixes on non-GOT instructions remain accepted.
- Package fixture decisions and decoded boundaries agree on 82/82 fixtures.
- Actual pinned payloads agree on boundaries with `objdump`:
  v3 16,573 instructions/193 GOT slots; v2 14,923/174; guest-tasks 44,391/645
  (single raw `0f05` at VA `0x435b62` covered by `e9 0f 05 00 00` at
  `0x435b61`); guard 268/6. Legacy-v1 rejects as `syscall` and `objdump` shows
  its historical `syscall`. V3/v2 boot-image payload windows decode identically
  to the pinned kernel RX bytes; both full images reject `unsupported` at the
  bridge (not booted here).

## Static limits (non-claims)

- **Dynamic returns/CFG:** `C3` is accepted but carries no tracked target;
  return addresses, indirect runtime control flow beyond canonical GOT slots,
  and general CFG soundness are not validated.
- **Unsupported ISA:** the decoder covers a narrow baseline integer/control-flow
  and scalar SSE subset; VEX2/VEX3, EVEX, XOP-like `8F` forms, 0F38/0F3A,
  SYSENTER/SYSRET/CPUID/RDTSC and unknown maps fail closed. This is not full
  x86-64 ISA coverage.
- **GOT boundary model:** resolution is static (slot must be file-backed in a
  non-exec segment and point to a decoded RX instruction boundary); it does not
  model loader/runtime GOT mutation or a running guest.
- **Execution evidence:** no compiler build, Blood test execution, QEMU boot,
  hardware, security, or release claim is made. Startup-tail correction is
  verified statically and by independent decoding, not by re-running Blood.
- **Reused attempt4 evidence:** preserved separately for provenance only; the
  logs show `listed=0 picked=13` compiler test receipt, not the stronger
  `blood test --list listed=13` receipt.

## Reproduce (retired)

The Python verifier and fixture generator are retired, so the 57-check
independent recheck and 83-fixture regeneration are not actively reproducible
without a Blood-native replacement (reduced coverage). Preserved fixture and
evidence identities can be checked natively from the fixture directory:

```sh
( cd verification/toolchain/guest-decoder-v1/fixtures && \
  sha256sum -c SHA256SUMS )
```

The historical verifier exported clean tracked `HEAD` via read-only
`git archive HEAD` into validated scratch
`.bloodos/work/team-decoder-independent/verify-run/` and removed it on exit;
that command and its `--clean-source-root` option retired with the verifier.
It historically required Python 3.10+ and GNU `objdump` (recorded in evidence
JSON); no writes occurred in `toolchain/`, `boot/`, `evaluation/`, or Git
metadata.
