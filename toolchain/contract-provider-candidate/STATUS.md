# contract-provider-candidate STATUS

Checkpoint: 2026-12-27 (Python retirement complete; historical public-audit
corrections, generalized sibling-path privacy detection, and synthetic-HOME
host-identity privacy correction evidence retained; uncompiled opt-in
candidate, activation blocked pending independent measured hashes, gated
validation evidence, and Blood replacement verification tooling)

## Ownership and boundaries

- Wrote only `toolchain/contract-provider-candidate/` and ignored lane scratch
  under `.bloodos/work/python-retired/toolchain/` (preservation copy). No other
  tracked files, sibling lanes, active compiler/provisioner pins, Git
  history/index, compiler, QEMU, heavy scope, external scratch, delegation, or
  wait was used.
- Preserved unchanged: `toolchain/patches/blood-freestanding.patch` (`c2db3cd7…`),
  `toolchain/scripts/provision_patched_toolchain.sh` (`899e4695…61b3d1`) with pins
  `c2db…` / compiler `5b1a8e55…98749` / std-store `d61d7221…216dc`, and all published
  v2/v3 pins/evidence.

## Dated retirement (2026-12-27)

- [x] Preserved byte-exact copies of all three active tracked Python files
  under `.bloodos/work/python-retired/toolchain/` (ignored archival path,
  hash-verified before removal): the former generator, verifier, and
  tamper-regression tools from the removed `tools/` directory (exact removed
  paths are recorded in `manifest.json` `retirement.removed_python_tools`).
  Removed them from the active tracked tree; no active `.py` files remain in
  this package.
- [x] Updated `README.md` and `STATUS.md` so no active command or live link
  invokes or points to a removed Python tool; historical scope, pins, gate
  requirements, and non-claims remain documented as pre-retirement record.
- [x] Owner-safe manifest edit (dated in `manifest.json` `retirement`): cleared
  active `generated_by` generator reference, retained
  `generated_by_historical: tools/make_candidate.py`, recorded removed Python
  tools and preserved path, and kept candidate delta/checksum pins and frozen
  evidence unchanged. No falsified provenance; no generator/verifier active.
- [x] Frozen `evidence/` transcripts and `patches/` remain unchanged as
  pre-retirement evidence; they were produced by the now-retired Python tools
  and are not re-run or regenerated after retirement. A Blood replacement
  generator, verifier, acceptance recorder, and regression harness are pending.

## Historical integrated package (pre-retirement)

- `patches/candidate-delta.patch` — portable cleaned delta
  (`f5bae7d052d8…0ea76`), byte-identical to the reviewed release delta; applies
  on the tracked baseline patch and modifies only
  `compiler/dev_x64/elf.blood`, `compiler/dev_x64/elf_tests.blood`,
  `compiler/emit/dev/x64.blood`.
- `manifest.json` — historical generated pins, `build_status: uncompiled`,
  blocked acceptance (`blocked_pending_cold_build_and_gated_validation`), null
  measured hashes, `gated_validation.status: not_run`,
  `owner_activation_performed: false`; active `generated_by` cleared with dated
  retirement metadata.
- Removed historical Python tools (preserved under the archival path):
  - Former owner generator (archived copy of `make_candidate.py`) — deterministic owner generator; derived
    baseline/candidate hashes in validated checkout scratch from pinned tarball
    `18d244b5…e77178` + tracked baseline patch + packaged delta; optional pinned
    provider-delta (`684578fe…71e07`) canonical re-derivation; emitted
    manifest/checksums only. Its acceptance mode required two distinct newly
    measured 64-hex compiler/std-store hashes (rejecting both warm pins in
    either slot) and a bound gated-validation v2 receipt whose referenced
    `evidence/` files exist, are non-empty, non-symlinked, hash-matched,
    non-duplicate, and not the receipt itself.
  - Former independent static verifier (archived copy of `verify_candidate.py`) — verifier for
    package/manifest pins, portable patch headers, tree derivation,
    comment-stripped direct-x64 blame/trap order, exact mixed-target gating and
    baseline-equal freestanding startup/trap stubs with syscall-opcode exclusion
    before the Linux branch, trap-before-blame emission, recurrence golden
    vector/contract, unchanged provisioner pins, privacy/no-duplicated-source
    checks (including generalized `team-*` sibling-lane names, concrete
    `.bloodos/work/<lane>` paths, and relative sibling directory paths while
    accepting legitimate relative paths; host account names came from the UID
    account database rather than a synthetic/alias HOME basename), scratch
    containment, and fail-closed bound-v2 acceptance/activation gates.
  - Former tamper-regression harness (archived copy of `tamper_tests.py`) — deterministic regressions (56 cases) covering
    clean minimal-root staging, scratch path refusals, patch
    provenance/portability, substituted tarball/baseline/provisioner/package,
    manifest pin/unexpected-file/source-duplication/privacy leaks, generalized
    sibling-lane/path leaks with legitimate-relative-path positive control,
    synthetic/isolated and symlink-alias HOME false-positive controls, real
    private path/user leak refusals under isolated/alias HOME, semantic
    trap/order/stub/syscall/mixed-target tampers, blocked/stale/legacy-v1/
    empty/missing/hash-mismatched/duplicate/self-referential gated-evidence
    refusals, cross-slot/equal measured-hash refusals, and synthetic positive
    gate mechanics on disposable copies only.
- Frozen evidence (generated by the now-retired owning commands, sanitized,
  unchanged): `evidence/generation-check.txt`, `evidence/verify-candidate.txt`,
  `evidence/patch-provenance.txt`, `evidence/tamper-regressions.txt`,
  `evidence/acceptance-blocked.txt`.

## Historical independent review result (pre-retirement)

- Public-audit findings were integrated for all 16 receipt and target
  validation gaps: 7 receipt/evidence binding gaps, 3 measured-hash identity
  gaps, and 6 semantic trap/target-gating gaps. Baseline tools reproduced all
  16 bypasses (16/16 accepted); integrated tools rejected all 16 (16/16
  rejected) while accepting both positive controls (valid bound v2 receipt and
  clean semantics, 2/2) in isolated scratch runs.
- Privacy defect reproduced on a disposable package copy: a previously unlisted
  `team-` sibling-lane name passed the old four-name blocklist; integrated
  generalized detection rejected `team-*` siblings, concrete
  `.bloodos/work/<lane>` paths, and relative sibling directory paths, while
  legitimate relative package/own-scratch paths remained accepted.
- Synthetic/isolated HOME owner defect reproduced and corrected narrowly: the
  user token came from `Path.home().name`, so HOME basenames such as `home` or a
  workspace-relative segment triggered false privacy failures on a clean
  package. Host identity used the UID account database, HOME was treated as a
  private path only when it resolved to the account home, and real private
  paths/account names remained refused including through symlink aliases.
- Historical results: `tamper_tests.py` passed 56/56 cases;
  `make_candidate.py --check` PASS; `verify_candidate.py` PASS
  (static/uncompiled, acceptance blocked); optional pinned provider-delta
  provenance re-derivation PASS; `--require-acceptance` failed closed rc=1.
  Active provisioner and tracked baseline patch hashes remained unchanged.
  These are frozen pre-retirement outcomes; the tools are retired and these
  runs were not repeated after 2026-12-27 retirement.

## Verification state (historical)

- Pre-retirement static-only package checks ran from checkout root with scratch
  confined to lane scratch; no compiler was invoked; package remained
  uncompiled. Repeated pre-retirement runs produced byte-identical outputs; no
  residue or cache directories were left in the package.
- Static validation of a bound v2 receipt was form/integrity checking only: it
  did not prove a real heavy-job run occurred. Independent measurement and raw
  gated logs must be inspected by the owner/independent reviewer before
  acceptance or activation.
- Post-retirement active verification: none; all Python tools were removed and
  preserved under `.bloodos/work/python-retired/toolchain/`. No active command
  invokes Python.

## Open dependencies (all required before activation/release claim)

1. **Blood replacement tooling:** provide Blood implementations (or owner-safe
   Blood-native equivalents) for the retired generator, verifier, acceptance
   recorder, and regression harness before any post-retirement static
   verification or acceptance recording can run.
2. **Owner patch activation:** authorized toolchain owner replaces tracked
   `toolchain/patches/blood-freestanding.patch` with baseline + candidate delta
   and updates provisioner patch SHA/cache key plus documentation/profiles
   through owning commands; never hand-edit generated evidence or rewrite
   published v2/v3 pins. Provider `verify_staging.py` stale
   `WANT_PIN_PATCH=c2db…` must be corrected by its owner before gated fixture
   runs.
3. **Cold independent measurement:** cold rebuild/provision pinned tarball +
   candidate patch using pinned seed/temp Clang-LLD under the shared heavy gate
   in a serial heavy slot; independently record newly measured compiler and
   sealed `std-store/sysroot.k2` SHA-256 values (must be distinct from each
   other and from warm pins `5b1a…` / `d61d…`). No cold rebuild was run here.
4. **Gated validation and independent evidence:** after provisioning, run
   authorized gated provider contract fixtures (`contract-fixtures: PASS`,
   `valid` exit `181`, `invalid_short`/`invalid_long` exit `11`),
   journal/recovery guest (`check_evidence: PASS`, `qemu=exit:181` x3), and
   compiler `elf_tests` unit coverage; capture exact sanitized raw logs, stop at
   first failure, and do not weaken checks. Supply a bound v2 receipt pinning
   those independent logs and measured hashes, then record acceptance only
   after independent review verifies the raw evidence.
5. **Independent review/publication:** independent review of the activated
   patch, cold measurements and gated runtime evidence; owner decision on
   publication/coordination registration; any booted-OS, emission, all-Blood,
   security, or release claim remains open until those gates and real-hardware
   qualification complete. Other lanes pinning this package's pre-retirement
   manifest hash or deleted Python tool paths must refresh their own pins.

## Non-claims

Uncompiled static candidate packaging with frozen pre-retirement host-side
Python static-check evidence only. No Blood compile/check/test, emission, cold
provisioning, QEMU/guest boot, runtime, security, durability, performance,
release-readiness, or all-Blood claim follows. Synthetic acceptance mechanics in
historical regressions were disposable test data, not measured hashes or gated
validation. The 2026-12-27 retirement pass performed no Python execution,
compiler/preflight, scope/heavy job, QEMU, Git write, or new Python file
creation.
