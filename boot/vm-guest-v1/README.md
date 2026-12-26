# vm-guest-v1: freestanding guest mapping-plan overlay (gated self-run PASS; publication pending)

This tracked, self-contained overlay (`boot/vm-guest-v1/`) integrates the frozen
`team-vm` guest mapping-plan experiment with the corrected `team-vm-fix` poststate
patch. It is an additive overlay: it does not modify published v3 boot artifacts,
pins, docs, or the real ELF, placement, VM, and memory owner sources. The package
is a **pure mapping-plan model**: the gated heavy compile/type-check, host VM
tests, v3 emit, W^X/no-syscall checks, and QEMU 10.2.1 runs now pass as **own
self-run** evidence in private scratch (`.bloodos/work/team-vm-evidence-fix/run/`).
Independent review, deterministic reproduction, and publication are **pending**.
No `vm-guest-v1` artifact namespace or pin file is published by this pass.

## Layout and provenance

| Path | Role |
|---|---|
| `source/guest/package.blood` | Freestanding package `guest.map`, entry `guest.map.main`, empty caps |
| `source/guest/main.blood` | Entry status mapping: pass 100 -> QEMU exit 201; failures 101..126 -> exits 203..253 |
| `source/guest/vm_guest.blood` | Pure no-heap bounded mapping-plan scenarios calling real owner contracts |
| `source/guest/vm_guest_tests.blood` | Six host-process Blood VM test blocks (own gated run passed 6/0; not guest execution) |
| `scripts/overlay_paths.py` | Portable checkout/overlay discovery, pinned owner/v3 hashes, containment helpers |
| `scripts/stage.py` | Byte-identical staging of 11 owner/guest/emitter files into lane scratch; exact-tree and symlink checks |
| `scripts/static_review.py` | Static purity, interface/pin/provenance, host-path, script discovery/syntax checks; source-derived main exit map against independent expectations |
| `scripts/reference_model_test.py` | Patched reference model with corrected ET_DYN positive-bias/forged-placement checks (7 fixtures) |
| `scripts/model_tests.py` | Independent packed-bitmap/placement/guard/overflow/zero-fill/permission oracle (6 fixture groups) |
| `scripts/independent_fixtures.py` | Independent guest-poststate fixtures (6 groups: rollback, ET_DYN, zero-fill, guards, permissions, overflow) |
| `scripts/mutation_check.py` | Rejects 7 guest assertion mutations, 2 model mutations, and 3 staging escape/private paths |
| `scripts/negative_tests.py` | Positive synthetic evidence control plus 8 injected-fault regressions (substituted VM/ELF, stale results, forged PASS token, missing rollback, signal/timeout tokens, exit-map collision) |
| `scripts/write_provenance.py` | Owns `PROVENANCE.json`; `--check` detects stale pins/status |
| `scripts/verify_overlay.py` | Clean staging, containment/private-sibling, portable cwd discovery, provenance closure |
| `scripts/run_all.py` | Cheapest-first lightweight suite; owns `evidence/static-checks.txt` |
| `scripts/check_evidence.py`, `scripts/verify_heavy_evidence.py` | Post-run runtime evidence validation with source/provenance/stage-manifest/input binding (used by the gated self-run and synthetic negative tests) |
| `scripts/gated_acceptance.sh`, `run.sh` | Gated heavy harness (run only through the heavy-job gate) |
| `PROVENANCE.json` | Generated public-safe source origin, overlay hashes, upstream/v3 pins, non-claims |
| `evidence/static-checks.txt` | Command-produced lightweight check output (host-side only) |

`PROVENANCE.json` records the frozen original guest hashes, the integrated patch
hash, corrected integrated guest hashes, independent oracle/fixture hashes, and
the exact published owner and preserved v3 pins. The overlay does not stage or
mirror `vm.blood`, `elf.blood`, `placement.blood`, or `memory.blood`; `stage.py`
copies those real owner files from the checkout and verifies byte equality, and
`static_review.py` verifies their pinned hashes and required public symbols. The
staged input list has exactly 11 entries (5 published owners, 4 tracked guest
files, 2 v3 emitter files).

## Preserved fixes and checks

- **Corrected ET_DYN bias:** positive aligned ET_DYN placement bias is accepted
  with biased page vaddrs and entry; forged zero/unaligned bias, map start/end,
  entry, kind, and span overflow are refused with untouched sentinel outputs.
- **Rollback:** cross-word packed-bitmap partial-allocation failure restores both
  bitmap words, `free_count`/`allocated_count`, all page `paddr`s, and frame states.
- **Sentinel poststate:** page/guard outputs remain unchanged across permission,
  guard, window, reservation, placement, zero-fill, overflow, and allocation
  refusals, including exact 16-page boundary, 17-page limit, after-window, and
  low-address underflow cases.
- **Fixtures and mutation tests:** patched reference model, independent oracle,
  independent poststate fixtures, and mutation-rejection checks all run host-side
  with Python only; they are not Blood semantics or guest execution.
- **Evidence binding and negative regressions:** evidence validators bind
  results strictly to pinned upstream/VM/ELF/guest sources, current
  `PROVENANCE.json`/overlay state, the exact 11-entry staged manifest, and input
  hashes recorded from the staged byte-verified copies. Missing or
  comment-spoofed rollback assertions, substituted VM/ELF sources, stale results,
  duplicate/conflicting status labels, and signal/timeout tokens are rejected.
  `scripts/static_review.py` derives the guest/QEMU exit map from actual
  `main.blood` control flow and checks it against independent expected exits and
  pinned control/signal collisions. Eight injected-fault negative regressions
  plus a positive synthetic-evidence control run as part of the lightweight suite.

## Lightweight verification (run in this pass)

```sh
python3 -B boot/vm-guest-v1/scripts/run_all.py
```

This writes `boot/vm-guest-v1/evidence/static-checks.txt` (sanitized by the
owning command) and exercises provenance check, static review, independent
fixtures, patched reference model, independent oracle, mutation rejection,
negative evidence/exit-map regressions, clean staging/containment/portable
discovery, and provenance closure. All mutable scratch is confined to
checkout-local `.bloodos/work/team-vm-evidence-fix/` and cleaned. No compiler,
build, QEMU, scope, Git write, or delegation is used.

## Gated own self-run acceptance (PASS; publication pending)

Run only in an authorized serial heavy slot from the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./boot/vm-guest-v1/scripts/gated_acceptance.sh
```

The gated control runs the lightweight suite, stages the real owners and tracked
guest sources byte-identically, runs `blood check`, host VM tests, freestanding
guest build, v3 emitter build/emit, W^X and decoded/raw no-syscall checks, and QEMU
10.2.1 at `-m 64M` twice and `128M` requiring `exit:201`, then validates sanitized
evidence under `.bloodos/work/team-vm-evidence-fix/run/`. The recorded own
self-run passed with `exit:201` x3, host tests `passed=6 failed=0`,
`emitted_wx_static_ok`, zero decoded/raw syscall instructions, and strict
provenance/stage-manifest/input-freshness validation. Guest `vm_guest.blood` was
split into bounded-stack scenario helpers after the first gated run found an
unreachable catch arm and a 16 KiB guest-stack overflow; all assertions and
failure codes were preserved. Failure logs and sanitized evidence are retained
under `.bloodos/work/team-vm-runtime/` and `.bloodos/work/team-vm-evidence-fix/`.

Publication remains blocked on all of the following (item 1 is satisfied by the
own self-run in private scratch but is not a publication or independent result):

1. Gated acceptance PASS with `exit:201` x3, host tests `passed>=6 failed=0`,
   `emitted_wx_static_ok`, zero decoded/raw syscall instructions, strict
   provenance/stage-manifest/input-freshness validation, and sanitized logs.
2. Deterministic artifact reproduction and independent review of the integrated
   source/evidence (the only runtime evidence is self-run until reviewed).
3. A separate boot-owner publication change to add a distinct
   `boot/out/vm-guest-v1/` namespace, `boot/expected-sha256sums.vm-guest-v1`,
   `SHA256SUMS`, and integration checks/tests, without altering preserved v2 or
   v3 pins/artifacts. Only then should `PROVENANCE.json` runtime status change.

## Planning-only limits / non-claims

This is a pure mapping-plan model and bounded scenario library only. It does not
install page tables, map memory, copy payload bytes, zero-fill physical pages,
create stacks, relocate/link/execute payloads, or provide boot/loader/kernel/
userspace behavior. Host Python fixtures, static checks, and host-process VM tests
are not guest or booted-OS evidence. The gated QEMU run is own self-run
mapping-plan evidence only, not independent review, booted-OS, page-table
installation, loader conformance, Ubuntu compatibility, security, performance, or
release evidence. Guest fixtures use inline synthetic ELF metadata and do not use the
Ubuntu `dash` fixture payload (staged only for owner-source parity). The `memory`
fixture uses raw `init_from_entries` with a stack-local bitmap as an explicit
model fixture, not a real guest handoff; licensing/provenance of upstream fixture
bytes remains with their owning lanes. Preserved v2 and v3 pins/artifacts under
`boot/` are unchanged.
