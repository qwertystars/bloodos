# vm-guest-v1: freestanding guest mapping-plan overlay (Python tooling retired; gated self-run PASS; publication pending)

This tracked, self-contained overlay (`boot/vm-guest-v1/`) integrates the frozen
`team-vm` guest mapping-plan experiment with the corrected `team-vm-fix` poststate
patch. It is an additive overlay: it does not modify published v3 boot artifacts,
pins, docs, or the real ELF, placement, VM, and memory owner sources. The package
is a **pure mapping-plan model**: the historical gated heavy compile/type-check,
host VM tests, v3 emit, W^X/no-syscall checks, and QEMU 10.2.1 runs passed as
**own self-run** evidence in private scratch
(`.bloodos/work/team-vm-evidence-fix/run/`). Independent review, deterministic
reproduction, and publication are **pending**. No `vm-guest-v1` artifact
namespace or pin file is published.

**Python tooling retired.** All 13 lane Python scripts (provenance, staging,
review, fixture/model tests, mutation/negative checks, evidence verification,
and suite runner) were removed under the no-Python-files rule and preserved
under the task retirement archive. `run.sh` and
`scripts/gated_acceptance.sh` now fail closed and invoke no interpreter or
external helper. Frozen pre-retirement `PROVENANCE.json` and
`evidence/static-checks.txt` remain unchanged; a Blood replacement verifier,
runner, and publication path are pending.

## Layout and provenance

| Path | Role |
|---|---|
| `source/guest/package.blood` | Freestanding package `guest.map`, entry `guest.map.main`, empty caps |
| `source/guest/main.blood` | Entry status mapping: pass 100 -> QEMU exit 201; failures 101..126 -> exits 203..253 |
| `source/guest/vm_guest.blood` | Pure no-heap bounded mapping-plan scenarios calling real owner contracts |
| `source/guest/vm_guest_tests.blood` | Six host-process Blood VM test blocks (own gated run passed 6/0; not guest execution) |
| `scripts/gated_acceptance.sh`, `run.sh` | Fail-closed retirement stubs; they invoke no interpreter, compiler, QEMU, or heavy gate |
| `PROVENANCE.json` | Frozen pre-retirement public-safe source origin, overlay hashes, upstream/v3 pins, non-claims |
| `evidence/static-checks.txt` | Frozen pre-retirement lightweight check output (host-side only) |

The frozen `PROVENANCE.json` records the original guest hashes, the integrated
patch hash, corrected integrated guest hashes, independent oracle/fixture
hashes, and the exact published owner and preserved v3 pins; its retired Python
generator and all other removed lane scripts are preserved under
the task retirement archive. The overlay does not stage or
mirror `vm.blood`, `elf.blood`, `placement.blood`, or `memory.blood`; the former
historical staging and review scripts copied those real owner files from the
checkout, verified byte equality, and verified their pinned hashes and required
public symbols. The historical staged input list had exactly 11 entries (5
published owners, 4 tracked guest files, 2 v3 emitter files).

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
- **Historical fixtures and mutation tests:** the retired host-side Python
  patched reference model, independent oracle, independent poststate fixtures,
  and mutation-rejection checks were not Blood semantics or guest execution;
  their sources are preserved under
  the task retirement archive.
- **Historical evidence binding and negative regressions:** the retired evidence
  validators bound results strictly to pinned upstream/VM/ELF/guest sources,
  pre-retirement `PROVENANCE.json`/overlay state, the exact 11-entry staged
  manifest, and input hashes recorded from staged byte-verified copies. Missing
  or comment-spoofed rollback assertions, substituted VM/ELF sources, stale
  results, duplicate/conflicting status labels, and signal/timeout tokens were
  rejected. The retired static review derived the guest/QEMU exit map from
  actual `main.blood` control flow and checked it against independent expected
  exits and pinned control/signal collisions. Eight injected-fault negative
  regressions plus a positive synthetic-evidence control historically ran as
  part of the lightweight suite; no active lane command now runs them.

## Lightweight verification (retired)

```sh
./boot/vm-guest-v1/scripts/gated_acceptance.sh
```

This command exits 2 with a retirement diagnostic and invokes no interpreter,
compiler, QEMU, or heavy gate. The former Python lightweight suite wrote
`boot/vm-guest-v1/evidence/static-checks.txt` (now frozen pre-retirement
evidence) and exercised provenance check, static review, independent fixtures,
patched reference model, independent oracle, mutation rejection, negative
evidence/exit-map regressions, clean staging/containment/portable discovery, and
provenance closure. Its scripts are preserved under
the task retirement archive; a Blood replacement suite is
pending.

## Gated own self-run acceptance (historical PASS; publication pending)

`./boot/vm-guest-v1/run.sh` and
`./boot/vm-guest-v1/scripts/gated_acceptance.sh` are now fail-closed retirement
stubs and invoke no interpreter or heavy gate. The historical gated control ran
the lightweight suite, staged the real owners and tracked guest sources
byte-identically, ran `blood check`, host VM tests, freestanding guest build, v3
emitter build/emit, W^X and decoded/raw no-syscall checks, and QEMU 10.2.1 at
`-m 64M` twice and `128M` requiring `exit:201`, then validated sanitized
evidence under `.bloodos/work/team-vm-evidence-fix/run/`. The recorded own
self-run passed with `exit:201` x3, host tests `passed=6 failed=0`,
`emitted_wx_static_ok`, zero decoded/raw syscall instructions, and strict
provenance/stage-manifest/input-freshness validation. Guest `vm_guest.blood` was
split into bounded-stack scenario helpers after the first gated run found an
unreachable catch arm and a 16 KiB guest-stack overflow; all assertions and
failure codes were preserved. Historical failure logs and sanitized evidence
were retained under `.bloodos/work/team-vm-runtime/` and
`.bloodos/work/team-vm-evidence-fix/`; a Blood replacement acceptance path is
required for future reruns.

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
userspace behavior. The retired host-side fixtures, static checks, and
host-process VM tests (Python sources preserved under
the task retirement archive) were not guest or booted-OS
evidence. The historical gated QEMU run is own self-run mapping-plan evidence
only, not independent review, booted-OS, page-table installation, loader
conformance, Ubuntu compatibility, security, performance, or release evidence.
Guest fixtures use inline synthetic ELF metadata and do not use the
Ubuntu `dash` fixture payload (staged only for owner-source parity). The `memory`
fixture uses raw `init_from_entries` with a stack-local bitmap as an explicit
model fixture, not a real guest handoff; licensing/provenance of upstream fixture
bytes remains with their owning lanes. Preserved v2 and v3 pins/artifacts under
`boot/` are unchanged.
