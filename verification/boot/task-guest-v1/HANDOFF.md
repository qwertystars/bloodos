# Independent portable verification handoff — boot/task-guest-v1 @ 870f4bd

Owned paths: `verification/boot/task-guest-v1/` and
`.bloodos/work/team-task-public-review/` scratch only. Read-only review of the
published `boot/task-guest-v1/` overlay at `870f4bd`; prior review scratch
`team-task-runtime-review` is private, untracked, ignored scratch referenced
only as non-public context, not read or required by the checker or tests. No
builds, QEMU, heavy scopes, Git writes, external scratch, delegation, or waits
were used. The checker and all 33 tests were also verified historically from a
clean minimal public export (`git archive HEAD` inputs plus this lane, without
concurrent untracked overlays or `.bloodos` scratch), with identical PASS / 33
OK results.

**Python retirement note (2026-12-27):** `check_public_package.py` and
`tests/test_checker.py` were removed from the tracked tree (copies archived
under `.bloodos/work/python-retired/verification-misc/`). Checker and unittest
commands are retired; historical transcripts remain in `evidence/check.log` and
`evidence/tests.log`. Active lightweight re-verification coverage is reduced/
unavailable pending a Blood-native replacement.

## Reproduce (historical; Python tools retired)

No active reproduction command remains in this lane. The retired checker/tests
previously ran read-only with scratch confined to
`.bloodos/work/team-task-public-review/tmp` (removed on exit) and observed:
checker `PASS`; `33/33` tests `OK`.

## Independently confirmed findings

- **Clean public inputs:** the lane has exactly the expected 124-file set
  (7 published inputs, 11 preserved v3/v2/legacy pins, 31 explicit overlay
  files, 3 tools, 34 sanitized runtime evidence files + `MANIFEST.json`,
  9 lane scripts/docs/generated top-level files, generated experiment and
  transcript, and 41-entry stage mirror). No symlinks, caches, scratch trees,
  sibling-scratch references, or private host paths were found. All published,
  preserved, overlay, tool, runtime evidence, and stage hashes match the
  independent hard-coded anchors and the generated `pins.json` (`236` pinned
  input files); preserved v3 `boot/expected-sha256sums.v3` remains byte-equal
  to `boot/out/v3/SHA256SUMS`, with v2/legacy pins unchanged.
- **Strict emitter lineage:** the six opt-in target files in
  `overlay/` are byte-identical to both the published
  `toolchain/guest-decoder-v1/overlay/` sources and the runtime
  emitter-provenance/12-entry input-log hashes. Strict `boot-emit`
  `765879c1…` was rebuilt twice byte-identically in frozen evidence; decoder
  tests `13/13`, combined fixtures `50/50`, GOT-prefix `23/23`.
  The recorded-only relaxed emitter `b8b3663b…` is explicitly distinct and
  confined to the recorded overlay artifact/result logs and `pins.json`
  expectation. Startup-tail is exact `3u64`; canonical repo-relative `0004`
  patch `6907e0f8…`, path-local `0001` `4992abe2…`, and integrated patch
  `2070457f…` match frozen anchors; raw `0f05` scan, relaxed marker, and
  legacy GOT-prefix guard weakening are refused.
- **Real guest source parity:** all six guest/guard sources match both the
  frozen runtime input log and the overlay `integration.patch`; published
  `components/scheduler/scheduler.blood` (`4b8a60e0…`), `components/ipc/ipc.blood`
  (`a36f1a1c…`), and `toolchain/boot_emit/package.blood` (`c1a1b4ac…`) match
  pins/input log. Guest package/shims wire the real published scheduler/IPC
  APIs; artifacts match the runtime artifact log by exact byte copy between
  ELF64 payloads and ELF32 images.
- **W^X and guards:** independent page-table walks on both overlay images find
  no effective or raw W+X, no writable payload mapping, exact executable-page
  whitelist, supervisor/present leaves, absent normal/exception guard pages
  `PT_STACK[0]`/`PT_STACK[15]`, and an IDT[14] handler carrying the guard CR2
  comparisons plus exit `0x43` sequence. Guest geometry
  `334729/244968` bytes, guard `95129/5368` bytes; raw `0f05` appears only at
  non-instruction guest offset `0x35b62`, none in guard. Recorded W^X logs
  contain 2/2 passes.
- **Scratch-window reservations/clashes:** fixed 16 KiB window
  `[0x02008000,0x0200c000)` equals `PT_STACK` entries `8..11` (present,
  supervisor, RW+NX) and the guest `GUEST_BUF_ADDR` constant. It has no clash
  with mapped normal stack `[0x02001000,0x02005000)`, normal/exception guards,
  handoff reserved ranges `[0x02005000,0x02006000)` /
  `[0x0200f000,0x02014000)`, bitmap `[0x02006000,0x02008000)`, handoff header
  `0x02005180`, or executable pages. The frozen handoff still does **not**
  reserve the scratch window: boot/kernel owner must reserve/track it before
  allocator sharing (open gap).
- **Guard/status tokens:** overlay and runtime QEMU 10.2.1 logs are identical:
  `guest64a/guest64b/guest128 exit:179` (guest status `89`, bucket `25` =
  `12800 B`, bounds `12289..12800 B`, upper headroom `3568 B`) and
  `guard64 exit:135` = `(0x43<<1)|1`; all four stderr logs are empty.
  `signal:`/`timeout`/malformed/nonpinned-version tokens fail closed.
  Recorded results, check-evidence JSON, and artifact hash log agree with the
  relaxed recorded emitter only.
- **Canary vs static UNKNOWN:** `stack.json` remains `UNKNOWN`
  (`unresolved_reachable_stack_or_call_unknown`, `full_stack_safety_pass=false`),
  known allocation lower bound `12399 B` (inside the runtime bucket),
  memory-reference bound `12391 B`, `5` reachable dynamic stack-pointer
  unknowns, available `16360 B`, headroom `3961 B`. Provenance explicitly marks
  canaries separate and non-resolving; experiment/README/STATUS keep
  `UNKNOWN`. The oracle's `16368 B` frame base remains transparently separate.
- **Host oracle vs guest observables:** `oracle.json` is host-static `PASS`
  with `qemu_reexecuted_here=false`; `50` events / `78` assertions are
  model-generated checks, not a QEMU trace or unique guest-code set.
  `oracle.log` matches `oracle.json`; `14/14` oracle negative tests pass.
  Experiment records `qemu_event_trace=null`; QEMU observes only version and
  exit-status tokens.
- **Tamper refusal:** 33 lightweight tests confirm baseline PASS plus refusal
  of tampered artifacts, pins, preserved pins, strict/GOT/startup-tail
  sources, patches, guest/decoder lineage, integration patch, canary/results,
  oracle, QEMU guard/guest/signal/stderr tokens, W^X/guard/scratch page-table
  mutations, forged stack `PASS`, private path leaks, sibling scratch refs,
  extra/unlisted files, and symlinks.

## Historical future gated runner (deferred; not run)

The public lane historically published only the lightweight runner; a portable
public gated runner remains an owner gap. The historical frozen
private/untracked/ignored scratch gated runner was run under the coordination
heavy-job gate (authorized serial heavy slot only, checkout root; not part of
the public lane or clean public snapshot and not required by the published
checker/tests). That Python checker and gate command are retired here; any
future rerun must use an authorized already-verified heavy scope via
`./.bloodos/work/team-task-runtime/run.sh task-guest-v1-rerun` without this
lane invoking Python.

It must reproduce deterministic strict emitter `765879c1…`, exact guest/guard
artifacts, `13/13` decoder tests, `50/50` + `23/23` fixtures, W^X 2/2,
stackcheck exit 2 / `UNKNOWN`, and QEMU 10.2.1 `exit:179` x3 / `exit:135`
with empty stderr under the verified `bloodos-heavy-<uid>.scope`.

## Remaining limits / non-claims

No build, Blood VM execution, QEMU rerun, or heavy scope ran here; frozen QEMU
evidence remains a self-run transcript checked structurally and by anchors.
The static stack stays `UNKNOWN`; runtime canaries never establish stack
safety. This is not booted-OS, kernel enforcement, preemption, security
isolation, hardware, or release evidence. Open owner items remain: fresh gated
rerun and public gated runner, independent review of the integrated overlay,
scratch-window reservation in boot/kernel integration, dynamic `C3`/CFG return
targets, supported ISA surface, fixed boot-bridge decoder boundary, pinned
compiler-patch raw-loop test, and conservative dynamic stack-pointer `UNKNOWN`.
