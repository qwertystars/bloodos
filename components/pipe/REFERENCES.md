# components/pipe primary references and provenance inputs

This candidate derives byte-pipe semantics from primary POSIX/Linux pipe
documentation and authority vocabulary from published `components/ipc`.
References were read locally on 2026-12-27; no network fetch was used.

## POSIX / Linux pipe semantics

- **POSIX.1-2024 `pipe(2)`, `read(2)`, `write(2)`, `close(2)`** and local
  Linux manual pages `pipe(2)`, `pipe(7)`, `read(2)`, `write(2)`, `close(2)`:
  unidirectional byte stream; `pipefd[0]` read / `pipefd[1]` write; no message
  boundaries; blocking or `EAGAIN` when empty/full; close of all write ends
  yields EOF; close of all read ends yields `EPIPE`/`BrokenPipe` (no signal
  modeled); `PIPE_BUF >= 512` atomic small writes; partial large writes; zero
  byte read is EOF.
- **Model mapping.** `Backpressure` corresponds to `EAGAIN` on write,
  `WouldBlock` to `EAGAIN` on read, `BrokenPipe` to `EPIPE`, and zero-byte read
  to EOF. `PIPE_BUF` and `MAX_PIPE_BYTES` are both 512 bytes. Blocking,
  signals, `O_DIRECT`, `FIONREAD`, `fcntl` sizing, and kernel scheduling are not
  modeled. Zero-length write returns 0 after authority checks and before
  broken-pipe/backpressure checks.

## Published IPC concepts

- Published [`components/ipc/ipc.blood`](../ipc/ipc.blood) and
  [`components/ipc/README.md`](../ipc/README.md) (pinned dependency hash
  `a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022`):
  capability-mediated endpoint authority, authenticated `TaskId`,
  generation-qualified `HandleId`, authority-free `EndpointRef`, attenuable
  `Rights` (`Send`, `Receive`, `Manage`), grant/revoke lineage, bounded
  payload, pre-mutation failures, backpressure, and structural audit.
- **Model mapping.** A pipe is one bounded byte endpoint; `Send` is the write
  end, `Receive` the read end, `Manage` authorizes grant/revoke. `Pipe.new`
  returns the all-rights root; `Pipe.open` returns separate read/write handles.
  Unlike `ipc.Realm`, the pipe uses a byte ring buffer, drains before EOF on
  write close, fails `BrokenPipe` on read close, and preserves lineage through
  closed tombstones.

## Compile-convention references

`references/compiler_language_reconciliation.json` preserves pinned source
hashes, line numbers, and exact excerpts for the Blood language/compiler
snapshot (commit `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`, compiler
`blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`). Internal research
snapshot path prefixes were removed in this public copy; original reference
file sha256 was `9c122fdaed93d805ba3eaf4618a56ae3d9fa1e0e1fdd8b5177bd18347314a44b`.
`pins.json` and the shell pin check in `test.sh` pin this reference file, and
the shell compile-convention check validates the Option annotation, read
signature, all 38 call-site `mut` markers, and local mutable-let callers. The
former Python validator is retired and preserved under
`.bloodos/work/python-retired/pipe/`.

## Historical and failed evidence

- `provenance/manifests/` — exact manifests preserving reviewed, audit,
  reviewed-input, failed-candidate, runtime, and compile-fix snapshot
  identities.
- retired 2026-12-27 `provenance/frozen/pipe_model.py` — pinned frozen reviewed host model (preserved in Git history/archive)
  (`e29406ae...`) reproducing the close-detach pre-fix behavior.
- `fixture/` — frozen close-lineage `input.json`, `expected-current.json`,
  `expected-intended.json`; `fixture/README.md` documents the non-attenuated
  rights conflict and executable reconciliation.
- `provenance/failed-evidence/` — runtime compiler refusal log, compile-fix
  heavy log (host checkout prefix replaced by `<checkout>`), isolated fix and
  next-fix patches, regression result, and failure status/handoff records.
- `evidence/warm-only/` — sanitized original warm-only host run and provenance
  note; `evidence/independent-repro/` — sanitized independently reproduced
  warm-only host run, exact 16 identities, normalized original-vs-repro
  comparison, and documented runner differences; independent review pending.
