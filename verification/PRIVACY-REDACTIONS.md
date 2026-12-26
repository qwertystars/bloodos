# Public privacy redactions

Date: 2026-12-26. Scope: remove unnecessary raw transient terminal-session
cgroup scope identifiers from the public current tree without rewriting Git
history or historical evidence facts. No live boot verification files were
modified.

## Redacted files

Three tracked files contained a transient `ptyxis-spawn-<session>.scope`
identifier (two distinct identifiers total). Each raw session-scoped segment
was replaced with the literal `ptyxis-spawn-REDACTED.scope`; line layout and
surrounding strace/preflight evidence were otherwise unchanged.

| File | Occurrences / lines | Old bytes | New bytes | Old SHA-256 | New SHA-256 |
|---|---:|---:|---:|---|---|
| `verification/introspection/evidence-r2/preflight.txt` | 1 / 1 | 675 | 647 | `5a0ba7942aa0907436f5077fcf77342e8a4e1d0867ce811c96b3a7e047d2d8f4` | `3c74bf091511127cc5fe4b32d896ca65c95e7bd4c7f82dc444b4f351879da6cb` |
| `verification/boot/evidence/strace-payload.log` | 16 / 16 | 55236 | 54788 | `b62de299df24daba09c12e700c518c8a51188153d123546f00104ae871d51f03` | `d08c7d7f134de3838e771ad3b3ca51e5f6dde5c7cc6fd29504c9ed8fc9ede0e6` |
| `verification/boot/evidence/strace-boot-emit-build.log` | 26 / 26 | 384403 | 383675 | `be22ae37f9dfec6150831c4e70aaccd5d72d87447fa1cf080c9d02034f5638f0` | `d476df6f74eb4b90598d0745a90de057e5887ef68b18bbd65af5f6825f0dcd44` |

The two boot strace logs shared one identifier; the introspection preflight
log contained a different identifier.

## Hash-reference coordination without rewriting history

Historical snapshot manifests remain byte-for-byte unchanged because they
record the repository state at their original timestamps:

- `verification/orchestration/evidence/isolation/repo-before.sha256`,
  `repo-before.meta`, `repo-after.sha256`, `repo-after.meta`
- `verification/orchestration/recheck-evidence/snapshot-files.sha256`,
  `snapshot-files-after.sha256`, `snapshot-meta.txt`

Those historical manifests record the pre-redaction SHA-256 values (and
sizes) for the two boot strace logs above. A direct `sha256sum -c` against
current redacted files will therefore report mismatches for those historical
snapshot entries; the redacted hashes are recorded in the table above. No
current profile pin or active validation manifest includes these three files:
`verification/introspection/evidence-r2/inputs.sha256` and
`run-inputs.sha256` cover component/test/probe inputs, not `preflight.txt`.

No repository history was rewritten. Prior commits still contain the original
bytes; the current public tree retains no raw session-scoped identifier in
these files. No unredacted copies were added to the repository.
