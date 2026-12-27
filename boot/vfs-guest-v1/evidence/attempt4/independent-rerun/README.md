# Independent rerun provenance (sanitized)

This directory integrates the independent rerun from the preserved audit bundle
without changing any runtime identity. The rerun produced **32 byte-identical
runtime files** matching the preserved attempt-4 run tree (including the same
payload/image/disassembly/inspection/results hashes); those files are not
duplicated because the public `run/` copy above carries the 29 non-binary files
and the three binary hashes are recorded in `PROVENANCE.json` and
`run-hashes.sha256`.

Carried sanitized rerun metadata logs:

- `gated-run.log`, `gated-run-rc.txt`, `fast-vfs-checks.log` — byte-identical.
- `fast-vfs-checks-vfs.log` — checkout absolute path replaced with `<checkout>`.
- `heavy-preflight.log` — host transient-scope UID/UUID sanitized to
  `<uid>`/`<scope-uuid>`.
- `run-hashes.sha256` — all 32 rerun runtime file hashes.
- `PROVENANCE.json` — original/public hashes, sanitization mappings and runtime
  identity binding.

`fast-vfs-checks.log` preserves one unrelated early-check failure
(`intro_receipt_current_clean`) as run provenance only; the VFS gated run log,
runner rc=0 and all 32 runtime files are the VFS evidence. Original runtime
identities (`results.json` `f171ae25…`, image `fb653ed2…`, payload
`36392e7a…`, disassembly `8b878a8e…`, inspection `f8663e14…`) are unchanged.
