# Retrieving excluded local downloads

The repository tracks exact source locks, package hashes, and retrieval scripts,
but does not redistribute downloaded third-party Ubuntu `.deb` packages whose
upstream redistribution/license review is still pending (`C-GAP-LICENSE-01` in
`compatibility/GAPS.md`, `G-LICENSE-02` in `inventory/GAPS.md`). During
publishing it also excludes host-local cache listings that name unrelated files
from the developer's private cache. Local copies are preserved and ignored via
`.gitignore`.

The `primary/debs/` directories contain tracked `.gitkeep` placeholders so
orchestration prerequisites resolve after a fresh clone; the actual `.deb`
files are ignored until retrieved.

All retrieval commands verify exact pinned inventory records, URLs, SHA-256
hashes, and byte sizes; they do not execute package code.

## Compatibility package slice

From the repository root (network required; downloads only missing/mismatched
pinned `.deb` files into `compatibility/primary/debs/` and verifies the lock):

```sh
python3 -B compatibility/scripts/fetch_debs.py --download
```

Offline verification once those files are present:

```sh
python3 -B compatibility/scripts/fetch_debs.py
```

## Service-provider package slice

Network retrieval/verification:

```sh
python3 -B compatibility/service-providers/scripts/fetch_providers.py --download
```

Offline verification once those files are present:

```sh
python3 -B compatibility/service-providers/scripts/fetch_providers.py
```

## Host-local isolation listings

`verification/orchestration/evidence/isolation/opencode-tmp-before.ls`,
`opencode-tmp-after.ls`, and `opencode-tmp.ls.diff` are not published because
they enumerate unrelated files from the local cache. The remaining
orchestration isolation evidence and its recorded snapshots remain tracked.
