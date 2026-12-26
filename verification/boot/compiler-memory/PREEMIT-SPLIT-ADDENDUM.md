# Addendum: pre-emit `.Link` split feasibility (2026-12-26)

Status: independent static source recheck only. No builds, probes, retries,
Git writes, or delegation. Reviewed against the pinned seed source
(`blood 0.0.23`; source tarball SHA-256
`18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178`,
indexed in [`README.md`](README.md)) and the published evidence in this
directory. The pre-emit review verdict is supported; this addendum records its
reproducible source basis and narrow scope.

## Reproducible source findings

Paths below are relative to the pinned seed source root; the reviewed
`compiler/drive/qv2/artifacts.blood` has SHA-256
`d5e9300479b2bf534272c674de30aa1ff44ae1bf9de20f30308abef93d8191bd`.

- `compiler/drive/qv2/artifacts.blood:440-448,464,476`: `.Build` non-test
  roots select `.Link` (exactly one root), `.Check` selects `.Access`, and the
  request scope is that root set.
- `compiler/query/session.blood:108-126,187-201,296-335`;
  `compiler/query/wave/engine.blood:5-18,32-56,257-290,378-387`:
  `QueryStage.produce` dispatches `.Link` to `stage_link`; one
  `run_query_resident` evaluation owns the store, cache, `Wave`, `links`,
  `members`, and session memos until `release_for_emit`.
- `compiler/query/close.blood:3047-3075,3445-3598` (especially
  `:3592-3596`): `stage_link` builds the whole closure in a local map and
  packs complete `LinkInputs` only at completion; no partial closure is an
  output or resumable checkpoint.
- `compiler/query/session/select.blood:146-153,212-238`;
  `compiler/drive/session/execute.blood:1613-1624,1682`: selection returns an
  owned `LinkInputs` copy (moved or decoded), prefetched and passed into
  `qv2_artifacts`.
- `compiler/drive/qv2/artifacts.blood:1155,1180-1189,1230-1233,1241-1284,1298,1305-1317,1344,1357`;
  `compiler/drive/labels/nominal.blood:383-405`;
  `compiler/query/session/observe.blood:981-996`: `link` and the live query
  session are consumed through product prep, wasm reach, header/export, and
  the last nominal-label lookup at `:1317`; `release_session_for_emit` at
  `:1344` clears `link` buffers and releases the heap before the emission call
  at `:1357` (which receives neither).
- `compiler/query/session/close.blood:802-825,924-937`;
  `compiler/query/session/snapshot_io.blood:175-273`: close validates and
  lends the same live session; close-cache is saved after `LinkInputs` exists
  and reused only under matching live cache parent, wave target, and inputs.
- `compiler/drive/cli_parse.blood:14-17,81-88,139-160`: CLI verbs expose
  `load`, `check`, `test`, and monolithic `build`; no `.Link` fragment,
  subset, shard, or check-only-phase primitive or flag exists.
- `compiler/drive/build/product/closure.blood:614-628`;
  `compiler/drive/session/execute.blood:1636-1658`: second-chance and object
  receipts run only after query selection.

## Narrow scope of the negative result

The retrieval-backed negative result is only that the existing pinned seed
offers no primitive for a bounded, semantically equivalent phase split before
the observed pre-emit peak. Published measurements under this directory
(`README.md` Observed results; [`CHRONOLOGY.md`](CHRONOLOGY.md) UTC timeline;
`evidence/phased/` and `evidence/reduced/`) show that pressure at or above
2.0 GiB RSS / 2.7 GiB cgroup is reached before close/emit, while the phase
probe stopped inside `check compiler/drive_core` and never built or emitted.

This does not prove that no optimization or lower-memory build is possible; it
does not measure close/source or emission overlap, does not explain every
component of attempt-001/cold retention, and makes no completion-feasibility or
gate-relaxation claim.

## Alternatives rejected on source evidence

- **Wrapper over current CLI/cache:** scoped check uses `.Access` and cannot
  produce/commit `.LinkInputs`; persisted query cache, close-cache, and resident
  state provide reuse only after selection or full `LinkInputs`.
- **Object receipts / second-chance / incremental reuse:** all execute after
  query selection and cannot bound the pre-emit query/close phase.
- **Deferring non-native `.Release` source collection (retired prototype):**
  source collection at `artifacts.blood:1180-1189` follows query evaluation and
  release at `:1344`; deferral only shifts later overlap, retains `sites`
  across trimming, and does not reduce dominant pre-emit `.Link` query/close
  pressure (nor daemon `.Keep`/`.KeepUnderRss` state). The retired prototype
  remains audit-only and must not be promoted.

## Remaining unknowns

- Source-map/close overlap (`UnitSource.expr_locs` + `ClosedBundle` alongside
  the live query heap) and emission overlap (rendered IR strings plus
  in-process libLLVM objects) remain source-derived and unmeasured.
- Exact attribution among query wave, source collection, close bundle, and
  allocator retention for attempt-001 and the cold runs is unproven.
- `BLOOD_QUERY_CACHE_MB=0`, external Clang, `--emit-ir`, direct x64, and
  allocator-cache alternatives remain untested for peak reduction.
- A real fix still requires owner-level work: an upstream resumable/split
  `.Link`+close contract or a measured source-level query-retention reduction;
  feasibility under the default 3 GiB/4 GiB gate is not established.
