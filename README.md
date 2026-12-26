# bloodos

BloodOS is the project to build an independent, all-Blood, Ubuntu 26.04.1 LTS
equivalent operating system for desktop, server, and headless-agent use —
including a native Blood compiler/runtime that can self-host, Blood drivers and
applications, no foreign wrappers, measured usability, and independent security
verification. Architecture selection is owned by a separate lane and is not
decided or assumed here.

This checkout currently contains evidence, research, and prototypes only. It is
**not** a bootable BloodOS desktop, server, or agent OS, and it does not yet
demonstrate Ubuntu equivalence, independence, or all-Blood coverage.

## Central coordination

Start with [`coordination/README.md`](coordination/README.md). It indexes:

- the machine-readable [root cause register](coordination/root-causes.json);
- the [dependency graph](coordination/dependency-graph.json);
- the [repository registry](coordination/repositories.json) separating actual
  artifacts from proposed components;
- [implementation and compatibility status](coordination/status.json);
- [temporary dependency removal](coordination/temporary-dependencies.json);
- [release criteria](coordination/release-criteria.json); and
- the [validation script](coordination/scripts/validate.py) and
  [validation tests](coordination/tests/test_coordination.py).

Live counts and measured values are intentionally **not duplicated** in the
coordination files. Root cause entries point at authoritative evidence and tests
instead, because the inventory has known defects with regeneration pending and
its generated metrics may change. See
[`verification/inventory/REPORT.md`](verification/inventory/REPORT.md) and
[`inventory/GAPS.md`](inventory/GAPS.md).

## Evidence and work lanes

| Path | Current role | Evidence boundary |
|---|---|---|
| [`inventory/`](inventory/README.md) | Pinned Ubuntu 26.04.1 amd64 archive/manifest metadata baseline | Metadata only; known defects and regeneration pending; no payloads, licenses, or solved install closure |
| [`verification/inventory/`](verification/inventory/REPORT.md) | Independent read-only verification of the inventory | Confirms reproducibility and records concrete defects and test gaps |
| [`research/blood/`](research/blood/REPORT.md) | Blood language, compiler, runtime, and repository research | Probes and pins; no Blood kernel, libc-free native runtime, or Ubuntu-equivalent OS exists |
| [`research/t3os/`](research/t3os/REPORT.md) | Pinned Ubuntu T3OS reference research and independent mechanism checks | Reference baseline evidence only; not a BloodOS implementation or performance-lead validation |
| [`research/systems/`](research/systems/README.md) | Systems literature, pain points, and architecture alternatives | Decision inputs only; architecture is assigned to a separate lane |
| [`architecture/`](architecture/README.md) | Provisional architecture synthesis, ADRs, gates, experiments, and interfaces | Assigned separately; provisional proposal only, not a final architecture decision or implementation |
| [`components/`](components/sessions/sessions.blood) | Early Blood session/state component prototype | Prototype source only; not booted, integrated, or compatibility evidence |
| [`evaluation/`](evaluation/README.md) | Independent evaluation framework | Host-process framework baseline; no booted target-OS result yet |
| [`boot/`](boot/test.sh) and [`toolchain/boot_emit/`](toolchain/boot_emit/main.blood) | Blood boot-milestone prototype and image emitter | Boot smoke milestone only; not a general OS and currently dependent on temporary/host tooling |
| [`compatibility/`](compatibility/selection.json) | Initial compatibility package selection and static parser scripts | Partial selection/extraction groundwork only; no compatibility claim |
| [`AGENTS.md`](AGENTS.md) | Repository ownership, evidence, and verification rules for agents | Applies to every lane |

## Verify coordination

```sh
python3 -B coordination/scripts/validate.py
python3 -B -m unittest discover -s coordination/tests -v
```

The validator is stdlib-only, offline, and read-only. It verifies machine-readable
references, evidence anchors, tests, dependency acyclicity, proposed-versus-actual
registry integrity, temporary-dependency removal fields, release criteria, and
relative documentation links.

## Excluded local downloads

Downloaded third-party Ubuntu `.deb` packages and host-local cache listings are
preserved locally but excluded from this repository pending redistribution/license
review. See [`RETRIEVAL.md`](RETRIEVAL.md) for the hash-verifying retrieval commands.
