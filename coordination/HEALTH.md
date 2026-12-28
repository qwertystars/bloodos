# Engineering health — 2026-12-28

**Release blocked.** Baseline `0edc41d` is a preserved comparison point.
No reproducible integrated revision is established by this review.

## Reproduce the inventory

From the checkout root, `bash coordination/scripts/health.sh HEAD` emits JSON
for the committed tree. Compare with `bash coordination/scripts/health.sh 0edc41d`
and `bash coordination/scripts/health.sh 'fc74318^'`. Run
`bash coordination/tests/health.sh` with full Git history. The host query uses
Git, Bash and jq for inspection only. Exit zero means a report was produced.
Read the findings even when the query succeeds.

The query joins direct component package paths to the repository, status and
dependency registers. It separates retired manifest entries, reports missing
evidence and preserves each root cause's disposition and test state. A path
match establishes neither a symbol nor behavior. `present` without a current
file is stale; `required` describes outstanding work. Historical closures
apply only to the cited snapshot. No register status promotes a component.

Inspection used `git worktree list --porcelain`, `git remote`, `git ls-remote
--heads origin`, gitlink inspection and a checkout search for nested `.git`
markers excluding private storage. The only confirmed project Git repository
in that scope was this checkout. Empty scratch boundaries are not independent
repositories. [Repository entries](repositories.json) distinguish local
directories from external inputs and proposed repositories. Other accounts,
private repositories and remote access controls have not been audited.
Untracked block and boot guest overlays and interrupted worker directories
remain outside this baseline. The expansion waves were stopped during
consolidation; cancellations, partial outputs and late retries are recorded
locally under `.bloodos/work/blood500-1228/`. None qualify as integrated.

## Build admission

[RC-CONSOLIDATION-01](root-causes.json) — high, open. The resource boundary
protects the developer host and unrelated jobs. A caller controls arguments,
environment and job inputs. Serial markers do not demonstrate ownership,
memory limits, continuous monitoring or permission to stop a process.
Retirement removed the runner while scripts still assumed external admission.
The [Blood policy](scripts/heavy_job/README.md) is uncompiled and cannot launch,
monitor or stop a workload. Building it requires a qualified bootstrap path.

`bash coordination/tests/retired_gate.sh` checks boot and direct component
entry prefixes, including forged markers. Refusal 77 is **blocked**, never a
suite pass. `bash coordination/tests/verification_refusals.sh` checks the
listed verification and probe entry points statically. The edited verification
scripts also returned 77 when invoked with both serial markers. Unlisted nested
runners, snapshots and arbitrary direct compiler invocations remain outside this control.
Do not run them. Before reactivation require independently observed bootstrap,
child-held exclusion, verified identity and limits before release, bounded
pressure monitoring, validated pidfd-only stopping and fail-closed teardown.
The orchestration profile still names a deleted generator; its base is
historical. Recreate and verify profiles at the owner before integration.

### Test isolation incident

An early, unpublished mutation harness removed `exit 77` in whole copies
of shell runners. Its author reported an unauthorized compiler invocation
after a nested scratch directory resolved the enclosing checkout. The initial
command log and process accounting are unavailable; the exact commands,
effects and resource use remain unknown. Reject all results from that run.
Another worker reported invoking `python3 -` with empty input against its
instructions. Neither action is a verification step.

The revised mutation test clips before the compiler body, checks the allowed
prefix (including historical static-only code at `0edc41d`), pins empty local
tool paths and requires a specific sentinel on guard removal. Any other failure
is an error. This is a host regression for reviewed scripts, not a sandbox for
untrusted input. Review changed prefixes before execution. Independent source
review confirmed clipping and the static prefix comparison; process-level
observation is still outstanding.

## Boot image identity

[RC-CONSOLIDATION-02](root-causes.json) — high, pending independent closure.
The v3 emitter (`toolchain/boot_emit/main.blood`, PT_BOOT loop) constructs
supervisor identity mappings. The checker accepted a synthetic change of
the RX frame to the neighboring data frame at `0edc41d`, because it only
checked permissions there. `bash boot/tests/hardening/boot_identity_test.sh`
now checks the pinned image and requires the specific identity diagnostic
on that mutation. A second mutation removed the first executable payload page;
the generic checker at `beca2a4` accepted it as a hole. The checker now
compares every payload PTE with the two payload PT_LOADs and verifies the
four fixed bootstrap segments. A mutation setting ELF entry from `0x100010`
to the page header at `0x100000` also passed the checker on 2026-12-28,
while page permissions remained executable. The checker now checks ELF
ET_EXEC, EM_386, EV_CURRENT and entry `0x100010`; the four new header
mutations reject under `bash boot/tests/hardening/boot_identity_test.sh`.
This is a local static check, not an independent or guest result. Other
emitter layouts need separate controls.
`bash boot/hardening-fixtures/validate_fixtures.sh` checks
fixture structure. Neither test executes a guest.

The largest inspected image is [boot v3](../verification/boot/v3/REPORT.md):
seed and patch → host compiler and sealed store → guest payload and host
emitter → multiboot image. Handoff ownership is in
[MEMORY-HANDOFF](../boot/MEMORY-HANDOFF.md). Historical warm execution is
supervisor-only. Component host models, including the keyboard translator,
do not establish user isolation, a mounted root, drivers or a working desktop.
The archived image hashes match; current scripts differ from historical pins.
Never update frozen manifests to make a new run appear equivalent.

## Open debt and acceptance

| Owner and impact | Evidence and cause | Required verification |
|---|---|---|
| Toolchain, high: all guest builds | [Provenance](../toolchain/PROVENANCE.md), [cold diagnostics](../verification/boot/compiler-memory/README.md). Legacy stamp omits store hash; prior linker alias check only tested existence. | `bash toolchain/scripts/check_provision_refusals.sh` requires local pinned inputs. Rehash actual outputs, verify linker identity and reject cache symlinks. Still require private immutable inputs, independent cold rebuild and stage comparison. |
| Runtime, high: journal guest | [Guest lane](../boot/journal-guest-v1/README.md). Missing `__blood_blame` provider; candidate unqualified. | Check ABI, trap and negative controls before adopting a provider or changing pins. |
| Coordination, high: evidence loss | `health.sh` fields `root_cause_gaps`, `missing_repository_evidence`, `components`; Python tools removed before replacement coverage. | Restore owner tests in Blood, verify meaningful mutations and replay the integrated pipeline independently. Preserve historical logs. |
| Release owners, high: unmeasured behavior | [Release criteria](release-criteria.json), [temporary dependencies](temporary-dependencies.json). | Security, update/recovery, supply-chain, performance, Ubuntu/T3OS comparisons, humans, agents and hardware remain unqualified. No performance trend can be inferred. |

Require separate evidence for design, partial source, implementation, pinned
build, functional execution, integrated execution, security assessment and
acceptance. Record revision, inputs, command, result, reviewer and limitations
at each transition. An absent, skipped or blocked check leaves the associated
claim unverified. This review does not cover every interface, unsafe operation,
compiler pass, external upstream, or benchmark.
