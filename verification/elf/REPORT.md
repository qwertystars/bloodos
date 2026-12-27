# Independent verification of `components/elf/`

> **Python retirement note (2026-12-27):** the former Python oracle
> (`tools/elf_oracle.py`) and Python tests (`tests/test_oracle.py`) were removed
> from the public tree under the Python-retirement requirement. Committed Blood
> conformance sources and frozen evidence logs remain; [`run.sh`](run.sh) now
> verifies their pinned hashes and runs Blood-native suites with documented
> reduced coverage. Oracle regeneration/generation checks await Blood-native
> replacement.

Scope: independent, read-only verification of [`components/elf/`](../../components/elf/README.md)
as a static ELF64/amd64 load-plan validator. All repository writes are under
`verification/elf/`; `components/elf/` was not modified (see
[`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log)). The cached Blood
v0.0.23 compiler was used read-only, all builds/tests ran in a private scratch
directory under `~/.cache/tmp/opencode/` with isolated caches/database and were
removed on exit. No system packages, host changes, commits, delegation, or Ubuntu
package/binary execution were performed.

**Evidence boundary:** this verifies **static metadata-to-load-plan validation only**.
It does not execute a loader, map memory, apply relocations, resolve symbols, run an
interpreter, execute Ubuntu binaries, or provide booted-guest/runtime/isolation/
compatibility/security/performance evidence. The component's own README and
[`AGENTS.md`](../../components/elf/AGENTS.md) make the same non-claims.

## Outcome

The baseline component checks reproduce, every checked pinned Ubuntu header matches
independent ABI expectations, and no functional defect was found in the tested
validator behavior. The independent Python oracle (written from the pinned gABI/psABI
rules and the lane's documented bounds, without importing component code) agrees with
`elf.LoadPlan.validate` on:

- all **356** pinned ELF payloads extracted in memory from the **44** hash-verified
  `.deb` archives (`347` ET_DYN accepted with full plan checks; `9` ET_REL refused as
  `UnsupportedType`; distribution recorded in
  [`evidence/oracle-scan.json`](evidence/oracle-scan.json));
- **98** independent synthetic cases covering accepted plans and structured refusals;
- **20** embedded real pinned-header cases in the Blood VM suite (`4` component
  fixture pins + `15` additional pinned Ubuntu payloads + a bounded `libc.so.6`
  metadata-prefix truncation case);
- full plan field equality (kind, OSABI, entry, `has_entry`, interpreter metadata,
  all segment descriptors, min/max/span/total memory) and zero-padded unused
  segment slots;
- rejection atomicity/no stale partial state across failed and repaired calls.

The component's fixture pins, `ubuntu_fixtures.blood` constants/byte arrays, and
extractor safety checks also reproduce independently. Three loader-handoff
observations are recorded below; they are outside the validator's claimed static
contract, not repaired in this lane.

## Reproduction

```sh
./verification/elf/run.sh
```

Historically `run.sh` recorded input/compiler hashes in
[`evidence/inputs-sha256.log`](evidence/inputs-sha256.log), verified the independent
oracle/fixture source and generated suite, ran Python tooling tests, ran the
component's own `test.sh` in a fresh scratch copy, ran the independent Blood suite
with component tests removed, proved inputs unchanged, and removed scratch. After
Python retirement, `run.sh` checks pinned hashes of the committed independent Blood
conformance sources, runs the component and independent Blood suites in scratch, and
records reduced coverage (the Python oracle/generator/scan/tests are retired);
frozen historical summary: [`evidence/summary.txt`](evidence/summary.txt).

| Check | Observed result | Evidence |
|---|---|---|
| Independent fixture/source/oracle check | 4 fixture pins + 356 pinned ELFs + 98 synthetic cases match; generated Blood suite current | [`oracle-check.log`](evidence/oracle-check.log), [`oracle-scan.json`](evidence/oracle-scan.json) |
| Independent Python tooling tests | 6/6 pass (pins, all-ELF scan, generated coverage, oracle controls, malformed ar rejection, no-exec AST/source checks) | [`python-tests.log`](evidence/python-tests.log) |
| Baseline `components/elf/test.sh` in scratch | extractor verification + 4/4 extractor tests, `blood check`, `lint` 0 findings, **5/5 VM tests**, standalone direct-x64 build/strip/inspect, host demo exit 0 | [`baseline-test-run.log`](evidence/baseline-test-run.log) |
| Independent Blood suite (component tests removed) | `blood check` ok; **32/32 VM tests** (`27` generated + `5` adversarial/atomicity) | [`independent-check.log`](evidence/independent-check.log), [`independent-vm.log`](evidence/independent-vm.log) |
| Inputs unchanged | all `components/elf/` files, `compatibility/debs.lock.json`, `compatibility/dist/elf.jsonl.gz`, all pinned debs, and compiler hash `OK` | [`inputs-unchanged.log`](evidence/inputs-unchanged.log) |

## Independent ABI model and case coverage

The former `tools/elf_oracle.py` (removed under Python retirement) was a separate
Python 3.14 stdlib implementation of ELF64/amd64 header decoding, program-header
parsing, canonical interpreter-path checking, and the load-plan rules stated in
[`components/elf/REFERENCES.md`](../../components/elf/REFERENCES.md) /
[`README.md`](../../components/elf/README.md). It reads each pinned `.deb` directly
in memory after verifying its SHA-256/size against `compatibility/debs.lock.json`,
parses the ar/tar container in memory, verifies each ELF SHA-256/size against the
pinned `compatibility/dist/elf.jsonl.gz` record, and uses `tarfile.extractfile`
only (never `extractall`, subprocess, `os.system`, or payload execution). The Python
tests enforce those source constraints with an AST scan.

Additional pinned examples embedded in the generated Blood suite beyond the four
component fixtures: `base-files` `/usr/bin/locale-check`, `gnu-coreutils`
`/usr/bin/gnuls`, `systemd` `/usr/lib/systemd/systemd`, `xwayland`
`/usr/bin/Xwayland`, `rust-coreutils` `/usr/bin/coreutils`, `libc-bin`
`/usr/sbin/ldconfig`, `libc6` `ld-linux-x86-64.so.2` and `libm.so.6`, `libssl3t64`
`libssl.so.3`, `libsystemd0` `libsystemd.so.0.42.0`, `libglib2.0-0t64`
`libglib-2.0.so.0.8800.0`, `libgcc-s1` `libgcc_s.so.1`, `dbus-daemon`
`/usr/bin/dbus-daemon`, `pipewire-bin` `/usr/bin/pw-cli`, and `libc6-dev`
`/usr/lib/x86_64-linux-gnu/crt1.o` (ET_REL refusal). `libc6` `/usr/lib/.../libc.so.6`
has its `PT_INTERP` at file offset `1,992,704`; the oracle accepts the full pinned
image, while the embeddable 1024-byte prefix test expects `MetadataTruncated`.

| Requested area | Independent tests/evidence | Result |
|---|---|---|
| Classification | ET_EXEC vs ET_DYN plans, ET_DYN zero/nonzero entry with/without interpreter, ET_EXEC+interpreter, GNU OSABI, ET_REL/ET_CORE/other refusal, machine/version/ident/header-size refusals; 291 Ubuntu interpreter cases classified | Pass |
| Page-level W^X | W+X segment refusal, page-rounded overlap rejection for exact-disjoint same-page segments and BSS page spill, adjacent-page R/RW vs RX acceptance, non-executable/unknown flags, no executable segment refusal; page-disjoint load intervals in all accepted plans | Pass |
| Alignment/ranges | `p_align` 0/1/4096/2 MiB congruence, non-power-of-two and cross-modulus mismatch refusal, ascending `p_vaddr`, page congruence even with `p_align` 0/1, file/virtual range and 47-bit lower canonical bound including exact-limit acceptance | Pass |
| Bounds | header/file/prefix length relationships, `phoff`/`phnum`/table bounds, `PN_XNUM`, 17 PT_LOAD refusal, metadata truncation before program headers/interpreter/payload-independent prefix acceptance, unknown phdr types ignored | Pass |
| Overflow | file offset+size and virtual address+size wrap guards, interpreter offset wrap, address-limit boundary (including exact `0x800000000000` end), no trap on tested extreme values | Pass |
| Entry/interpreter semantics | missing/BSS/non-exec/out-of-range entries, exact first/last file bytes, ET_DYN shared zero entry vs PIE interpreter requirement, duplicate/oversized/undersized interpreter, `p_memsz == p_filesz`, flags and range bounds, canonical absolute ASCII path rules (dot/dot-dot/empty/trailing slash/backslash/control/high byte/255-byte max/256-byte refusal), interpreter phdr ordering | Pass |
| Rejection atomicity | failed validation returns typed `ElfError` only, input bytes unchanged, repeat failure stable, repair yields complete plan with no stale state; successful plans deterministic and zero-padded beyond `segment_count` | Pass |
| Pinned fixtures/extractor | independent hash verification of 4 fixture debs/ELFs, independent metadata prefix extraction matches `examples.json` and every `ubuntu_fixtures.blood` byte array/scalar, baseline extractor tamper/ar/no-exec tests | Pass |

## Observations and handoff limits (not validator defects under documented policy)

1. **Loader feasibility and budgets remain caller policy.** The validator accepts any
   power-of-two `p_align` satisfying congruence, including `2^63` for an ET_DYN image
   with offset/vaddr 0, where no positive base below the 47-bit user limit can be
   aligned to it; it also does not cap total memory/image size or pick an ET_DYN base.
   This matches the documented contract ("loader must choose a base aligned to the
   maximum segment `p_align` ... enforce ... budgets"), but a future loader must
   reject unplaceable alignments/bases and consume `span_*`/`total_mem_bytes` under a
   domain budget. Characterization test:
   [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood)
   `characterization: loader-feasibility and resource policy stay with the loader`.
2. **Entryless shared objects may have a BSS-only executable segment.** A single
   ET_DYN shared object with `e_entry == 0` and one PT_LOAD with `PF_X`,
   `p_filesz == 0`, `p_memsz > 0` passes because it has a nonempty executable segment
   per the documented rule and no entry. It contains no executable file-backed bytes;
   ET_EXEC/PIE entry checks still require a file-backed executable segment. A loader
   should treat this as a non-executable/refused image if its policy requires
   file-backed executable code. Characterized in the same test; reported, not
   repaired in this lane.
3. **Static plan ≠ loadable/runnable image.** The plan intentionally does not inspect
   `PT_DYNAMIC`, `PT_NOTE`, GNU RELRO/stack properties, section headers, relocations,
   symbols, `DT_NEEDED`/SONAME/RPATH/RUNPATH, ABI versions, or segment payload bytes;
   it accepts any canonical absolute interpreter path and performs no provenance
   authentication. The pinned Ubuntu `libc.so.6` full image is independently parsed
   and accepted as a *load plan* only; no mapping, relocation, symbol resolution,
   interpreter loading, BSS zeroing, syscall, or runtime behavior was exercised.

## What this verification does and does not establish

- **Established:** baseline extraction/VM/standalone-demo checks reproduce; the
  validator's static decisions and plans agree with an independently written model on
  all pinned compatibility ELFs and targeted synthetic controls; fixture pins and
  generated fixture bytes are independently consistent; failed validation is
  structured and does not leave partial plan state or mutate input bytes.
- **Not established:** any booted OS/guest result, loader/runtime implementation,
  memory mapping, relocation, dynamic linking, interpreter policy enforcement,
  isolation, security, performance, or Ubuntu compatibility claim. The Blood VM suite
  and standalone demo are host-process runs, not guest execution; no Ubuntu package
  code or maintainer script was executed.

## Files

- [`run.sh`](run.sh) — Blood-native verification runner with pinned conformance-source
  hashes and reduced coverage (private scratch; no Python invocation).
- Former `tools/elf_oracle.py` and `tests/test_oracle.py` — retired and removed from the
  public tree; historical oracle scan/tests remain documented in frozen logs.
- [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood) — 5 hand-written
  atomicity/determinism/boundary/interpreter/characterization tests.
- [`tests/generated_conformance_tests.blood`](tests/generated_conformance_tests.blood)
  — frozen deterministic 98-case synthetic + 20-case pinned Blood suite; pinned by
  SHA-256 in [`run.sh`](run.sh) (Blood-native regeneration deferred).
- [`evidence/`](evidence/) — tool/input hashes, baseline/independent check and VM logs,
  oracle scan JSON, historical Python test log, unchanged-input proof, and summary.
