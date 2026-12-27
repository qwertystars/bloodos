# bounded-storage verification handoff

## Status

Runtime status: **UNRUN**. Static/model verification and clean staging are
complete; no compiler, build, QEMU, or heavy job was executed during
integration. The final post-command private-binding revalidation correction is
integrated and verified by lightweight/mocked suites only.

## Exact gated host command (not run)

From checkout root in an authorized serial heavy slot only:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/sessions/bounded-storage/scripts/run_gated.py
```

Then validate the fresh result and bounded logs:

```sh
python3 -B verification/sessions/bounded-storage/scripts/validate_results.py \
  --results verification/sessions/bounded-storage/evidence/gated/results.json
```

Expected gated outcomes: `published_host` 30, `ready` 37, `quota_release` 44
tests; host `check`/`lint`/VM/native pass with `failed=0 skipped=0 refused=0`;
logs bounded to <= 65536 bytes with hashes matching result records. Any
compile/type/lint/test failure stops at first failure and remains a blocker.
No QEMU/guest phase is part of this handoff.

Pre-handoff lightweight/mocked regression check (no real compiler execution;
mock scratch is checkout-local and removed; gate-like HOME basename `home` is
supported and real host path/username negative controls remain refused):

```sh
mkdir -p "$PWD/.bloodos/tmp/gate-home/home"
HOME="$PWD/.bloodos/tmp/gate-home/home" \
  python3 -B verification/sessions/bounded-storage/scripts/verify_lightweight.py
python3 -B verification/sessions/bounded-storage/tests/test_mocked_gated.py
python3 -B verification/sessions/bounded-storage/tests/test_portability_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_complete_binding_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_private_cache_regressions.py
```

Expected outputs: lightweight `ALL CHECKS PASSED`; mocked 199; portability 19;
complete 20; private 15.

Integrated invariants verified by these lightweight/mocked suites: complete
111-identity, provenance, and pinned-oracle result binding; pre-run/post-run
gated contract mutation refusal; caller-owned 0700 non-symlink contained
per-job `XDG_CACHE_HOME` binding with no explicit cache env overrides or unused
`scratch/cache`; per-command and post-command private-dir revalidation
(including late-command `xdg`/`.bloodos/tmp` mutation refusal); and compiler
external-cache fallback refusal. Runtime remains **UNRUN**; `evidence/gated/`
is absent.

## Non-claims

Lightweight Python/static/model checks only; no Blood compilation or execution,
booted-OS, enforcement, security, performance, durability, or release claim.
