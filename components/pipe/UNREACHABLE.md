# Unreachable native cases and public-API test boundary

This candidate adds native Blood regressions only through the public `pipe`
API (`Pipe.new/open/init/grant/revoke/close/write/read/audit/status/endpoint`,
`Pipe.handle_count/live_*_handles/...`, and public `ipc` constructors). No
native test mutates private `Pipe` fields or resets generation state; no test
backdoor is permitted. Shell static checks in `test.sh` reject private-state
access tokens in `pipe_tests.blood`; the retired historical negative controls
preserved under `.bloodos/work/python-retired/pipe/` include a deliberate
private backdoor rejection.

## Explicitly unreachable through finite public API

1. **Handle-slot `GenerationExhausted` at `u64::MAX`.** Every grant/reuse
   advances a slot generation by one from 1. Reaching `u64::MAX` requires about
   `2^64 - 2` reuse cycles on one slot, which is infeasible in finite native
   tests. The guard in `next_generation`/`Pipe.grant` is verified by source
   audit and host-model synthetic-state fixture only.
2. **`Pipe.init` endpoint generation exhaustion at `u64::MAX`.** Each
   successful `Pipe.init` increments the endpoint generation by one from 1;
   reaching `u64::MAX` requires about `2^64 - 1` init cycles through the public
   API. Native tests verify exact feasible monotonic increments (16 init cycles)
   and stale old handles; they do not inject private state to hit the limit.
3. **`Pipe.init` root-slot generation exhaustion at `u64::MAX`.** The root slot
   generation increments on each init and cannot be advanced directly through
   public calls. Finite native tests verify monotonic increments and
   stale-after-reinit behavior; `u64::MAX` remains model-fixture-only.
4. **First-reusable exhausted slot with a later free slot.** A grant fails
   `GenerationExhausted` on the first reusable slot even if a later slot has
   room when that slot's generation is `u64::MAX`. Reaching that state through
   public calls is the same infeasible `2^64` reuse condition; the deterministic
   behavior is recorded by host-model/oracle checks and is not a native gate
   mutation.
5. **Handles with `id == 0`, `id > MAX_HANDLES`, or generation 0 as real
   handles.** Public operations only allocate slot ids `1..MAX_HANDLES` and
   nonzero generations. `ipc.HandleId.from_parts` is used only in negative
   forgery probes (existing tests and the feasible-boundary test) and must fail
   `StaleHandle`; it never creates usable authority.
6. **Generation wraparound to 0.** `next_generation` fails `GenerationExhausted`
   at `u64::MAX` instead of wrapping; finite public tests observe monotonic
   progress from 1 and stale old handles, while wraparound prevention is
   checked by source/model fixtures.
7. **Private structural corruption of non-live tombstone records.** Public
   operations preserve tombstone shape, parent chains, and attenuation; only
   direct private-state corruption could create malformed non-live records.
   `Pipe.audit()` live-handle and lineage checks are exercised through the
   public API and host-model negative fixtures, not native test backdoors.
8. **`PipeError.InvalidConfig`.** This model-declared enum variant is not
   returned by any public `Pipe` operation; `demo.blood` only uses it as its
   local smoke-check failure token. It is documented as reserved/unreachable
   from the public pipe contract rather than forced through a backdoor.

## Feasible boundaries covered natively

- Slot id boundaries: first root id `1`, last valid slot id `MAX_HANDLES`
  (`16`), overflow id `MAX_HANDLES + 1` rejected `StaleHandle`, zero-generation
  and wrong-generation forged ids rejected `StaleHandle`.
- Handle-slot reuse: 32 public grant/close cycles produce generations `1..32`
  monotonically on the same slot with old handles `StaleHandle`.
- Init/endpoint boundaries: initial endpoint/root generation `1`; 16 public
  init cycles produce generation `j + 2` for endpoint and root slot, with old
  roots `StaleHandle`.
- Exhaustion/reclaim: full 16-slot tables and referenced tombstone slot pinning
  fail `HandleLimit` pre-mutation, then reclaim in slot order with fresh
  generations after last live descendant close/revoke (including deep chains
  and branching trees).

## Non-claims

Host-model/static/public-API-source review only; independent review pending;
carried independently reproduced warm-only host evidence is separate, not a
kernel/booted-OS/kernel enforcement/syscall ABI/signal/blocking/concurrency/
security/performance/hardware/release claim.
