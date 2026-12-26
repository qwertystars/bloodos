# components/serial/ agent rules

- **Ownership:** only edit `components/serial/` (sources, tests, docs, evidence). Do not edit
  `boot/`, `toolchain/`, `architecture/`, `coordination/`, other components, or the shared
  `<checkout>/.bloodos/toolchains/bloodos-toolchain/` cache; no system packages, commits or
  delegation. Resolve the checkout root dynamically and keep scratch/cache only under
  `<checkout>/.bloodos/{tmp,cache,work}/`; validate `BLOODOS_WORKSPACE_ROOT` (this checkout or
  isolated checkout under `.bloodos`, never `.bloodos/private`) and
  `BLOODOS_TOOLCHAIN`/`BLOODOS_SERIAL_WORK`/`BLOODOS_SERIAL_CACHE` inside `.bloodos` without
  symlink, traversal or external paths. Direct `blood` commands source
  `.bloodos/toolchains/bloodos-toolchain/env.sh`; the pinned compiler rejects an explicit
  `BLOOD_CACHE_DIR` inside the enclosing checkout, so `test.sh` unsets `BLOOD_CACHE_DIR`/
  `BLOOD_PKG_CACHE`/`BLOOD_OBJ_CACHE` and points `XDG_CACHE_HOME` at the private `.bloodos`
  cache, with `TMPDIR` under `.bloodos`. Heavy checks run only through the mandatory gate in the
  serialized slot, cheapest first, and record real outputs; never fabricate evidence.
- **Native Blood, no heap/foreign code:** `serial.blood`, `test_transport.blood` and `demo.blood`
  are pure Blood (`caps: []`) with no `std` services, heap/`Vec`/`Box`, libc/FFI, C/assembly source,
  linker scripts, host syscalls or writable static data. Stay in the pinned direct-x64 standalone
  subset proven by the other components; keep all buffers/counters/traces bounded and fixed
  arrays. Do not pass direct byte/array literals or slice-typed temporaries to `[u8]` parameters
  (materialized temporary buffers trigger LLVM type glue and dynamic fallback); bind fixed-array
  locals/consts instead. Never add foreign driver code, Linux/glibc wrappers, or an inline-assembly/emitter hack
  in this lane. `boot_emit` hand-encodes bytes only in `toolchain/`; any port-I/O binding belongs
  to the boot/toolchain owner.
- **16550 primary fidelity:** keep register offsets/bits aligned with the pinned TI PC16550D
  SNLS378C datasheet (see [`REFERENCES.md`](REFERENCES.md)): IER=0, DLAB divisor split, 8N1,
  FCR 0xC7 with self-clearing FIFO resets, MCR 0x0B, LSR DR/OE/PE/FE/BI/THRE/TEMT/FIFO-error
  semantics, LSR reads clearing error bits, RBR reads clearing DR, SCR two-pattern probe. Never
  claim baud accuracy from a programmed divisor or claim a divisor-1 guarantee beyond the
  documented QEMU/PC convention; datasheet text specifies divisors 2..65535 and zero is rejected.
  Preserve typed failures and deterministic order/atomic refusal; do not weaken guards to make a
  fixture pass.
- **Bounded driver invariants:** `Config` must remain validated by construction (aligned port in
  `0x100..=0xfff8`, nonzero divisor, poll budget `1..=1_000_000`). Every state-machine poll counts
  against the budget and terminates (`Ready`/`Degraded`/`Absent`/`Unsupported`/`Timeout` for init;
  typed outcomes for tx/rx/flush); no unbounded loop, sleep, allocation or hidden fallback.
  `Driver.next` is idempotent until acknowledged; wrong `wrote`/`read` returns false with no state
  change; `.Done` and outcome stay stable. Classify scratchpad/probe absence (`floating_bus`,
  `stuck_low`, `scratch_mismatch`) and initialization LSR `0xFF`/`0x00` absence before
  accumulating error bits; stop the probe without later config writes on scratch failure. In TX/RX/flush,
  LSR `0xFF` is a floating-bus failure but LSR `0x00` is legal while THR/TSR hold a character or
  no data is ready, so it must poll to the bound (`Timeout`), never claim immediate absence. RX
  line/FIFO errors must return the consumed
  byte + LSR snapshot, not a clean byte; TX/flush surface RX errors without blocking a healthy
  transmitter; readiness is `Degraded` (not clean ready) if errors were observed. `Accepted` means
  THR accepted, not wire delivery; only `FlushOutcome.Drained` observes TEMT.
- **Structured readiness output:** keep the exact stable line
  `BLOODOS_SERIAL v=1 state=... presence=... failure=... ready=0|1 port=0x.... divisor=...
  polls=... budget=... init_writes=... lsr=0x.. err=0x..\r\n`; update golden tests and README
  together on any schema change. Rendering must compute the full length and fail
  `RenderError.BufferTooSmall` before writing any byte; no heap/std formatting.
- **Test transport honest scope:** `TestUart` is a deterministic model, not hardware/timing/QEMU
  evidence. Keep seeded LSR/RBR scripts, DLAB/latch/scratch/FCR behavior, floating/stuck/scratch
  faults, bounded trace and protocol-fault detection covered. Tests must keep config bounds, exact
  12-access ready sequence, divisor split, idempotent/wrong acknowledgements, absent paths,
  timeout budgets (including 1), degraded error reporting, TX active-LSR-`0x00`/busy/timeout/
  absence/error, RX byte/error/timeout/active-LSR-`0x00`/delayed error, flush active-LSR-`0x00`/
  drain/timeout/absence/error, golden readiness
  lines, and atomic render refusal. Do not replace tests with mocks of the core or weaken
  assertions.
- **Boot handoff boundary:** hand the boot owner only the minimal two port operations
  (`port_in_u8(port: u16) -> u8`, `port_out_u8(port: u16, value: u8)` with real volatile x86
  `in`/`out`, ring 0) plus the tiny executor loop around `Driver.next`/`wrote`/`read`. Boot owns
  binding, base/divisor selection, interrupt policy, integration, QEMU serial capture and real
  hardware qualification. Never claim booted serial, console, hardware or OS results from this
  lane; state actual versus proposed in README/evidence.
- **Verification order (§0 rule 6):** in the serialized slot only, cheapest first, stop at first
  failure: `./components/serial/test.sh` (runs `blood check`, `blood lint`, `blood test --engine
  vm`, stripped-`PATH` standalone direct-x64 build/run and binary purity checks) and inspect
  output/evidence. Keep evidence under `components/serial/evidence/`; no fake logs, no
  `__pycache__`, no build outputs in the lane.
- **Docs/licenses:** update `README.md`, `REFERENCES.md`, `AGENTS.md` and evidence with API,
  test, format, dependency or handoff changes. Pinned Blood v0.0.23 is a host MIT build/test tool;
  Python/bash/inspection tools are preinstalled host-only; no new third-party source or licensed
  dependency; PC16550D datasheet is referenced only. Project license decision stays outside this
  lane.
