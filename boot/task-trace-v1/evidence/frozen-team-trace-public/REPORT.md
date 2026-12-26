# Report — team-trace-public

Self-contained overlay staged from published task-guest-v1 and guest-decoder-v1 bases.
Verified both scratch `[0x2008000,0x200c000)` and trace `[0x200c000,0x200e000)` handoff
reservations before first use, all 50 state-derived events, GDB capture sequencing at
`0x100320`, artifact substitution refusal, and stale trace rejection. Exercised clean
staging, warm-only missing-input refusal, and fixed oracle hash `b619c2aa…`. Static stack
remains **UNKNOWN**; no runtime claim. Gated runner prepared, unrun (see STATUS.md). No
compiler, build, QEMU, GDB, scope, or Git write.
