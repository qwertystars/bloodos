# Report — boot/task-trace-v1

Integrated the opt-in trace/reservation overlay over published task-guest-v1
and guest-decoder-v1, preserving historical inputs and fixed provenance.
Verified 50 state-derived events, handoff ordering, GDB capture sequencing,
warm-only refusal, clean staging, strict provenance, audit hardening, and 27
portable mutation regressions. Static stack remains **UNKNOWN**; no runtime
claim. Gated runner prepared, unrun (see STATUS.md). No compiler, build, QEMU,
GDB, scope, external scratch, delegation, or Git write.
