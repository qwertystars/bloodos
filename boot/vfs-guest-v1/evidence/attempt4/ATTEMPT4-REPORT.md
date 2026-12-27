# Attempt 4 gated run report — PASS

Date: 2026-12-27. Sole serial heavy slot; one mandatory preflight + one gated run;
no retry, no Git write, no delegation.

## Pre-run verification
- Overlay snapshot manifest file `attempt3-fix-repro-after.sha256` SHA-256
  `90de2ea4b9e7ccac11c4835b20cc96ee2af76b603539a61492b4e714d2ceee50`; 105/105 files
  verify against current `boot/vfs-guest-v1/`.
- Source hashes: `source/guest/main.blood` `d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192`;
  `source/guest/vfs.blood` `ca2fa5267104ba3085e4039340097a3e881dab4ed5e1e6023b1183d74665684c`;
  `source/vfs.blood` `f53ba1ccc932741399f02bbd08af71d04a9c78a3d83809eb4ec7d42ddd655ed3`.
- Independent shift-left oracle against current source: fixed ordering detected
  (`after_static_collision` before rollback), 67/67 checks pass, ordering
  `before=2,after_collision=2,rollback=True,count=1,mark=1`.
- Reviewed `<review-check-lane>/fast_preflight.py --check`: 5/5 PASS.
- `heavy_job.py preflight`: PASS (MemAvailable 11.15 GiB >= 9 GiB admission;
  gate SHA-256 `239ddf59...`).
- Preserved prior evidence verified before overwrite: attempt3-fix-preserved-check
  30/30, attempt3 current run 30/30, first-failure 12/12.

## Gated result
- Command once: `python3 -B coordination/scripts/heavy_job.py run -- ./boot/vfs-guest-v1/scripts/run_gated.sh`
  -> runner rc=0 (`vfs-guest-v1: gated run completed`).
- Stages all PASS: pins, host_check, host_lint, host_test_vm (10/10), guest_check,
  build_guest, build_emit, emit_image, wx_check, disassembly_check, inspect_generated,
  qemu, check_evidence (pre-final + final).
- QEMU 10.2.1: all four `guest64a/guest64b/guest96/guest128` = raw `exit:161`
  -> guest status 80; empty QEMU stderr.
- Geometry: guest image `fb653ed2...` bytes 415625; payload `36392e7a...` bytes 325864;
  ELF bounds 0x00100000..0x02014000; metadata tail 0x02014000..0x02015000;
  workspace 0x02020000..0x02027000; header 0x02020000; metadata disjoint; v3/guest
  handoff and PT_STACK/guard checks pass.
- Disassembly: functions 102, reachable 87, max frame 2256 B, reachable stack upper
  7744 B, max copy loop 296 B, decoded syscalls 0, raw non-instruction `0f05` offsets
  none, strict emitter scan enabled/byte-identical/no relaxation.
- Stack/headroom: bucket 8192 B, usable entry 16360 B, explicit 16360-8192=8168 B
  reconciled to conservative runtime headroom 8176 B; static headroom 8608 B;
  measured bounds [7681, 8192].
- Evidence: `run/evidence/results.json` SHA-256
  `f171ae25df13b2355f0baadbf1665afd5b8a87135f22f74d5064c2968089a4a3`
  (check_evidence PASS; status 80; 27 live pinned inputs verified; gate pin matches;
  29 input hashes match current overlay; artifact hashes match).
  `check-evidence-final.log` SHA-256
  `9a130a3046071c4250f13ac3a03c533631ba16efbf3e8fb22ed5f304efd1f973`.
- Cleanup: transient stage/cache/tmp/xdg-cache/HOME/db-guest/db-host/db-emit/build-emit
  removed; only artifacts/evidence plus empty build retained; no host path leaks.
- Release: heavy scope inactive/dead, no scope cgroup directory, no abstract heavy
  lock socket entry, no heavy/run_gated/QEMU processes remain. Overlay snapshot still
  `90de2ea4...`.
- Scope: own self-run evidence only; independent review/reproduction/publication and
  booted-OS/kernel/VFS enforcement/security/release claims remain outside this run.
