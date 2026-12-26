#!/usr/bin/env python3
"""Independent gated rerun verifier for the frozen boot/vm-guest-v1 overlay.

Reads the fresh isolated gated acceptance outputs under
`.bloodos/work/team-vm-repro/isolated/` and independently:
- binds provenance, 11-file stage manifest, input pins, artifact hashes,
  v3 pins, and sanitized fresh logs;
- re-runs the lightweight host-model fixtures directly;
- verifies rollback/ET_DYN assertions and the bounded-stack helper split in
  comment-stripped guest source;
- parses the emitted payload's ELF64/GOT/disassembly to build the call graph,
  verify all nine negative-fixture helpers are called and compute a static
  stack bound below the 16 KiB guest stack;
- boots the freshly emitted image directly in QEMU 10.2.1 at 64M x2 and 128M,
  and records an independent exec-trace proving all scenario/helper entry
  points executed.

Run only inside the mandatory heavy gate (it invokes QEMU); it never calls
heavy_job.py itself. No implementation edits, Git writes, or external scratch.
This verifies mapping-plan model evidence only; no loader/enforcement/booted-OS
claim is made.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OVERLAY_REL = "boot/vm-guest-v1"
SCRATCH_REL = ".bloodos/work/team-vm-repro"
HOST_HOME_PREFIX = "/" + "home/"

PINS = {
    "components/vm/vm.blood":
        "36c03a0e36fb016f71ff3d0d27560e74bb301d083639c9f86dd5f17211a77431",
    "components/elf/elf.blood":
        "74c323d66b00ea365d6f77656f3fb37d62aabc67002f581ab2237392eba700d7",
    "components/elf/placement.blood":
        "db896e31c9f2f9117d593c717946e12d33310c386b875db31cf84641b5b5afe7",
    "components/elf/fixtures/ubuntu_fixtures.blood":
        "6d497b61b1ccf58cd0bb4e5af6e4e16249003c941895e4a8aac278ecf3768516",
    "components/memory/memory.blood":
        "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
    "toolchain/boot_emit/main.blood":
        "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
    "toolchain/boot_emit/package.blood":
        "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
    "boot/vm-guest-v1/source/guest/package.blood":
        "f1b133ebed172d969fd8ce339215f1003f5a79738702bb02c42868132253b8f1",
    "boot/vm-guest-v1/source/guest/main.blood":
        "57fba90e261fb96e51bc6e0fdda356908e7ebd63dcee0cb1edf7ac38e32865fb",
    "boot/vm-guest-v1/source/guest/vm_guest.blood":
        "667404a7e44740a5a9c279f0a4feee240ae7008729676dcab0d1cd896454fba6",
    "boot/vm-guest-v1/source/guest/vm_guest_tests.blood":
        "92669c03313d3e5dba8ff1f71f3f9ccce8ca352a9f16cd88529e993145ee1702",
}
V3_PINS = {
    "boot/out/v3/boot-image.elf":
        "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf":
        "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/expected-sha256sums.v3":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/SHA256SUMS":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/kernel/memory.blood":
        "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
}
ROLLBACK_MARKERS = (
    "need(state3[0] == corrupted_word, 18u8)?",
    "need(alloc3.allocated_count() == 0u64 && alloc3.free_count() == FRAME_COUNT, 18u8)?",
    "need(pages3[0].paddr == 0u64 && pages3[1].paddr == 0u64, 18u8)?",
    "frame_state(state3, FRAME_BASE)",
    "for i in 1..FRAME_COUNT",
    "state_w[0] == corrupted_w0 && state_w[1] == corrupted_w1",
    "alloc_w.free_count() == WORD_FRAME_COUNT && alloc_w.allocated_count() == 0u64",
    "three_pages[0].paddr == 0u64 && three_pages[1].paddr == 0u64",
    "three_pages[2].paddr == 0u64 && three_pages[3].paddr == 0u64",
    "three_pages[1].vaddr == IMAGE_MAP_START + elf.PAGE_SIZE",
    "three_pages[3].vaddr == 0u64",
    "frame_state(state_w, FRAME_BASE + 31u64 * memory.PAGE_SIZE)",
    "frame_state(state_w, FRAME_BASE + 32u64 * memory.PAGE_SIZE)",
    "frame_state(state_w, FRAME_BASE + 33u64 * memory.PAGE_SIZE)",
)
ET_DYN_MARKERS = (
    "dyn_placed.bias == 0x301000u64 && dyn_placed.map_start == 0x301000u64",
    "dyn_placed.map_end == 0x302000u64 && dyn_placed.entry == 0x301010u64",
    "with_bias(dyn_placed, 0u64)",
    "with_bias(dyn_placed, 0x301001u64)",
    "with_map_start(dyn_placed, 0x302000u64)",
    "with_map_end(dyn_placed, 0x303000u64)",
    "with_entry(dyn_placed, dyn_placed.entry + 1u64)",
    "with_kind(dyn_placed, elf.ElfKind.Exec)",
)
HELPER_NAMES = (
    "negative_rollback",
    "negative_dyn_bias",
    "negative_overflow",
    "negative_zero_fill_sum",
    "negative_guard_bounds",
    "negative_low_guard",
    "negative_unaligned_zero_fill",
    "negative_crosspage_zero_fill",
    "negative_permissions",
)
STAGE_ENTRIES = {
    "pkg/vm.blood": "components/vm/vm.blood",
    "pkg/elf.blood": "components/elf/elf.blood",
    "pkg/placement.blood": "components/elf/placement.blood",
    "pkg/ubuntu_fixtures.blood": "components/elf/fixtures/ubuntu_fixtures.blood",
    "pkg/memory.blood": "components/memory/memory.blood",
    "pkg/package.blood": "boot/vm-guest-v1/source/guest/package.blood",
    "pkg/main.blood": "boot/vm-guest-v1/source/guest/main.blood",
    "pkg/vm_guest.blood": "boot/vm-guest-v1/source/guest/vm_guest.blood",
    "pkg/vm_guest_tests.blood": "boot/vm-guest-v1/source/guest/vm_guest_tests.blood",
    "emit/package.blood": "toolchain/boot_emit/package.blood",
    "emit/main.blood": "toolchain/boot_emit/main.blood",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def strip_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


class Fail(AssertionError):
    pass


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise Fail(msg)


def check_no_host_paths(label: str, text: str) -> None:
    require(HOST_HOME_PREFIX not in text, f"host home path leaked in {label}")
    require(str(REPO) not in text, f"checkout path leaked in {label}")


def check_provenance(main: Path, iso: Path) -> dict:
    p_main = json.loads((main / OVERLAY_REL / "PROVENANCE.json").read_text())
    p_iso = json.loads((iso / OVERLAY_REL / "PROVENANCE.json").read_text())
    require(p_main == p_iso, "isolated PROVENANCE differs from source checkout")
    require(p_main.get("schema") == 1 and p_main.get("namespace") == "vm-guest-v1",
            "PROVENANCE schema/namespace mismatch")
    require(p_main.get("overlay_root") == OVERLAY_REL, "PROVENANCE overlay_root mismatch")
    require(p_main.get("status") == "planning-only-runtime-pending",
            "PROVENANCE status drifted from planning-only-runtime-pending")
    runtime = p_main.get("runtime", {})
    require(runtime.get("state") == "pending"
            and runtime.get("artifacts_published") is False
            and runtime.get("artifact_namespace") is None
            and runtime.get("independent_review") == "pending",
            "PROVENANCE publication/review fields drifted")
    for rel, want in {**PINS, **V3_PINS}.items():
        for root, tag in ((main, "main"), (iso, "isolated")):
            p = root / rel
            require(p.is_file() and not p.is_symlink(), f"missing {tag} input {rel}")
            require(sha256_file(p) == want, f"{tag} pin mismatch {rel}")
    for rel, digest in p_main["overlay_files"].items():
        for root, tag in ((main, "main"), (iso, "isolated")):
            p = root / OVERLAY_REL / rel
            require(p.is_file() and not p.is_symlink(), f"missing {tag} overlay file {rel}")
            require(sha256_file(p) == digest, f"{tag} overlay hash mismatch {rel}")
        require((main / OVERLAY_REL / rel).read_bytes() ==
                (iso / OVERLAY_REL / rel).read_bytes(),
                f"overlay file differs between checkout and isolated copy: {rel}")
    # Inputs must be byte-identical between the checkout and isolated copy.
    for rel in PINS:
        require((main / rel).read_bytes() == (iso / rel).read_bytes(),
                f"input differs between checkout and isolated copy: {rel}")
    return p_main


def expected_overlay_state(p_main: dict) -> str:
    payload = {
        "overlay_files": {
            rel: p_main["overlay_files"][rel]
            for rel in sorted(p_main["overlay_files"])
        },
        "provenance_sha256": sha256_file(
            REPO / OVERLAY_REL / "PROVENANCE.json"),
        "upstream_pins": p_main["upstream_pins"],
        "v3_pins": p_main["v3_pins"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def parse_kv_lines(lines: list[str], pattern: str) -> dict:
    out = {}
    for line in lines:
        m = re.fullmatch(pattern, line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def check_fresh_run(iso: Path, p_main: dict) -> dict:
    run = iso / ".bloodos/work/team-vm-evidence-fix/run"
    logs = run / "evidence" / "logs"
    art = run / "artifacts"
    require(run.is_dir() and logs.is_dir() and art.is_dir(),
            "missing fresh isolated run outputs")

    for label, path in (
        ("qemu-status", logs / "qemu-status.txt"),
        ("host-tests", logs / "host-tests.log"),
        ("wx-check", logs / "wx-check.log"),
        ("artifact-sha256", logs / "artifact-sha256.txt"),
        ("input-sha256", logs / "input-sha256.txt"),
        ("stage-manifest", logs / "stage-manifest.sha256"),
        ("results", run / "evidence" / "results.json"),
    ):
        require(path.is_file() and not path.is_symlink(), f"missing/symlink {label}")
        check_no_host_paths(label, path.read_text(encoding="utf-8"))

    # QEMU status log from fresh gated run.
    qline = [x.strip() for x in (logs / "qemu-status.txt").read_text().splitlines()
             if x.strip()]
    qmap = parse_kv_lines(qline, r"(qemu_version|guest64a|guest64b|guest128) (.*)")
    require(len(qline) == 4, f"unexpected qemu-status line count: {len(qline)}")
    require(qmap.get("qemu_version", "").startswith("QEMU emulator version 10.2.1"),
            "fresh qemu_version not 10.2.1")
    for label in ("guest64a", "guest64b", "guest128"):
        require(qmap.get(label) == "exit:201",
                f"fresh {label} status {qmap.get(label)!r} != exit:201")

    # Genuine Blood host VM test summary in fresh run.
    host_lines = [x.strip() for x in (logs / "host-tests.log").read_text().splitlines()
                  if x.strip()]
    summary = [x for x in host_lines if x.startswith("ok ")]
    require(len(summary) == 1, "host-tests.log missing single Blood summary")
    require(summary[0] ==
            "ok listed=0 picked=6 executed=6 passed=6 failed=0 skipped=0 refused=0",
            f"unexpected Blood host test summary: {summary[0]!r}")
    require((logs / "build-guest.log").read_text().strip().startswith(
        "ok: built guest.map.main"), "guest build log missing ok")
    require((logs / "build-emit.log").read_text().strip().startswith(
        "ok: built boot.emit.main"), "emitter build log missing ok")
    require((logs / "check-guest.log").read_text().strip() == "ok: check",
            "guest check log missing ok")

    # W^X checker output fresh log.
    wx = (logs / "wx-check.log").read_text()
    require("emitted_wx_static_ok" in wx, "fresh W^X static check did not report ok")

    # Artifacts and results binding.
    art_lines = (logs / "artifact-sha256.txt").read_text().splitlines()
    art_hashes = {}
    for line in art_lines:
        if not line.strip():
            continue
        d, name = line.split(None, 1)
        require(re.fullmatch(r"[0-9a-f]{64}", d) is not None, "bad artifact hash line")
        require(name not in art_hashes, "duplicate artifact hash")
        art_hashes[name] = d
    require(set(art_hashes) == {"guest-map-payload.elf", "guest-map-image.elf", "boot-emit"},
            "artifact set mismatch")
    for name, digest in art_hashes.items():
        p = art / name
        require(p.is_file() and not p.is_symlink(), f"missing artifact {name}")
        require(sha256_file(p) == digest, f"artifact digest mismatch {name}")

    input_lines = (logs / "input-sha256.txt").read_text().splitlines()
    input_hashes = {}
    for line in input_lines:
        if not line.strip():
            continue
        d, rel = line.split(None, 1)
        input_hashes[rel] = d
    require(set(input_hashes) == set(PINS), "fresh input hash set mismatch")
    for rel, want in PINS.items():
        require(input_hashes[rel] == want, f"fresh input hash mismatch {rel}")

    stage_lines = [x for x in (logs / "stage-manifest.sha256").read_text().splitlines()
                   if x.strip()]
    require(len(stage_lines) == 11, "fresh stage manifest not 11 entries")
    seen = {}
    for line in stage_lines:
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)  owner=(\S+)", line.strip())
        require(m is not None, f"malformed stage manifest line {line!r}")
        d, rel, owner = m.groups()
        require(rel not in seen, f"duplicate stage entry {rel}")
        seen[rel] = (d, owner)
    require(set(seen) == set(STAGE_ENTRIES), "fresh stage manifest entry set mismatch")
    for rel, owner in STAGE_ENTRIES.items():
        require(seen[rel] == (PINS[owner], owner),
                f"fresh stage manifest mismatch for {rel}")

    results = json.loads((run / "evidence" / "results.json").read_text())
    require(results.get("schema") == 2 and results.get("namespace") == "vm-guest-v1",
            "results schema/namespace mismatch")
    require(results.get("provenance_sha256") ==
            sha256_file(REPO / OVERLAY_REL / "PROVENANCE.json"),
            "results provenance hash not bound to current PROVENANCE.json")
    require(results.get("overlay_state_sha256") == expected_overlay_state(p_main),
            "results overlay_state_sha256 mismatch")
    require(results.get("input_pins") == PINS and results.get("component_inputs") == PINS,
            "results input pins mismatch")
    require(results.get("stage_manifest_sha256") ==
            sha256_file(logs / "stage-manifest.sha256"),
            "results stage-manifest hash mismatch")
    require(results.get("qemu_status") == {k: "exit:201" for k in
                                           ("guest64a", "guest64b", "guest128")},
            "results qemu_status mismatch")
    require(results.get("artifact_hashes") == art_hashes, "results artifact hashes mismatch")
    require(results.get("v3_emitted_wx_static_check") is True,
            "results wx flag missing")
    require(results.get("decoded_syscall_instructions") == 0,
            "results decoded syscall count nonzero")
    ga = results.get("guest_artifacts", {})
    require(ga == {"payload_segments": 2, "image_segments": 6,
                   "payload_bytes": 517240, "image_bytes": 607001},
            f"results guest_artifacts mismatch: {ga}")
    require(results.get("evidence_label") ==
            "own gated runtime evidence; independent review pending",
            "results evidence label changed")
    require(results.get("host_vm_tests_log_present") is True,
            "results host test flag missing")
    return {"qemu_status": qmap, "artifact_hashes": art_hashes,
            "host_test_summary": summary[0], "results_label": results["evidence_label"]}


def parse_elf64_loads(path: Path):
    b = path.read_bytes()
    require(b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "not ELF64 LE")
    require(struct.unpack_from("<H", b, 18)[0] == 62, "not x86-64")
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", b, off)
        if p_type == 1:
            require(p_vaddr == p_paddr and p_filesz == p_memsz and p_align == 4096,
                    "bad payload PT_LOAD")
            require((p_flags & 2) == 0, "writable payload PT_LOAD")
            require((p_flags & 1) in (0, 1), "bad payload flags")
            require(p_offset + p_filesz <= len(b), "payload segment out of file")
            segs.append((p_flags, p_offset, p_vaddr, p_filesz))
    require(segs, "no payload PT_LOAD")
    return b, segs


def check_image_and_wx(iso: Path, logs: Path, art: Path) -> dict:
    image = art / "guest-map-image.elf"
    payload = art / "guest-map-payload.elf"
    img = image.read_bytes()
    pay, segs = parse_elf64_loads(payload)
    require(img[:4] == b"\x7fELF" and img[4] == 1 and img[5] == 1, "image not ELF32 LE")
    require(struct.unpack_from("<H", img, 18)[0] == 3, "image not x86")
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    img_segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", img, off)
        if p_type == 1:
            require(p_offset % 4096 == 0 and p_filesz == p_memsz
                    and p_vaddr == p_paddr and p_align == 4096, "bad image PT_LOAD")
            require(p_offset + p_filesz <= len(img), "image segment out of file")
            img_segs.append((p_offset, p_vaddr, p_filesz, p_flags))
    by_va = {va: (off, size, flags) for off, va, size, flags in img_segs}
    for flags, off, va, size in segs:
        require(va in by_va, f"payload segment {va:#x} missing from image")
        ioff, isize, iflags = by_va[va]
        require(isize == size and iflags == flags, "image segment mismatch")
        require(img[ioff:ioff + isize] == pay[off:off + size],
                "payload bytes differ in image")
    # Raw syscall opcode scan in executable segments.
    for flags, off, _va, size in segs:
        if flags & 1:
            require(b"\x0f\x05" not in pay[off:off + size],
                    "raw syscall opcode in executable segment")
    # Decoded syscall scan.
    dis = subprocess.check_output(["objdump", "-d", str(payload)], text=True)
    syscalls = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", line)
        if m:
            bs = [int(x, 16) for x in m.group(2).split()]
            if bs[:2] == [0x0F, 0x05] or m.group(3).strip().startswith("syscall"):
                syscalls.append(m.group(1))
    require(not syscalls, f"decoded syscall instruction(s): {syscalls}")
    # Fresh official checker run (independent invocation).
    official = subprocess.run(
        [sys.executable, "-B", str(REPO / "boot/tests/hardening/check_emitted_wx.py"),
         str(image)], cwd=str(REPO), stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, check=False)
    require(official.returncode == 0 and "emitted_wx_static_ok" in official.stdout,
            f"official emitted W^X checker failed: {official.stdout!r}")
    return {"decoded_syscalls": 0, "raw_syscalls": 0,
            "payload_segments": len(segs), "image_segments": len(img_segs),
            "wx_checker": official.stdout.strip()}


def analyze_payload(payload: Path) -> dict:
    b, _segs = parse_elf64_loads(payload)
    # Parse ELF64 section headers to locate .got and .text.
    e_shoff = struct.unpack_from("<Q", b, 40)[0]
    e_shentsize = struct.unpack_from("<H", b, 58)[0]
    e_shnum = struct.unpack_from("<H", b, 60)[0]
    e_shstrndx = struct.unpack_from("<H", b, 62)[0]
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, soff, size = struct.unpack_from("<IIQQQQ", b, off)
        secs.append((name, typ, flags, addr, soff, size))
    shstr = secs[e_shstrndx]
    strtab = b[shstr[4]:shstr[4] + shstr[5]]
    def sname(o):
        end = strtab.find(b"\0", o)
        return strtab[o:end].decode()
    sections = {sname(s[0]): s for s in secs}
    got = sections[".got"]
    got_off, got_addr, got_size = got[4], got[3], got[5]
    text = sections[".text"]
    text_addr, text_end = text[3], text[3] + text[5]
    def qword(addr):
        if got_addr <= addr < got_addr + got_size:
            return struct.unpack_from("<Q", b, got_off + addr - got_addr)[0]
        return None
    dis = subprocess.check_output(["objdump", "-d", str(payload)], text=True)
    ins = []
    prev = None
    starts = set()
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", line)
        if not m:
            continue
        a = int(m.group(1), 16)
        raw = m.group(2).strip()
        t = m.group(3).strip()
        ins.append((a, raw, t))
        if prev is not None:
            pa, praw, _pt = prev
            if praw == "cc" and raw != "cc" and not t.startswith("nop"):
                if text_addr <= a < text_end:
                    starts.add(a)
        prev = (a, raw, t)
    calls = {}
    for a, raw, t in ins:
        if not t.startswith("call"):
            continue
        m = re.search(r"#\s*0x([0-9a-f]+)", t)
        if m:
            tgt = qword(int(m.group(1), 16))
            require(tgt is not None, f"call target slot not in .got at {a:#x}")
        else:
            m = re.match(r"call\s+0x([0-9a-f]+)", t)
            require(m is not None, f"unparsed call at {a:#x}: {t}")
            tgt = int(m.group(1), 16)
        calls[a] = tgt
    entry = struct.unpack_from("<Q", b, 24)[0]
    funcs = sorted(set(starts) | set(calls.values()) | {entry})
    def frame_of(f):
        idx = next((j for j, (a, _r, _t) in enumerate(ins) if a == f), None)
        if idx is None:
            return 0
        frame = 0
        j = idx
        while j < len(ins):
            a, raw, t = ins[j]
            if a != f and j > 0 and ins[j - 1][2].startswith("ret"):
                break
            if t.startswith("push"):
                frame += 8
            m = re.match(r"sub\s+\$0x([0-9a-f]+),%rsp", t)
            if m:
                frame += int(m.group(1), 16)
            m = re.match(r"sub\s+\$(\d+),%rsp", t)
            if m:
                frame += int(m.group(1))
            if t.startswith(("call", "ret")):
                break
            j += 1
        return frame
    frames = {f: frame_of(f) for f in funcs}
    edges = {f: [] for f in funcs}
    call_sites = {f: [] for f in funcs}
    import bisect
    for a, tgt in sorted(calls.items()):
        i = bisect.bisect_right(funcs, a) - 1
        require(i >= 0, f"call outside functions at {a:#x}")
        caller = funcs[i]
        if tgt not in edges[caller]:
            edges[caller].append(tgt)
        call_sites[caller].append((a, tgt))
    # Structural identification of the entry/run/check/scenario tree.
    require(len(edges[entry]) == 1, f"entry stub calls {len(edges[entry])} targets")
    main_f = edges[entry][0]
    require(len(edges[main_f]) == 1, f"main calls {len(edges[main_f])} targets")
    run_f = edges[main_f][0]
    checks = edges[run_f]
    require(len(checks) == 5, f"run calls {len(checks)} check functions")
    scenario_neg = None
    check_neg = None
    check_prepare = None
    for c in checks:
        require(len(edges[c]) >= 1, "check function has no child")
        if len(edges[c]) == 2:
            check_prepare = c
        for sc in edges[c]:
            if len(edges[sc]) == 9:
                scenario_neg = sc
                check_neg = c
    require(scenario_neg is not None and check_neg is not None,
            "could not identify scenario_negative_fixtures (9 children)")
    require(check_prepare is not None, "could not identify check_prepare (2 children)")
    # Call order from source maps directly to sorted call instruction order.
    helper_targets = [tgt for _a, tgt in sorted(call_sites[scenario_neg])]
    require(len(helper_targets) == 9 and len(set(helper_targets)) == 9,
            "scenario_negative_fixtures does not call 9 distinct helpers")
    helpers = list(zip(HELPER_NAMES, helper_targets))
    # DFS max static stack path with cycle detection.
    def dfs(f, path, stack):
        require(f not in stack, f"call graph cycle at {f:#x}")
        stack = stack | {f}
        path = path + [f]
        total = sum(frames[x] for x in path)
        best = (total, path)
        for c in sorted(edges[f]):
            cand = dfs(c, path, stack)
            if cand[0] > best[0]:
                best = cand
        return best
    max_total, max_path = dfs(entry, [], set())
    require(max_total < 0x4000,
            f"static prologue stack bound {max_total} >= 16 KiB guest stack")
    require(frames[scenario_neg] == 88,
            f"scenario_negative_fixtures frame {frames[scenario_neg]} != bounded 88")
    require(frames[check_prepare] == 88,
            f"check_prepare frame {frames[check_prepare]} != bounded 88")
    require(all(frames[h] < 0x4000 for _n, h in helpers),
            "negative helper frame exceeds guest stack")
    return {
        "entry": entry,
        "main": main_f,
        "run": run_f,
        "checks": sorted(checks),
        "check_prepare": check_prepare,
        "check_negative_fixtures": check_neg,
        "scenario_negative_fixtures": scenario_neg,
        "scenario_negative_frame_bytes": frames[scenario_neg],
        "check_prepare_frame_bytes": frames[check_prepare],
        "helpers": helpers,
        "helper_frames": {name: frames[addr] for name, addr in helpers},
        "max_static_stack_path_bytes": max_total,
        "static_stack_slack_bytes": 0x4000 - max_total,
        "max_stack_path": max_path,
        "frames": frames,
        "ins_count": len(ins),
    }


def check_guest_source(iso: Path) -> dict:
    overlay = iso / OVERLAY_REL
    guest = overlay / "source" / "guest"
    core = strip_comments((guest / "vm_guest.blood").read_text())
    for needle in ROLLBACK_MARKERS:
        require(needle in core, f"missing rollback assertion: {needle}")
    for needle in ET_DYN_MARKERS:
        require(needle in core, f"missing ET_DYN bias/refusal assertion: {needle}")
    # Helper definitions and ordering.
    for name in HELPER_NAMES:
        require(re.search(rf"priv fn {name}\(\)", core) is not None,
                f"missing helper definition {name}")
    scen = re.search(
        r"priv fn scenario_negative_fixtures\(\) -> \(\) fails \{ GuestError \} \{(.*?)\n\}",
        core, re.S)
    require(scen is not None, "missing scenario_negative_fixtures")
    calls = re.findall(r"(negative_[a-z_]+)\(\)\?", scen.group(1))
    require(calls == list(HELPER_NAMES),
            f"scenario_negative_fixtures calls mismatch: {calls}")
    prep = re.search(r"pub fn check_prepare\(\) -> u8 \{(.*?)\n\}", core, re.S)
    require(prep is not None, "missing check_prepare")
    body = prep.group(1)
    i1 = body.find("validate_tiny_exec()?")
    i2 = body.find("scenario_prepare()?")
    require(i1 != -1 and i2 != -1 and i1 < i2,
            "check_prepare not sequential validate_tiny_exec -> scenario_prepare")
    require("scenario_prepare()? " not in body.split("validate_tiny_exec()?")[0],
            "check_prepare still nests scenario_prepare before validate_tiny_exec")
    # Run lightweight host fixtures directly in isolated copy.
    fixture_checks = {}
    for script, marker in (
        ("independent_fixtures.py", "independent_fixtures=6 failed=0"),
        ("reference_model_test.py", "reference_model_tests=7 failed=0"),
        ("model_tests.py", "review_model_tests=6 failed=0"),
    ):
        proc = subprocess.run(
            [sys.executable, "-B", str(overlay / "scripts" / script)],
            cwd=str(iso), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, check=False)
        fixture_checks[script] = proc.returncode
        require(proc.returncode == 0 and marker in proc.stdout,
                f"isolated lightweight fixture {script} failed rc={proc.returncode}")
    return {"rollback_markers": len(ROLLBACK_MARKERS),
            "et_dyn_markers": len(ET_DYN_MARKERS),
            "helpers_in_order": calls,
            "fixture_scripts": fixture_checks}


def run_qemu(qemu: str, image: Path, mem: str, timeout: float = 8.0,
             trace: Path | None = None):
    cmd = [qemu, "-m", mem, "-kernel", str(image), "-display", "none",
           "-serial", "none", "-device", "isa-debug-exit,iobase=0x501,iosize=0x04",
           "-no-reboot"]
    if trace is not None:
        cmd += ["-d", "exec", "-D", str(trace)]
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, check=False)
    return proc


def verify_trace(trace: Path, analysis: dict) -> dict:
    ips = set()
    with trace.open(errors="replace") as handle:
        for line in handle:
            m = re.search(r"\[[0-9a-f]{8}/([0-9a-f]{16})/", line)
            if m:
                ips.add(int(m.group(1), 16))
    required = {
        "main": analysis["main"],
        "run": analysis["run"],
        "check_prepare": analysis["check_prepare"],
        "check_negative_fixtures": analysis["check_negative_fixtures"],
        "scenario_negative_fixtures": analysis["scenario_negative_fixtures"],
    }
    for c in analysis["checks"]:
        required[f"check_{c:#x}"] = c
    for name, addr in analysis["helpers"]:
        required[name] = addr
    missing = sorted(name for name, addr in required.items() if addr not in ips)
    require(not missing, f"functions not executed in real QEMU trace: {missing}")
    return {"unique_ips": len(ips), "required_entry_points": len(required),
            "all_required_executed": True,
            "helpers_executed": [name for name, _addr in analysis["helpers"]]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--isolated", default=str(REPO / SCRATCH_REL / "isolated"))
    parser.add_argument("--out", default="")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    args = parser.parse_args()
    iso = Path(args.isolated).resolve()
    scratch = REPO / SCRATCH_REL / "verify-scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    trace = scratch / "qemu-exec-trace.log"
    try:
        p_main = check_provenance(REPO, iso)
        fresh = check_fresh_run(iso, p_main)
        run = iso / ".bloodos/work/team-vm-evidence-fix/run"
        logs = run / "evidence" / "logs"
        art = run / "artifacts"
        wx = check_image_and_wx(iso, logs, art)
        source = check_guest_source(iso)
        analysis = analyze_payload(art / "guest-map-payload.elf")
        # Independent direct QEMU outcomes.
        direct = {}
        for label, mem in (("64M_a", "64M"), ("64M_b", "64M"), ("128M", "128M")):
            proc = run_qemu(args.qemu, art / "guest-map-image.elf", mem)
            require(proc.returncode == 201,
                    f"direct QEMU {label} returncode {proc.returncode} != 201")
            require(proc.stderr == b"", f"direct QEMU {label} stderr nonempty")
            direct[label] = f"exit:{proc.returncode}"
        trace.unlink(missing_ok=True)
        proc = run_qemu(args.qemu, art / "guest-map-image.elf", "64M", trace=trace)
        require(proc.returncode == 201,
                f"trace QEMU returncode {proc.returncode} != 201")
        require(proc.stderr == b"", "trace QEMU stderr nonempty")
        trace_info = verify_trace(trace, analysis)
        # Keep only a bounded sanitized summary, not the multi-MB trace.
        trace.unlink(missing_ok=True)
        summary = {
            "scope": "independent gated reproduction of frozen boot/vm-guest-v1 "
                     "(mapping-plan model only; not loader/enforcement/booted-OS)",
            "fresh_gated_check": fresh,
            "wx": wx,
            "source": source,
            "disassembly": {
                "instructions": analysis["ins_count"],
                "helpers": [(name, hex(addr)) for name, addr in analysis["helpers"]],
                "helper_frames": analysis["helper_frames"],
                "scenario_negative_frame_bytes":
                    analysis["scenario_negative_frame_bytes"],
                "check_prepare_frame_bytes": analysis["check_prepare_frame_bytes"],
                "max_static_stack_path_bytes":
                    analysis["max_static_stack_path_bytes"],
                "static_stack_slack_bytes": analysis["static_stack_slack_bytes"],
            },
            "direct_qemu": direct,
            "trace": trace_info,
            "limits": [
                "pure mapping-plan model; does not install page tables, copy payload "
                "bytes, zero-fill physical pages, relocate/execute payloads, or provide "
                "boot/loader/kernel/userspace enforcement",
                "host Python fixtures/static checks are not Blood semantics or guest "
                "execution; QEMU run is warm emulator evidence only, not hardware, "
                "independent review, Ubuntu compatibility, security, or release evidence",
                "v3 pins/artifacts and preserved v2 files unchanged; no vm-guest-v1 "
                "artifact namespace or publication claim",
            ],
        }
        text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        check_no_host_paths("summary", text)
        if args.out:
            out = Path(args.out)
            if not out.is_absolute():
                out = REPO / out
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        print("PASS independent gated rerun verification")
        print(f"fresh_qemu={fresh['qemu_status']}")
        print(f"fresh_host_tests={fresh['host_test_summary']}")
        print(f"direct_qemu={direct}")
        print(f"helper_count={len(analysis['helpers'])} "
              f"helpers_executed={trace_info['helpers_executed']}")
        print(f"scenario_negative_frame_bytes={analysis['scenario_negative_frame_bytes']} "
              f"max_static_stack_path_bytes={analysis['max_static_stack_path_bytes']} "
              f"slack_bytes={analysis['static_stack_slack_bytes']}")
        print(f"artifact_hashes={fresh['artifact_hashes']}")
        print("verify_rerun=PASS")
        print("scope=mapping-plan model only; not loader/enforcement/booted-OS")
        return 0
    except (Fail, AssertionError, OSError, KeyError, ValueError,
            subprocess.TimeoutExpired) as exc:
        print(f"FAIL {exc}")
        print("verify_rerun=FAIL")
        return 1


if __name__ == "__main__":
    sys.exit(main())
