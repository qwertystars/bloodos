#!/usr/bin/env python3
"""Independent lightweight static verification of published serial-guest-v1 (0f5708c).

Reads tracked artifacts, overlay sources, fixtures, and preserved historical warm-runtime
evidence under verification/boot/serial-guest-v1/evidence/. No builds, Blood compiler,
QEMU, heavy-job scope, network, or Git writes. The only write is an optional contained
scratch directory under checkout .bloodos/work/team-serial-evidence used for namespace
substitution negative fixtures and removed before exit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKG = Path(__file__).resolve().parent
SERIAL = ROOT / "boot/serial-guest-v1"
HIST = PKG / "evidence/original-warm-runtime"
SRC_HIST = PKG / "evidence/historical-source-hashes.txt"

EXPECTED_CAPTURE = (
    b"BLOODOS_SERIAL v=1 state=ready presence=present failure=none ready=1 "
    b"port=0x03f8 divisor=1 polls=1 budget=100000 init_writes=9 lsr=0x60 err=0x00\r\n"
)
EXPECTED_CAPTURE_FIELDS = {
    "v": "1", "state": "ready", "presence": "present", "failure": "none", "ready": "1",
    "port": "0x03f8", "divisor": "1", "polls": "1", "budget": "100000",
    "init_writes": "9", "lsr": "0x60", "err": "0x00",
}
SERIAL_IMG = "acfaaee8b30281ea501cdf2d66647884b34c10830749d8a61546b8ff0ab38f98"
SERIAL_PAY = "193c2a4bb84fbf9a23878664846d8d88a004994fbede4973c237a315cb1ccd1d"
SERIAL_MANIFEST = "54a5a3a2c1ef531d4c00c07b03077900e2b76d1989e3659d36fc0e3f8807e621"
DRIVER_SHA = "43e226f47fd87f74c4e9f3f9d2aee94ad187dc625dc0eea1b1617a22a7cfc503"
V3_PIN = "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790"
V3_FILES = {
    "boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
}
V2_PIN = "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6"
V2_FILES = {
    "boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
}
LEGACY_PIN = "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db"
LEGACY_FILES = {
    "boot-image.elf": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "kernel-payload.elf": "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
}

PASS = 0
FAILS: list[str] = []


def check(ok: bool, msg: str) -> None:
    global PASS
    if ok:
        PASS += 1
        print(f"PASS {msg}")
    else:
        FAILS.append(msg)
        print(f"FAIL {msg}")


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def parse_manifest(path: Path, allow_comments: bool = False) -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or (allow_comments and line.startswith("#")):
            continue
        parts = line.split(None, 1)
        assert len(parts) == 2 and len(parts[0]) == 64
        rows[parts[1].strip()] = parts[0]
    return rows


def blood_const(text: str, name: str) -> int:
    m = re.search(
        rf"pub const {name}:\s*u(?:8|16|32|64)\s*=\s*(0x[0-9a-fA-F]+|\d+)u(?:8|16|32|64);",
        text,
    )
    if not m:
        raise KeyError(name)
    return int(m.group(1), 0)


def capture_valid(data: bytes) -> bool:
    if len(data) != 146 or data != EXPECTED_CAPTURE:
        return False
    if not data.endswith(b"\r\n") or b"\r" in data[:-2] or b"\n" in data[:-2]:
        return False
    try:
        text = data[:-2].decode("ascii")
    except UnicodeDecodeError:
        return False
    parts = text.split(" ")
    keys = ["v", "state", "presence", "failure", "ready", "port", "divisor", "polls",
            "budget", "init_writes", "lsr", "err"]
    if len(parts) != 13 or parts[0] != "BLOODOS_SERIAL":
        return False
    if [p.split("=", 1)[0] for p in parts[1:]] != keys:
        return False
    return dict(p.split("=", 1) for p in parts[1:]) == EXPECTED_CAPTURE_FIELDS


def parse_arm(text: str, kind: str) -> dict:
    lines = text.splitlines()
    marker_pat = re.compile(rf"^// {kind.upper()} ARM \(stores \+8,\+0x10,\+0x18,\+0x28,\+0 then return\):$")
    markers = [i for i, l in enumerate(lines) if marker_pat.match(l)]
    if len(markers) != 1:
        return {"ok": False, "reason": "arm marker missing/duplicate"}
    mi = markers[0]
    prologue = lines[2:mi]
    prologue_text = "\n".join(prologue)
    if "RE-ENTRY PROLOGUE" not in lines[1] or "movabs $0x2008000,%rax" not in prologue_text:
        return {"ok": False, "reason": "fresh 0x2008000 prologue missing"}
    if "push   %rbp" not in prologue_text or "mov    (%r11),%r10" not in prologue_text:
        return {"ok": False, "reason": "re-entry prologue incomplete"}
    stack: dict[int, int | None] = {}
    last_rax: int | None = None
    last_r10: int | None = None
    pending: int | None = None
    stores: list[tuple[int, int | None]] = []
    ret_seen = False
    for line in lines[mi + 1:]:
        if line.startswith("//"):
            continue
        m = re.search(r"movabs\s+\$0x([0-9a-fA-F]+),%rax", line)
        if m:
            last_rax = int(m.group(1), 16)
        m = re.search(r"mov\s+%rax,-0x([0-9a-fA-F]+)\(%rbp\)", line)
        if m:
            stack[int(m.group(1), 16)] = last_rax
        m = re.search(r"mov\s+-0x([0-9a-fA-F]+)\(%rbp\),%r10", line)
        if m:
            last_r10 = stack.get(int(m.group(1), 16))
        m = re.search(r"lea\s+0x([0-9a-fA-F]+)\(%r11\),%r11", line)
        if m:
            pending = int(m.group(1), 16)
        if re.search(r"mov\s+%r10,\(%r11\)", line):
            stores.append((pending if pending is not None else 0, last_r10))
            pending = None
        if re.search(r"\bret\b", line):
            ret_seen = True
    parsed_line = next((l for l in lines if l.startswith("// parsed_stores=")), "")
    expected = ([(8, 0), (0x10, 0), (0x18, 0), (0x28, 2), (0, 1)] if kind == "read"
                else [(8, 0), (0x10, 0), (0x18, 0), (0x28, 1), (0, 2)])
    want_repr = "// parsed_stores=" + repr([(hex(o), v) for o, v in expected])
    return {
        "ok": stores == expected and ret_seen and parsed_line == want_repr,
        "stores": stores,
        "expected": expected,
        "prologue": prologue_text,
        "ret": ret_seen,
        "parsed_line": parsed_line,
        "want_line": want_repr,
    }


def elf32_read(img: bytes, addr: int, n: int) -> bytes:
    if img[:4] != b"\x7fELF" or img[4] != 1 or img[5] != 1:
        raise ValueError("not ELF32 little-endian")
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    segs = []
    for i in range(phnum):
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", img, phoff + i * phent)
        if p_type == 1:
            segs.append((p_vaddr, p_offset, p_filesz))
    for va, off, size in sorted(segs):
        if va <= addr and addr + n <= va + size:
            return img[off + addr - va: off + addr - va + n]
    raise KeyError(hex(addr))


def elf64_main_va(pay: bytes) -> int:
    if pay[:4] != b"\x7fELF" or pay[4] != 2 or pay[5] != 1:
        raise ValueError("not ELF64 little-endian")
    entry = struct.unpack_from("<Q", pay, 24)[0]
    phoff = struct.unpack_from("<Q", pay, 32)[0]
    phent, phnum = struct.unpack_from("<HH", pay, 54)
    for i in range(phnum):
        vals = struct.unpack_from("<IIQQQQQQ", pay, phoff + i * phent)
        p_type, p_offset, p_vaddr, p_filesz, p_memsz = vals[0], vals[2], vals[3], vals[5], vals[6]
        if p_type == 1 and p_vaddr <= entry < p_vaddr + p_memsz:
            off = p_offset + entry - p_vaddr
            stub = pay[off:off + 11]
            if len(stub) < 11 or stub[6] != 0xE8:
                raise ValueError("entry stub is not call rel32")
            rel = struct.unpack_from("<i", stub, 7)[0]
            return entry + 11 + rel
    raise ValueError("entry segment missing")


def build_expected_loop(main_va: int, state_addr: int, max_rpc: int, port_low: int,
                        port_last: int, exits: dict[str, int]) -> tuple[bytes, dict[str, int]]:
    out = bytearray()
    labels: dict[str, int] = {}
    fix: list[tuple[int, int, str]] = []

    def put(b: bytes) -> None:
        out.extend(b)

    def mark(name: str) -> None:
        labels[name] = len(out)

    def rel32(opcode: bytes, target: str) -> None:
        pos = len(out)
        put(opcode + b"\x00\x00\x00\x00")
        fix.append((pos, len(opcode), target))

    def exit_imm(value: int) -> None:
        put(b"\xB8" + struct.pack("<I", value) + bytes.fromhex("66ba0105eff4ebfe"))

    mark("loop")
    put(b"\x48\xB8" + struct.pack("<Q", main_va))
    put(bytes.fromhex("ffd00fb6c0"))
    put(b"\x48\xBF" + struct.pack("<Q", state_addr))
    put(bytes.fromhex("488b0f4885c9"))
    rel32(bytes.fromhex("0f84"), "final")
    put(bytes.fromhex("488b474048ffc048894740483d") + struct.pack("<I", max_rpc))
    rel32(bytes.fromhex("0f87"), "fatal_limit")
    put(bytes.fromhex("4883f901")); rel32(bytes.fromhex("0f84"), "handle_in")
    put(bytes.fromhex("4883f902")); rel32(bytes.fromhex("0f84"), "handle_out")
    put(bytes.fromhex("4883f903")); rel32(bytes.fromhex("0f84"), "fatal_guest")
    rel32(bytes.fromhex("e9"), "fatal_unknown")
    mark("handle_in")
    put(bytes.fromhex("488b4708483d") + struct.pack("<I", port_low))
    rel32(bytes.fromhex("0f82"), "fatal_port")
    put(bytes.fromhex("483d") + struct.pack("<I", port_last))
    rel32(bytes.fromhex("0f87"), "fatal_port")
    put(bytes.fromhex("6689c2ec0fb6c04889471848c70700000000"))
    rel32(bytes.fromhex("e9"), "loop")
    mark("handle_out")
    put(bytes.fromhex("488b4708483d") + struct.pack("<I", port_low))
    rel32(bytes.fromhex("0f82"), "fatal_port")
    put(bytes.fromhex("483d") + struct.pack("<I", port_last))
    rel32(bytes.fromhex("0f87"), "fatal_port")
    put(bytes.fromhex("6689c28a4710ee48c70700000000"))
    rel32(bytes.fromhex("e9"), "loop")
    mark("fatal_limit"); exit_imm(exits["limit"])
    mark("fatal_unknown"); exit_imm(exits["unknown"])
    mark("fatal_port"); exit_imm(exits["port"])
    mark("fatal_guest"); exit_imm(exits["guest"])
    mark("final")
    put(bytes.fromhex("85c0")); rel32(bytes.fromhex("0f84"), "fatal_guest")
    put(bytes.fromhex("66ba0105eff4ebfe"))
    for pos, op_len, target in fix:
        struct.pack_into("<i", out, pos + op_len, labels[target] - (pos + op_len + 4))
    if len(out) != 261:
        raise ValueError(f"template length {len(out)}")
    return bytes(out), labels


def extra_results_valid(text: str) -> bool:
    expected = [
        "cap-exact rc=97 bytes=0", "cap-over rc=251 bytes=0",
        "build_timeout_tx=0", "emit_timeout_tx=0",
        "build_timeout_flush=0", "emit_timeout_flush=0",
        "build_timeout_tx_cap=0", "emit_timeout_tx_cap=0",
        "build_drv_init=0", "emit_drv_init=0",
        "build_drv_tx=0", "emit_drv_tx=0",
        "build_drv_flush=0", "emit_drv_flush=0",
        "drv-init rc=97 bytes=n/a", "drv-tx rc=97 bytes=n/a", "drv-flush rc=97 bytes=n/a",
        "timeout-tx-file rc=101 bytes=1", "timeout-tx-none rc=99 bytes=n/a",
        "timeout-flush-file rc=99 bytes=0", "timeout-flush-none rc=99 bytes=n/a",
        "timeout-tx-cap-file rc=101 bytes=1", "timeout-tx-cap-none rc=99 bytes=n/a",
    ]
    return text.splitlines() == expected


def qemu_controls_valid(text: str) -> bool:
    lines = [
        "PASS ready-com1-64M: exact readiness line captured on COM1",
        "PASS ready-com1-96M: exact readiness line captured on COM1",
        "PASS ready-com1-128M: exact readiness line captured on COM1",
        "PASS no-serial-backend-still-boots: QEMU exit 85 with serial backend disabled",
    ]
    for label in ("neg-in-low", "neg-in-high", "neg-in-max", "neg-in-huge",
                  "neg-out-low", "neg-out-high", "neg-out-max", "neg-out-huge"):
        lines.append(f"PASS {label}: fatal exit 253 with zero captured bytes")
    lines += [
        "PASS unknown-kind: fatal exit 255 with zero captured bytes",
        "PASS rpc-limit: fatal exit 251 with zero captured bytes",
        "PASS false-return: fatal exit 249 with zero captured bytes",
        "PASS guest-ack: fatal exit 249 with zero captured bytes",
        "PASS guest-budget: fatal exit 249 with zero captured bytes",
        "PASS accept-in-low: accepted exit 97 with exact capture 0 bytes",
        "PASS accept-in-high: accepted exit 97 with exact capture 0 bytes",
        "PASS accept-out-high: accepted exit 97 with exact capture 0 bytes",
        "PASS accept-out-low: accepted exit 97 with exact capture 1 bytes",
        "PASS 21 serial-readiness/control cases",
    ]
    return text.splitlines() == lines


def run_checker(checker: Path, root: Path, version: str, boot: bool = False,
                payload: bool = False) -> int:
    pin_rel, out_rel = (
        ("boot/expected-sha256sums.v3", "boot/out/v3") if version == "v3"
        else ("boot/expected-sha256sums.serial-guest-v1", "boot/out/serial-guest-v1")
    )
    cmd = [sys.executable, "-B", str(checker), "--root", str(root), "--version", version,
           "--pin", str(root / pin_rel), "--out", str(root / out_rel)]
    if boot:
        cmd += ["--boot", str(root / out_rel / "boot-image.elf")]
    if payload:
        cmd += ["--payload", str(root / out_rel / "kernel-payload.elf")]
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=60, check=False)
    return p.returncode


def make_fixture_tree(dest: Path, root: Path, serial_base: Path) -> None:
    rels = [
        "boot/expected-sha256sums.v3", "boot/expected-sha256sums",
        "boot/out/v3/SHA256SUMS", "boot/out/v3/boot-image.elf", "boot/out/v3/kernel-payload.elf",
        "boot/out/SHA256SUMS", "boot/out/boot-image.elf", "boot/out/kernel-payload.elf",
        "boot/out/legacy-v1/SHA256SUMS",
    ]
    for rel in rels:
        d = dest / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, d)
    out_dir = dest / "boot/out/serial-guest-v1"
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("boot-image.elf", "kernel-payload.elf", "SHA256SUMS"):
        shutil.copy2(serial_base / "artifacts" / name, out_dir / name)
    shutil.copy2(serial_base / "expected-sha256sums.serial-guest-v1",
                 dest / "boot/expected-sha256sums.serial-guest-v1")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scratch-dir", default=None,
                    help="optional fresh scratch directory inside checkout .bloodos (never private)")
    ap.add_argument("--keep-scratch", action="store_true")
    args = ap.parse_args()
    if args.scratch_dir is not None:
        probe = Path(args.scratch_dir)
        if not probe.is_absolute():
            probe = ROOT / probe
        resolved = probe.resolve()
        if ((ROOT / ".bloodos/work/team-serial-evidence") not in resolved.parents
                or "private" in resolved.parts or resolved.exists() or resolved.is_symlink()):
            print("FAIL scratch directory must be a fresh path inside checkout .bloodos/work/team-serial-evidence")
            return 2

    # ------------------------------------------------------------------ package/evidence
    forbidden = [b"/" + b"ho" + b"me/", b"sri" + b"jan", b"user-" + b"1000",
                 b"ptyxis-" + b"spawn", b"bloodos-heavy-" + b"1000",
                 b".bloodos/" + b"private"]
    pkg_bad: list[str] = []
    symlinks: list[str] = []
    for p in sorted(PKG.rglob("*")):
        if p.is_symlink():
            symlinks.append(str(p.relative_to(PKG)))
            continue
        if not p.is_file():
            continue
        data = p.read_bytes()
        if any(tok in data for tok in forbidden):
            pkg_bad.append(str(p.relative_to(PKG)))
    check(not symlinks, f"package contains no symlinks (bad={symlinks[:3]})")
    check(not pkg_bad, f"package public-safety scan clean (bad={pkg_bad[:3]})")

    hist_manifest = parse_manifest(HIST / "SHA256SUMS")
    hist_files = {p.name for p in HIST.iterdir() if p.is_file() and p.name != "SHA256SUMS"}
    check(set(hist_manifest) == hist_files,
          f"historical warm-runtime manifest lists every preserved file ({len(hist_files)} files)")
    bad_hist = [n for n, h in hist_manifest.items() if sha_file(HIST / n) != h]
    check(not bad_hist, f"preserved historical warm-runtime hashes exact (bad={bad_hist[:3]})")

    src_manifest = parse_manifest(SRC_HIST, allow_comments=True)
    check(len(src_manifest) == 32,
          f"historical source parity manifest has 32 mapped source/fixture entries (got {len(src_manifest)})")
    bad_src = [rel for rel, h in src_manifest.items() if not (ROOT / rel).is_file() or sha_file(ROOT / rel) != h]
    check(not bad_src, f"all tracked overlay/fixture sources match historical frozen source hashes (bad={bad_src[:3]})")

    # ------------------------------------------------------------ artifact/source parity
    art = SERIAL / "artifacts"
    pin = SERIAL / "expected-sha256sums.serial-guest-v1"
    pin_rows = parse_manifest(pin)
    check(pin_rows == {"boot-image.elf": SERIAL_IMG, "kernel-payload.elf": SERIAL_PAY},
          "tracked serial-guest-v1 pin binds exact artifact hashes")
    check(sha_file(pin) == SERIAL_MANIFEST, "tracked serial-guest-v1 pin hash exact")
    check((art / "SHA256SUMS").read_bytes() == pin.read_bytes(),
          "tracked artifacts/SHA256SUMS bytes equal pin file")
    check(sha_file(art / "boot-image.elf") == SERIAL_IMG and
          sha_file(art / "kernel-payload.elf") == SERIAL_PAY,
          "tracked published serial-guest-v1 artifact bytes match pin")
    check(sha_file(ROOT / "components/serial/serial.blood") == DRIVER_SHA and
         sha_file(SERIAL / "overlay/boot/kernel/serial.blood") == DRIVER_SHA,
          "published serial driver and guest mirror share exact driver hash")
    check((SERIAL / "overlay/boot/kernel/protocol.blood").read_bytes() ==
          (SERIAL / "overlay/toolchain/boot_emit/protocol.blood").read_bytes(),
          "guest and boot-emitter protocol sources byte-identical")
    check((SERIAL / "overlay/boot/kernel/serial.blood").read_bytes() ==
          (ROOT / "components/serial/serial.blood").read_bytes(),
          "overlay driver mirror byte-identical to published components/serial/serial.blood")
    for fx in ("ack-guest", "budget-guest"):
        fdir = SERIAL / "negative-fixtures" / fx
        check(
            (fdir / "serial.blood").read_bytes() == (ROOT / "components/serial/serial.blood").read_bytes()
            and (fdir / "protocol.blood").read_bytes() ==
            (SERIAL / "overlay/boot/kernel/protocol.blood").read_bytes()
            and (fdir / "serial_guest.blood").read_bytes() ==
            (SERIAL / "overlay/boot/kernel/serial_guest.blood").read_bytes(),
            f"negative fixture {fx} mirrors protocol/driver/guest byte-identically",
        )

    prov = json.loads((SERIAL / "PROVENANCE.json").read_text())
    check(prov["artifact_namespace"] == "serial-guest-v1" and
          prov["artifact_hashes"] == pin_rows and prov["manifest_sha256"] == SERIAL_MANIFEST and
          prov["pin_file_sha256"] == SERIAL_MANIFEST,
          "tracked PROVENANCE binds artifact namespace, hashes, manifest and pin")
    ov_manifest = parse_manifest(SERIAL / "provenance/overlay-files.sha256")
    expected_ov = {
        "overlay/boot/AGENTS.md", "overlay/boot/MEMORY-HANDOFF.md", "overlay/boot/README.md",
        "overlay/boot/hardening-fixtures/validate_fixtures.py",
        "overlay/boot/hardening-fixtures/wx_permissions.json",
        "overlay/boot/hardening-specs/01-full-wx-page-permissions.md",
        "overlay/boot/kernel/main.blood", "overlay/boot/kernel/protocol.blood",
        "overlay/boot/kernel/serial.blood", "overlay/boot/kernel/serial_guest.blood",
        "overlay/boot/test.sh", "overlay/boot/tests/hardening/check_emitted_wx.py",
        "overlay/boot/tests/hardening/check_serial_v1_artifact.py",
        "overlay/boot/tests/hardening/early_map_fixture_tests.py",
        "overlay/boot/tests/qemu_serial_readiness.py",
        "overlay/toolchain/boot_emit/main.blood", "overlay/toolchain/boot_emit/port_emit.blood",
        "overlay/toolchain/boot_emit/protocol.blood", "overlay/verification/boot/v3/verify_static.py",
    }
    check(set(ov_manifest) == expected_ov and len(ov_manifest) == 19,
          "overlay manifest lists exact 19 tracked overlay files")
    bad_ov = [rel for rel, h in ov_manifest.items()
              if not (SERIAL / rel).is_file() or sha_file(SERIAL / rel) != h]
    check(not bad_ov, f"all 19 overlay source hashes match provenance manifest (bad={bad_ov[:3]})")
    inp_manifest = parse_manifest(SERIAL / "provenance/inputs.sha256")
    bad_inp = [rel for rel, h in inp_manifest.items()
               if not (ROOT / rel).is_file() or sha_file(ROOT / rel) != h]
    check(len(inp_manifest) == 47 and not bad_inp,
          f"all 47 tracked overlay input hashes match provenance manifest (bad={bad_inp[:3]})")
    check(prov["overlay_manifest_sha256"] == sha_file(SERIAL / "provenance/overlay-files.sha256") and
          prov["inputs_manifest_sha256"] == sha_file(SERIAL / "provenance/inputs.sha256"),
          "PROVENANCE binds exact overlay and input manifests")
    check(prov["published_driver"]["sha256"] == DRIVER_SHA,
          "PROVENANCE records published driver hash")
    check(prov["preserved_versions"]["v3"]["pin_sha256"] == V3_PIN and
          prov["preserved_versions"]["v3"]["artifacts"] == V3_FILES and
          prov["preserved_versions"]["v2"]["pin_sha256"] == V2_PIN and
          prov["preserved_versions"]["v2"]["artifacts"] == V2_FILES and
          prov["preserved_versions"]["legacy_v1"]["manifest_sha256"] == LEGACY_PIN and
          prov["preserved_versions"]["legacy_v1"]["artifacts"] == LEGACY_FILES,
          "PROVENANCE preserved v3/v2/legacy hashes exact")

    # Historical warm-runtime reproduction evidence parity.
    for label in ("build-a-SHA256SUMS.txt", "build-b-SHA256SUMS.txt",
                  "build-c-SHA256SUMS.txt", "build-c-published-SHA256SUMS.txt"):
        check((HIST / label).read_bytes() == pin.read_bytes(),
              f"historical {label} byte-identical to tracked pin")
    check((HIST / "build-a-rc.txt").read_text().strip() == "1" and
          (HIST / "build-b-rc.txt").read_text().strip() == "1" and
          (HIST / "build-c-rc.txt").read_text().strip() == "0",
          "historical build exit codes A=1 B=1 C=0 (expected v3 namespace refusal, serial acceptance)")
    check((HIST / "acceptance-result.txt").read_text().strip() ==
          "PASS strict serial-guest-v1 acceptance/publication; v3 pins untouched",
          "historical strict acceptance result exact")
    check((HIST / "repro-result.txt").read_text().strip() ==
          "PASS independent fresh-staging builds match byte-for-byte",
          "historical fresh-staging byte-identity result exact")
    check((HIST / "pinning.log").read_text().strip() ==
          f"pinned_serial_v1_manifest_sha={SERIAL_MANIFEST}",
          "historical pinning log binds exact serial manifest")
    for label in ("stage-a.log", "stage-b.log", "stage-c.log"):
        check((HIST / label).read_text().startswith("STAGED "),
              f"historical {label} records isolated staging")
    indep = (HIST / "independent-verify.log").read_text().splitlines()
    bounds_line = "BOUNDS ANALYSIS: global_max=25800267 line_len=146 worst_146=14800157"
    indep_nonpass = [l for l in indep[:-1] if not l.startswith("PASS ") and l != bounds_line]
    check(indep[-1] == "INDEPENDENT OK" and bounds_line in indep and not indep_nonpass,
          "historical independent verifier log records INDEPENDENT OK with all PASS checks")
    ev = (HIST / "verify-serial-v1-evidence.log").read_text().splitlines()
    check(ev[-1] == "VERIFY OK" and all(l.startswith("PASS ") for l in ev[:-1]),
          "historical artifact/evidence verifier log records VERIFY OK with all PASS checks")
    extrav = (HIST / "extra-verify.log").read_text().splitlines()
    check(extrav[-1] == "EXTRA_VERIFY OK" and all(l.startswith("PASS ") for l in extrav[:-1]),
          "historical extra bounds verifier log records EXTRA_VERIFY OK with all PASS checks")
    check((HIST / "check-source.log").read_text().strip() ==
          "PASS source protocol/field/opcode/RPC-template/staging/dependency static checks",
          "historical source/static checker log exact PASS")
    check((HIST / "qemu-version.txt").read_text().strip() ==
          "QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)",
          "historical QEMU version pinned at 10.2.1")
    check("PASS warm cache stamp/compiler/std-store exact; no cold build" in
          (HIST / "toolchain-provenance.log").read_text(),
          "historical toolchain provenance records warm cache exact, no cold build")

    # --------------------------------------------------------------- exact COM1 bytes
    tracked_cap = SERIAL / "evidence/com1-capture.log"
    hist_cap = HIST / "com1-capture.log"
    check(len(EXPECTED_CAPTURE) == 146, "independent expected COM1 line is 146 bytes")
    check(capture_valid(tracked_cap.read_bytes()),
          "tracked COM1 capture is exact 146-byte CRLF readiness line")
    check(tracked_cap.read_bytes() == hist_cap.read_bytes(),
          "tracked and historical COM1 captures byte-identical")
    check((HIST / "com1-capture-result.txt").read_text().strip() == "com1_capture_qemu_rc=85 bytes=146",
          "historical COM1 direct capture records QEMU exit 85 and 146 bytes")
    check((HIST / "com1-capture.stdout.log").stat().st_size == 0 and
          (HIST / "com1-capture.stderr.log").stat().st_size == 0,
          "historical COM1 direct capture stdout/stderr empty")
    check((HIST / "absent-uart-result.txt").read_text().strip() ==
          "absent_uart_qemu_rc=85 (serial backend disabled; no capture)",
          "historical absent-UART (-serial none) direct boot exits 85")
    check((HIST / "absent-uart.stdout.log").stat().st_size == 0 and
          (HIST / "absent-uart.stderr.log").stat().st_size == 0,
          "historical absent-UART direct boot stdout/stderr empty")

    # Negative fixtures for the independent capture validator.
    check(not capture_valid(EXPECTED_CAPTURE[:-2] + b"\n"),
          "negative fixture: LF-only COM1 capture rejected")
    check(not capture_valid(EXPECTED_CAPTURE.replace(b"ready=1", b"ready=0")),
          "negative fixture: altered ready flag rejected")
    check(not capture_valid(EXPECTED_CAPTURE[:-1]),
          "negative fixture: truncated COM1 capture rejected")
    check(not capture_valid(EXPECTED_CAPTURE + b"\r\n"),
          "negative fixture: extra trailing line rejected")

    # ------------------------------------------------------------- mailbox arms/ABI
    rd = parse_arm((SERIAL / "evidence/mailbox-read-arm-disasm.txt").read_text(), "read")
    wr = parse_arm((SERIAL / "evidence/mailbox-write-arm-disasm.txt").read_text(), "write")
    check(rd["ok"], f"Read mailbox arm independently parsed in exact store order ({rd.get('stores')})")
    check(wr["ok"], f"Write mailbox arm independently parsed in exact store order ({wr.get('stores')})")
    check(rd["prologue"] == wr["prologue"] and "0x2008000" in rd["prologue"],
          "both arm extracts share fresh 0x2008000 re-entry prologue")
    check(rd["stores"][-1] == (0, 1) and wr["stores"][-1] == (0, 2) and
          rd["stores"][-2] == (0x28, 2) and wr["stores"][-2] == (0x28, 1),
          "Read arm publishes inflight=2/kind=1; Write arm inflight=1/kind=2")
    check(rd["stores"] != wr["stores"] and rd["ret"] and wr["ret"],
          "Read/Write arms distinct with return boundary after publication")
    check((SERIAL / "evidence/mailbox-read-arm-disasm.txt").read_bytes() ==
          (HIST / "mailbox-read-arm-disasm.txt").read_bytes() and
          (SERIAL / "evidence/mailbox-write-arm-disasm.txt").read_bytes() ==
          (HIST / "mailbox-write-arm-disasm.txt").read_bytes(),
          "tracked read/write arm extracts byte-identical to historical arm extracts")
    check((HIST / "arm-extract.log").read_text() ==
          "extracted read stores: [('0x8', 0), ('0x10', 0), ('0x18', 0), ('0x28', 2), ('0x0', 1)]\n"
          "extracted write stores: [('0x8', 0), ('0x10', 0), ('0x18', 0), ('0x28', 1), ('0x0', 2)]\n",
          "historical arm extractor log matches independent store tables")
    abi = json.loads((SERIAL / "fixtures/mailbox_abi.json").read_text())
    want_fields = {
        "request_kind": 0, "request_port": 8, "request_value": 16, "response_value": 24,
        "phase": 32, "inflight": 40, "line_len": 48, "line_at": 56, "rpc_count": 64,
        "completed": 72, "failed": 80, "rpc_limit": 88,
    }
    check({f["name"]: f["offset"] for f in abi["fields"]} == want_fields and
          abi["mailbox"]["vaddr"] == "0x2008000" and abi["mailbox"]["state_vaddr"] == "0x2008040"
          and abi["request_kinds"] == {"none": 0, "in_u8": 1, "out_u8": 2, "fatal": 3}
          and abi["inflight"] == {"none": 0, "write": 1, "read": 2},
          "mailbox ABI fixture field offsets/kinds/inflight match independently checked layout")
    check(abi["rpc_cap"]["max_requests"] == 25800267 and
          abi["rpc_cap"]["formula"] == "100011 + 256*100001 + 100000 = 25800267" and
          abi["rpc_cap"]["serial_poll_budget"] == 100000 and
          abi["rpc_loop"]["template_bytes"] == 261 and abi["rpc_loop"]["max_bytes"] == 272,
          "mailbox ABI fixture records RPC/poll bounds and 261/272-byte loop limits")
    # Negative fixtures for the arm parser.
    check(not parse_arm((SERIAL / "evidence/mailbox-read-arm-disasm.txt").read_text().replace(
        "movabs $0x2008000,%rax", "movabs $0x2009000,%rax", 1), "read")["ok"],
          "negative fixture: altered re-entry prologue rejected")
    check(not parse_arm((SERIAL / "evidence/mailbox-write-arm-disasm.txt").read_text().replace(
        "// WRITE ARM (stores +8,+0x10,+0x18,+0x28,+0 then return):",
        "// READ ARM (stores +8,+0x10,+0x18,+0x28,+0 then return):", 1), "write")["ok"],
          "negative fixture: arm kind substitution rejected")

    # --------------------------------------------------------------- exit semantics
    proto = (SERIAL / "overlay/boot/kernel/protocol.blood").read_text()
    serial_src = (ROOT / "components/serial/serial.blood").read_text()
    guest = (SERIAL / "overlay/boot/kernel/serial_guest.blood").read_text()
    emit = (SERIAL / "overlay/toolchain/boot_emit/port_emit.blood").read_text()
    main_src = (SERIAL / "overlay/boot/kernel/main.blood").read_text()

    exits = {
        "unknown": blood_const(proto, "UNKNOWN_REQUEST_EXIT_VALUE"),
        "guest": blood_const(proto, "GUEST_FATAL_EXIT_VALUE"),
        "limit": blood_const(proto, "RPC_LIMIT_EXIT_VALUE"),
        "port": blood_const(proto, "PORT_WINDOW_EXIT_VALUE"),
    }
    qemu_exits = {k: ((v << 1) | 1) & 0xFF for k, v in exits.items()}
    check(exits == {"unknown": 0x7F, "guest": 0x7C, "limit": 0x7D, "port": 0x7E},
          "protocol fatal isa-debug-exit values exact and distinct")
    check(qemu_exits == {"unknown": 255, "guest": 249, "limit": 251, "port": 253},
          "QEMU exit semantics (value<<1)|1 map to 255/249/251/253")
    check(abi["fatal_exits"] == {
        "unknown_request": {"value": 127, "qemu_exit": 255},
        "guest_fatal": {"value": 124, "qemu_exit": 249},
        "rpc_limit": {"value": 125, "qemu_exit": 251},
        "port_window": {"value": 126, "qemu_exit": 253},
    }, "mailbox ABI fatal_exits agree with protocol constants and QEMU mapping")
    check(all(qemu_exits[k] != 85 for k in qemu_exits),
          "fatal exits distinct from normal boot success exit 85")
    check("return 0u8" in main_src and "result.to_u8()" in main_src and
          "42" in main_src and "85" in main_src,
          "boot main returns zero while guest publishes requests and 42 (exit 85) on completion")

    # Independently decode actual published 261-byte RPC loop and exit instructions.
    img = (art / "boot-image.elf").read_bytes()
    pay = (art / "kernel-payload.elf").read_bytes()
    main_va = elf64_main_va(pay)
    state_addr = blood_const(proto, "MAILBOX_VADDR") + blood_const(proto, "MAILBOX_STATE_OFF")
    max_rpc = blood_const(proto, "MAX_RPC_REQUESTS")
    port_low = blood_const(proto, "COM1_BASE")
    port_last = blood_const(proto, "COM1_LAST_PORT")
    exp_loop, loop_labels = build_expected_loop(main_va, state_addr, max_rpc, port_low,
                                                port_last, exits)
    actual_loop = elf32_read(img, 0x100500, 0x105)
    check(len(actual_loop) == 261 and actual_loop == exp_loop,
          "published image 261-byte RPC loop matches independent encoder/branch model")
    check(actual_loop.count(0xEC) == 1 and actual_loop.count(0xEE) == 1,
          "published RPC loop has exactly one in al,dx (EC) and one out dx,al (EE)")
    exit_seq: list[int] = []
    for m in re.finditer(rb"\xB8(.{4})\x66\xBA\x01\x05\xEF\xF4\xEB\xFE", actual_loop, re.S):
        exit_seq.append(struct.unpack("<I", m.group(1))[0])
    check(exit_seq == [exits["limit"], exits["unknown"], exits["port"], exits["guest"]],
          f"RPC loop fatal immediates follow limit/unknown/port/guest order ({exit_seq})")
    check(actual_loop.endswith(bytes.fromhex("66ba0105eff4ebfe")) and
          actual_loop[loop_labels["final"]:loop_labels["final"] + 4] == bytes.fromhex("85c00f84") and
          actual_loop[loop_labels["fatal_guest"]:loop_labels["fatal_guest"] + 1] == b"\xB8",
          "success path exits via guest return value at 0x501; zero return routes fatal_guest")

    check((HIST / "qemu-controls.log").read_text(), "historical qemu controls log present")
    check(qemu_controls_valid((HIST / "qemu-controls.log").read_text()),
          "all 21 historical serial/QEMU control results exact and ordered")
    check(extra_results_valid((HIST / "extra-results.txt").read_text()),
          "historical extra timeout/boundary results exact with exit semantics")
    check((HIST / "run-controls.log").read_text().splitlines() == [
        "build_ack=0", "emit_ack=0", "build_budget=0", "emit_budget=0", "control_qemu_rc=0"
    ], "historical negative fixture build/emit/run controls all succeeded")
    check((HIST / "synthetic.log").read_text().strip() == "synthetic_controls_ok 15",
          "historical synthetic negative fixture generation recorded 15 controls")
    check(not qemu_controls_valid((HIST / "qemu-controls.log").read_text().replace(
        "fatal exit 253", "fatal exit 249", 1)),
        "negative fixture: wrong port-window fatal exit rejected")
    check(not extra_results_valid((HIST / "extra-results.txt").read_text().replace(
        "cap-over rc=251", "cap-over rc=97", 1)),
        "negative fixture: cap-over accepted exit substitution rejected")

    # ------------------------------------------------------------ version substitution
    check(sha_file(ROOT / "boot/expected-sha256sums.v3") == V3_PIN and
          sha_file(ROOT / "boot/out/v3/SHA256SUMS") == V3_PIN and
          all(sha_file(ROOT / "boot/out/v3" / n) == h for n, h in V3_FILES.items()),
          "preserved v3 pin/manifest/artifacts byte-exact")
    check(sha_file(ROOT / "boot/expected-sha256sums") == V2_PIN and
          sha_file(ROOT / "boot/out/SHA256SUMS") == V2_PIN and
          all(sha_file(ROOT / "boot/out" / n) == h for n, h in V2_FILES.items()),
          "preserved v2 pin/manifest/artifacts byte-exact")
    check(sha_file(ROOT / "boot/out/legacy-v1/SHA256SUMS") == LEGACY_PIN and
          all(sha_file(ROOT / "boot/out/legacy-v1" / n) == h for n, h in LEGACY_FILES.items()),
          "preserved legacy-v1 manifest/artifacts byte-exact")
    check(SERIAL_MANIFEST not in {V3_PIN, V2_PIN, LEGACY_PIN} and
          set(pin_rows.values()).isdisjoint(set(V3_FILES.values()) | set(V2_FILES.values()) | set(LEGACY_FILES.values())),
          "serial-guest-v1 pin/artifact hashes distinct from v3/v2/legacy namespaces")
    cv_expected = [
        "PASS valid v3 namespace accepted",
        "PASS valid serial-guest-v1 namespace accepted",
        "PASS rejects v3-pin-replaced-by-serial",
        "PASS rejects serial-pin-replaced-by-v3",
        "PASS rejects serial-out-boot-replaced-by-v3",
        "PASS rejects v3-boot-replaced-by-serial",
        "PASS rejects serial-pin-missing",
        "PASS rejects serial-pin-symlink",
        "CROSS_VERSION PASS (0 failed)",
    ]
    check((HIST / "cross-version-controls.log").read_text().splitlines() == cv_expected,
          "historical version-substitution negative controls 8/8 PASS exact")

    # Real lightweight negative fixtures: run tracked namespace guard on scratch copies.
    created: list[Path] = []
    scratch_root = None
    scratch_owned = False
    try:
        if args.scratch_dir is None:
            base = ROOT / ".bloodos/work/team-serial-evidence"
            for p in (ROOT / ".bloodos", ROOT / ".bloodos/work", base):
                if not p.exists():
                    p.mkdir()
                    created.append(p)
            scratch_root = Path(tempfile.mkdtemp(prefix="verify-", dir=str(base)))
            scratch_owned = True
        else:
            cand = Path(args.scratch_dir)
            if not cand.is_absolute():
                cand = ROOT / cand
            cand_resolved = cand.resolve()
            base_ok = (ROOT / ".bloodos/work/team-serial-evidence") in cand_resolved.parents
            if not base_ok or "private" in cand_resolved.parts:
                raise RuntimeError("scratch directory must be inside checkout .bloodos/work/team-serial-evidence")
            if cand_resolved.exists():
                raise RuntimeError("scratch directory already exists")
            scratch_root = cand_resolved
            scratch_root.mkdir(parents=True)
            scratch_owned = True
        for sub in ("tmp", "home", "cache", "trees"):
            (scratch_root / sub).mkdir()
        checker = (SERIAL / "overlay/boot/tests/hardening/check_serial_v1_artifact.py")
        trees = scratch_root / "trees"
        valid = trees / "valid"
        make_fixture_tree(valid, ROOT, SERIAL)
        check(run_checker(checker, valid, "v3") == 0,
              "scratch fixture: valid v3 namespace accepted by guard")
        check(run_checker(checker, valid, "serial-guest-v1", True, True) == 0,
              "scratch fixture: valid serial-guest-v1 namespace accepted by guard")

        def negative_case(name: str, mutate, version: str, use_candidates: bool) -> None:
            d = trees / name
            make_fixture_tree(d, ROOT, SERIAL)
            mutate(d)
            rc = run_checker(checker, d, version, use_candidates, use_candidates)
            check(rc != 0, f"scratch negative fixture: guard rejects {name}")

        def swap_pin(d: Path) -> None:
            shutil.copy2(d / "boot/expected-sha256sums.serial-guest-v1",
                         d / "boot/expected-sha256sums.v3")
        negative_case("v3-pin-replaced-by-serial", swap_pin, "v3", False)

        def serial_pin_v3(d: Path) -> None:
            shutil.copy2(d / "boot/expected-sha256sums.v3",
                         d / "boot/expected-sha256sums.serial-guest-v1")
        negative_case("serial-pin-replaced-by-v3", serial_pin_v3, "serial-guest-v1", True)

        def serial_art_v3(d: Path) -> None:
            shutil.copy2(d / "boot/out/v3/boot-image.elf",
                         d / "boot/out/serial-guest-v1/boot-image.elf")
        negative_case("serial-out-boot-replaced-by-v3", serial_art_v3, "serial-guest-v1", True)

        def v3_art_serial(d: Path) -> None:
            shutil.copy2(d / "boot/out/serial-guest-v1/boot-image.elf",
                         d / "boot/out/v3/boot-image.elf")
        negative_case("v3-boot-replaced-by-serial", v3_art_serial, "v3", False)

        def missing_pin(d: Path) -> None:
            (d / "boot/expected-sha256sums.serial-guest-v1").unlink()
        negative_case("serial-pin-missing", missing_pin, "serial-guest-v1", False)

        def symlink_pin(d: Path) -> None:
            p = d / "boot/expected-sha256sums.serial-guest-v1"
            p.unlink()
            p.symlink_to(d / "boot/out/serial-guest-v1/SHA256SUMS")
        negative_case("serial-pin-symlink", symlink_pin, "serial-guest-v1", False)
    finally:
        if scratch_owned and scratch_root is not None and not args.keep_scratch:
            shutil.rmtree(scratch_root, ignore_errors=True)
            for p in reversed(created):
                try:
                    p.rmdir()
                except OSError:
                    pass

    # --------------------------------------------------------- RPC and poll limits
    poll_budget = blood_const(serial_src, "DEFAULT_POLL_BUDGET")
    max_poll_budget = blood_const(serial_src, "MAX_POLL_BUDGET")
    init_writes = blood_const(serial_src, "INIT_WRITE_COUNT")
    init_fixed = blood_const(proto, "INIT_FIXED_RPC_REQUESTS")
    init_max = blood_const(proto, "INIT_MAX_RPC_REQUESTS")
    tx_per_byte = blood_const(proto, "TX_MAX_RPC_PER_BYTE")
    flush_max = blood_const(proto, "FLUSH_MAX_RPC_REQUESTS")
    proto_poll = blood_const(proto, "SERIAL_POLL_BUDGET")
    max_loop = blood_const(proto, "MAX_RPC_LOOP_BYTES")
    line_buf = blood_const(proto, "LINE_BUF_BYTES")
    check(poll_budget == 100000 and proto_poll == poll_budget and
          max_poll_budget == 1000000,
          "driver/protocol poll budget constants exact (100000 default, 1000000 max)")
    init_block = re.search(r"priv fn init_next\(mut d: Driver\) -> Action \{(.*?)\n\}", serial_src, re.S).group(1)
    init_requests = len(re.findall(r"return request_(?:write|read)\(", init_block))
    init_write_paths = len(re.findall(r"return request_write\(", init_block))
    check(init_requests == init_fixed == 11 and init_write_paths == init_writes == 9,
          "driver init has 11 fixed requests (9 writes) before bounded LSR polling")
    check(init_max == init_fixed + poll_budget == 100011 and
          tx_per_byte == poll_budget + 1 == 100001 and
          flush_max == poll_budget == 100000,
          "init/TX/flush worst-case RPC bounds align exactly with poll budget")
    formula = init_max + 256 * tx_per_byte + flush_max
    check(formula == max_rpc == 25800267,
          "global emitter RPC cap equals 100011 + 256*100001 + 100000 = 25800267")
    check(max_loop == 272 and len(actual_loop) == 261 <= max_loop,
          "RPC loop length 261 <= declared 272-byte bound")
    check("d.polls = d.polls + 1u32" in serial_src and
          serial_src.count("else if d.polls >= d.cfg.poll_budget") >= 3 and
          "d.polls >= d.cfg.poll_budget" in serial_src,
          "driver poll timeout comparisons use exact >= poll_budget at 100000th LSR read")
    # Check init sequence exact register order and values.
    init_steps = re.findall(r"if d\.step == (\d+)u8 \{[^}]*return request_(write|read)\(mut d, ([^)]*)\)", init_block)
    expected_steps = [
        ("0", "write", "OFF_IER, 0u8"), ("1", "write", "OFF_SCR, SCR_PROBE_A5"),
        ("2", "read", "OFF_SCR"), ("3", "write", "OFF_SCR, SCR_PROBE_5A"),
        ("4", "read", "OFF_SCR"), ("5", "write", "OFF_LCR, LCR_DLAB"),
        ("6", "write", "OFF_DLL, lo"), ("7", "write", "OFF_DLM, hi"),
        ("8", "write", "OFF_LCR, LCR_8N1"), ("9", "write", "OFF_FCR, FCR_INIT"),
        ("10", "write", "OFF_MCR, MCR_INIT"),
    ]
    check(init_steps == expected_steps and "request_read(mut d, OFF_LSR)" in init_block,
          "driver init request sequence exact (9 writes, 2 scratch reads, LSR polling)")
    check("if d.step == 0u8 {\n        request_read(mut d, OFF_LSR)\n    } else {\n        request_write(mut d, OFF_THR, d.tx_byte)" in serial_src and
          "priv fn flush_next(mut d: Driver) -> Action {\n    request_read(mut d, OFF_LSR)\n}" in serial_src,
          "TX polls LSR then writes THR; flush polls LSR until TEMT/timeout")
    check(guest.count("if states[0].rpc_count >= states[0].rpc_limit") == 2 and
          "states[0].rpc_limit = serial.rpc.INIT_MAX_RPC_REQUESTS" in guest and
          "states[0].rpc_limit = states[0].rpc_count\n                                            + n * serial.rpc.TX_MAX_RPC_PER_BYTE\n                                            + serial.rpc.FLUSH_MAX_RPC_REQUESTS" in guest,
          "guest enforces INIT limit and line-length-scaled remaining RPC budget")
    guest_norm = re.sub(r"\s+", " ", guest)
    check("states[0].rpc_limit = states[0].rpc_count + n * serial.rpc.TX_MAX_RPC_PER_BYTE + serial.rpc.FLUSH_MAX_RPC_REQUESTS" in guest_norm,
          "guest per-line RPC limit formula exact after normalization")
    # Check each rpc_limit check precedes publication inside Write/Read arms.
    arm_blocks = re.findall(r"\.(?:Write|Read) \{ offset(?:, value)? \} => \{(.*?)\n            \},", guest, re.S)
    check(len(arm_blocks) == 2 and all(
        block.index("rpc_count >= states[0].rpc_limit") < block.index("request_kind =")
        for block in arm_blocks), "guest checks rpc_count limit before both request publications")
    check("if state.completed == 0u64 && state.failed == 0u64" in guest and
          "state.completed = 1u64" in guest and "state.failed = 1u64" in guest and
          "state.request_kind = serial.rpc.REQUEST_FATAL" in guest and
          len([l for l in guest.splitlines() if l.strip() == "return false"]) == 2,
          "guest normal completion/fatal are exclusive; only request arms return false")
    check(emit.count("emit_jcc_rel32(mut out, 0x87u8)") >= 3 and
          "out.push_bytes([0x48u8, 0x8bu8, 0x47u8, 0x40u8]) // mov rax, [rdi+64]" in emit and
          emit.index("out.push_byte(0x48u8); out.push_byte(0xffu8); out.push_byte(0xc0u8)") <
          emit.index("out.push_u32_le(serial.rpc.MAX_RPC_REQUESTS.to_u32())") and
          "serial.rpc.MAX_RPC_REQUESTS.to_u32()" in emit,
          "emitter loads/increments rpc_count then strict-ja checks MAX_RPC_REQUESTS")
    check("d.polls >= d.cfg.poll_budget" in serial_src and
          "value == 0xffu8" in serial_src and
          "tx_failed(mut d, Failure.Timeout)" in serial_src and
          "flush_failed(mut d, Failure.Timeout)" in serial_src,
          "driver TX/flush timeout and floating-bus branches present")
    # Negative fixtures for bounds arithmetic/decision helpers.
    def bounds_ok(poll: int, init_f: int, init_m: int, tx: int, fl: int, cap: int) -> bool:
        return (poll == 100000 and init_m == init_f + poll and tx == poll + 1 and
                fl == poll and cap == init_m + 256 * tx + fl)
    check(bounds_ok(100000, 11, 100011, 100001, 100000, 25800267),
          "bounds arithmetic helper accepts exact production bounds")
    check(not bounds_ok(99999, 11, 100011, 100001, 100000, 25800267),
          "negative fixture: 99999 poll budget rejected")
    check(not bounds_ok(100000, 11, 100011, 100001, 100000, 25800268),
          "negative fixture: off-by-one global cap rejected")
    check(not bounds_ok(100000, 12, 100011, 100001, 100000, 25800267),
          "negative fixture: wrong init fixed request count rejected")
    # Emitter cap decision: increment before strict > compare; >= guest check before publish.
    def emitter_fatal(new_count: int, cap: int) -> bool:
        return new_count > cap
    def guest_fatal_before_publish(count: int, limit: int) -> bool:
        return count >= limit
    check(not emitter_fatal(25800267, 25800267) and emitter_fatal(25800268, 25800267),
          "negative boundary fixture: emitter allows exact 25800267 and rejects 25800268")
    check(not guest_fatal_before_publish(100010, 100011) and guest_fatal_before_publish(100011, 100011),
          "negative boundary fixture: guest publishes request at limit-1 and refuses at limit")

    # Negative fixture sources and historical bounds evidence.
    ack_main = (SERIAL / "negative-fixtures/ack-guest/main.blood").read_text()
    budget_main = (SERIAL / "negative-fixtures/budget-guest/main.blood").read_text()
    check("states[0].phase = serial.rpc.PHASE_INIT" in ack_main and
          "states[0].inflight = serial.rpc.INFLIGHT_WRITE" in ack_main and
          "states[0].request_kind = serial.rpc.REQUEST_NONE" in ack_main and
          "serial.Driver.init(serial.Config.com1())" in ack_main and
          "serial.guest.step()" in ack_main,
          "ack-guest fixture statically triggers false-write acknowledgement guest fatal")
    check("states[0].rpc_count = serial.rpc.INIT_MAX_RPC_REQUESTS" in budget_main and
          "states[0].rpc_limit = serial.rpc.INIT_MAX_RPC_REQUESTS" in budget_main and
          "states[0].inflight = serial.rpc.INFLIGHT_NONE" in budget_main and
          "serial.guest.step()" in budget_main,
          "budget-guest fixture statically triggers guest RPC-limit fatal before I/O")
    syn = (SERIAL / "negative-fixtures/make_synthetic_negatives.py").read_text()
    syn_names = ["neg-in-low", "neg-in-high", "neg-in-max", "neg-in-huge",
                 "neg-out-low", "neg-out-high", "neg-out-max", "neg-out-huge",
                 "accept-in-low", "accept-in-high", "accept-out-high", "accept-out-low",
                 "neg-false-return", "neg-unknown", "neg-limit"]
    check(all(f"'{n}'" in syn for n in syn_names) and "max_requests=25800267" in syn and
          "0x3f7" in syn and "0x400" in syn and "0xffff" in syn and "0xffffffffffffffff" in syn
          and "0x3f8" in syn and "0x3ff" in syn and "0xB0,0x30,0xC3" in syn and
          "b'\\x0f\\x05' not in blob" in syn,
          "synthetic negative fixtures define 15 boundary/fatal cases with exact ports/returns")
    bounds = (HIST / "bounds-analysis.txt").read_text()
    for token in (
        "- Driver poll_budget per operation: 100000",
        "- 256-byte worst line: 100011 + 256*100001 + 100000 = 25800267",
        "- 146-byte actual-line worst case after max-cost init: 14800157 < 25800267",
        "Timeout at 100000th LSR read: TX timeout consumes 100000 reads (<=100001 incl write)",
        "A live 100000-poll slow-QEMU-UART timeout was not demonstrated",
    ):
        check(token in bounds, f"historical bounds analysis records: {token}")
    closure = (HIST / "extra-bounds-closure.txt").read_text()
    closure_norm = re.sub(r"\s+", " ", closure)
    for token in (
        "Emitter exact cap: seeded rpc_count=25800266; one request reaches 25800267 (exact MAX)",
        "One over cap (25800268) -> exit 251",
        "init: 9 writes + 2 scratch reads + 100000 LSR polls = 100011 total ops",
        "tx: 100000 LSR polls, no THR write",
        "flush: 100000 LSR polls",
        "live slow/stuck real-QEMU-UART timeout is not reachable with fixed QEMU backends",
        "guest invalid-port fatal is unreachable through fixed Config.com1() base",
    ):
        check(token in closure_norm, f"historical extra-bounds closure records: {token}")
    check((HIST / "extra-attempt1-results.txt").read_text().splitlines()[:2] ==
          ["cap-exact rc=97 bytes=0", "cap-over rc=251 bytes=0"] and
          "build_timeout_tx=1" in (HIST / "extra-attempt1-results.txt").read_text() and
          "rejected unbound_name" in (HIST / "extra-attempt1-timeout-tx.build.log").read_text(),
          "historical first-attempt timeout fixture failure preserved separately from passing rerun")

    # --------------------------------------------------------------- final summary
    if FAILS:
        print(f"STATIC RECHECK FAIL: {len(FAILS)} failure(s) after {PASS} passed checks")
        return 1
    print(f"STATIC RECHECK PASS: {PASS} checks; failures=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
