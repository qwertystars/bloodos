#!/usr/bin/env python3
"""Deferred gated disassembly verifier (review-hardened) for boot/vfs-guest-v1.

Runs only after a gated build/emit (before QEMU). Verifies decoded instruction
boundaries contain no syscall, raw 0f05 bytes are not decoded instructions,
stack frames/reserves/probe loops fit the unchanged v3 stack, no whole-Vfs copy
loop remains reachable, and control flow/copy forms are resolved fail-closed.

Mutation-hardened vs the frozen checker:
- parses every stack reservation/probe loop in a function (not just first 32
  instructions and not just the prologue), with outgoing call-site reserves
  included in the reachable stack upper bound;
- rejects unrecognized stack-probe/rsp-manipulation patterns instead of
  silently returning small/zero frame sizes;
- rejects unresolved/indirect/tail control transfers from reachable functions
  except recognized noreturn `mov edi, imm32; ud2` trap stubs;
- rejects repeated string copy instructions (`rep movs*`/`movs*`) in reachable
  functions;
- broadens constant-count copy-loop detection (counter/pointer step variants,
  larger window, width inference) and records hazards.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

INSN_RE = re.compile(
    r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s)+)\s*(.*?)\s*$"
)
HEX_TARGET_RE = re.compile(r"(?:0x)?([0-9a-f]{4,16})\b")


class VerifyError(Exception):
    pass


def parse_instructions(dis_text: str):
    insns = []
    for line in dis_text.splitlines():
        m = INSN_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = [int(x, 16) for x in m.group(2).split()]
        asm = m.group(3).strip()
        if not asm:
            continue
        insns.append({"addr": addr, "raw": raw, "asm": asm})
    return insns


def norm_asm(asm: str) -> str:
    return re.sub(r"\s+", "", asm)


def is_prologue(insns, idx):
    if idx + 1 >= len(insns):
        return False
    return (norm_asm(insns[idx]["asm"]).startswith("push%rbp")
            and norm_asm(insns[idx + 1]["asm"]).startswith("mov%rsp,%rbp"))


def split_functions(insns):
    starts = [i for i in range(len(insns)) if is_prologue(insns, i)]
    functions = []
    for n, idx in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(insns)
        functions.append({
            "addr": insns[idx]["addr"],
            "start_idx": idx,
            "end_idx": end,
            "body": insns[idx:end],
        })
    return functions


def parse_target(asm: str):
    m = HEX_TARGET_RE.search(asm)
    return int(m.group(1), 16) if m else None


def is_indirect_transfer(asm: str) -> bool:
    a = norm_asm(asm)
    return bool(re.match(r"^(call|jmp)(l|q)?\*", a))


def parse_direct_transfer(asm: str):
    """Return (kind, target) for direct call/jmp; kind None if not direct."""
    a = norm_asm(asm)
    m = re.match(r"^(call|jmp)(l|q)?(0x[0-9a-f]+|[0-9a-f]{4,16})$", a)
    if m:
        t = m.group(3)
        return m.group(1), int(t, 16)
    return None, None


def is_trap_stub_bytes(data) -> bool:
    """Recognize compiler freestanding noreturn trap stubs: `bf imm32; 0f 0b`."""
    if data is None or len(data) < 7:
        return False
    return data[0] == 0xBF and data[5] == 0x0F and data[6] == 0x0B


def is_probe_start(insn):
    a = norm_asm(insn["asm"])
    m = re.match(r"^mov(?:abs)?\$0x([0-9a-f]+),%r11$", a)
    return int(m.group(1), 16) if m else None


def looks_like_probe_start(body, i):
    if i + 1 >= len(body):
        return False
    if is_probe_start(body[i]) is None:
        return False
    return norm_asm(body[i + 1]["asm"]) == "sub$0x1000,%rsp"


def parse_probe_at(body, i):
    """Parse an exact compiler x64_reserve probe loop at body[i].

    Returns (total_bytes, next_index) or None. Compiler shape:
      mov/movabs $FULL,%r11   (FULL multiple of 0x1000, >= 0x1000)
    L: sub $0x1000,%rsp
       mov %r11,(%rsp)
       sub $0x1000,%r11
       jne L
       [sub $TAIL,%rsp; mov %r11,(%rsp)]
    """
    full = is_probe_start(body[i])
    if full is None:
        return None
    if i + 4 >= len(body):
        raise VerifyError(
            f"truncated stack probe at {body[i]['addr']:#x}")
    if full < 0x1000 or full % 0x1000 != 0:
        raise VerifyError(
            f"invalid stack probe size {full:#x} at {body[i]['addr']:#x}")
    loop_addr = body[i + 1]["addr"]
    if norm_asm(body[i + 1]["asm"]) != "sub$0x1000,%rsp":
        raise VerifyError(
            f"unrecognized stack probe step at {body[i + 1]['addr']:#x}")
    if norm_asm(body[i + 2]["asm"]) != "mov%r11,(%rsp)":
        raise VerifyError(
            f"stack probe loop lacks rsp touch at {body[i + 2]['addr']:#x}")
    if norm_asm(body[i + 3]["asm"]) != "sub$0x1000,%r11":
        raise VerifyError(
            f"unrecognized stack probe counter at {body[i + 3]['addr']:#x}")
    jasm = norm_asm(body[i + 4]["asm"])
    if not jasm.startswith("jne"):
        raise VerifyError(
            f"stack probe loop lacks jne back-edge at {body[i + 4]['addr']:#x}")
    tgt = parse_target(body[i + 4]["asm"])
    if tgt != loop_addr:
        raise VerifyError(
            f"stack probe back-edge {tgt!r} != loop {loop_addr:#x}")
    total = full
    j = i + 5
    m = re.match(r"^sub\$0x([0-9a-f]+),%rsp$", norm_asm(body[j]["asm"])) \
        if j < len(body) else None
    if m:
        tail = int(m.group(1), 16)
        if tail <= 0 or tail >= 0x1000:
            raise VerifyError(
                f"invalid stack probe tail {tail:#x} at {body[j]['addr']:#x}")
        total += tail
        j += 1
        if j >= len(body) or norm_asm(body[j]["asm"]) != "mov%r11,(%rsp)":
            raise VerifyError(
                f"stack probe tail lacks rsp touch at {body[i]['addr']:#x}")
        j += 1
    return total, j


def _touches_rsp(asm: str) -> bool:
    a = norm_asm(asm)
    return bool(re.search(r"%rsp(?:[,)]|$)", a))


def analyze_frame(body):
    """Return (frame_bytes, details) for one function body; fail closed on unknown rsp ops."""
    if len(body) < 2 or not is_prologue(body, 0):
        raise VerifyError(
            f"function at {body[0]['addr']:#x} lacks push rbp/mov rsp,rbp prologue")
    i = 2
    frame = 0
    outgoing = 0
    max_outgoing = 0
    reserves = []
    if i < len(body):
        total, nxt = parse_probe_at(body, i) if looks_like_probe_start(body, i) \
            else (None, i)
        if total is not None:
            frame = total
            reserves.append({"at": hex(body[i]["addr"]), "bytes": total,
                             "kind": "prologue_probe"})
            i = nxt
        else:
            m = re.match(r"^sub\$0x([0-9a-f]+),%rsp$", norm_asm(body[i]["asm"]))
            if m:
                val = int(m.group(1), 16)
                if val >= 0x1000:
                    raise VerifyError(
                        f"unprobed large stack reserve {val:#x} at {body[i]['addr']:#x}")
                frame = val
                reserves.append({"at": hex(body[i]["addr"]), "bytes": val,
                                 "kind": "prologue"})
                i += 1
    while i < len(body):
        ins = body[i]
        a = norm_asm(ins["asm"])
        if looks_like_probe_start(body, i):
            total, nxt = parse_probe_at(body, i)
            outgoing += total
            max_outgoing = max(max_outgoing, outgoing)
            reserves.append({"at": hex(ins["addr"]), "bytes": total,
                             "kind": "outgoing_probe"})
            i = nxt
            continue
        m = re.match(r"^sub\$0x([0-9a-f]+),%rsp$", a)
        if m:
            val = int(m.group(1), 16)
            if val >= 0x1000:
                raise VerifyError(
                    f"unprobed large stack reserve {val:#x} at {ins['addr']:#x}")
            outgoing += val
            max_outgoing = max(max_outgoing, outgoing)
            reserves.append({"at": hex(ins["addr"]), "bytes": val,
                             "kind": "outgoing"})
            i += 1
            continue
        m = re.match(r"^add\$0x([0-9a-f]+),%rsp$", a)
        if m:
            outgoing = max(0, outgoing - int(m.group(1), 16))
            i += 1
            continue
        if a == "mov%rbp,%rsp":
            outgoing = 0
            i += 1
            continue
        if a.startswith("pop%rbp") or a.startswith("pop%r"):
            if a != "pop%rbp":
                raise VerifyError(
                    f"unrecognized pop affecting rsp at {ins['addr']:#x}: {ins['asm']}")
            i += 1
            continue
        if a.startswith("push"):
            raise VerifyError(
                f"unrecognized push affecting rsp at {ins['addr']:#x}: {ins['asm']}")
        if a.startswith(("lea", "and", "or", "xor", "mov", "add", "sub",
                         "xchg", "enter", "leave")) and _touches_rsp(ins["asm"]):
            # Any remaining direct rsp write (including lea/mov(add) to rsp) fails closed.
            if a in ("leaver",):
                i += 1
                continue
            dest_is_rsp = a.endswith(",%rsp") or a.startswith(("sub$,", "add$,"))
            if dest_is_rsp or re.search(r",%rsp$", a):
                raise VerifyError(
                    f"unrecognized rsp manipulation at {ins['addr']:#x}: {ins['asm']}")
        i += 1
    return frame + max_outgoing, {
        "frame_bytes": frame,
        "max_outgoing_stack_bytes": max_outgoing,
        "reserves": reserves,
    }


def frame_bytes(body):
    return analyze_frame(body)[0]


def _width_from_asm(asm: str, mem_reg: str = "") -> int:
    """Infer memory transfer width from the AT&T source operand width.

    Sign/zero-extending mnemonics encode source width before the destination
    suffix (`movzbl`, `movzbq`, `movswl`, `movslq`, ...), while plain moves use
    the single suffix (`movb`, `movl`, `movq`). Treating `movzbl` as 8 bytes
    would inflate byte loops (e.g. 128 B -> false 1024 B); separately, outer
    loop constants overwritten before inner loops inflate qword loops
    (e.g. 64 -> false 512 B). Any concrete maximum must be derived from the
    actual emitted payload artifact (the frozen prior evidence records the
    historical 1024 B figure; the prior payload ELF is not shipped here).
    """
    a = norm_asm(asm)
    m = re.match(r"^(?:rep[a-z]*)?(?:mov|stos|lods|scas)[sz]?([bwlq])", a)
    if m:
        width = {"b": 1, "w": 2, "l": 4, "q": 8}[m.group(1)]
        # For sign/zero extends the first suffix after mov is the source width.
        if re.match(r"^mov[sz][bwlq]", a):
            return width
        return width
    if re.match(r"^(?:mov|lods|scas|stos)", a):
        if "%e" in mem_reg or re.search(r"%e[a-z0-9]+", a):
            return 4
        return 8
    if "%e" in mem_reg or re.search(r"%e[a-z0-9]+", a):
        return 4
    return 8


def copy_loops(body, min_bytes=1):
    """Detect constant-count copy loops, including counter/step variants."""
    loops = []
    n = len(body)
    addr_to_idx = {ins["addr"]: i for i, ins in enumerate(body)}
    for i, ins in enumerate(body):
        a = norm_asm(ins["asm"])
        m = re.match(r"^mov(?:abs)?\$0x([0-9a-f]+),%(?:r|e)([a-z0-9]+)$", a)
        if not m:
            continue
        count = int(m.group(1), 16)
        if count == 0:
            continue
        counter = "%" + ("e" if "%e" in a else "r") + m.group(2)
        # Find the nearest backward conditional/unconditional branch within 64 insns.
        loop = None
        for j in range(i + 1, min(n, i + 25)):
            ja = norm_asm(body[j]["asm"])
            if not re.match(r"^j(?!mp)[a-z]+|^jmp", ja):
                continue
            tgt = parse_target(body[j]["asm"])
            if tgt is None:
                continue
            tgt_i = addr_to_idx.get(tgt)
            if tgt_i is not None and i < tgt_i <= j:
                loop = (tgt_i, j)
                break
        if loop is None:
            continue
        tgt_i, j = loop
        # The constant must still be live at loop entry: reject if the counter
        # (or its 32-bit alias) is overwritten between the assignment and loop
        # target. This prevents outer loop constants being charged to inner
        # loops (previously 64 -> false 512 B maxima; the historical 1024 B
        # maxima came from the separate movzbl width misinference above).
        alias = ("%r" + counter[2:]) if counter.startswith("%e") \
            else ("%e" + counter[2:]) if counter.startswith("%r") else counter
        overwritten = False
        for prior in body[i + 1:tgt_i]:
            pa = norm_asm(prior["asm"])
            if re.match(r"^(?:mov|movabs|lea|add|sub|xor|and|or|pop|inc|dec|"
                        r"imul|shl|shr|sar|not|neg)", pa) and (
                    pa.endswith(counter) or pa.endswith(alias)):
                overwritten = True
                break
        if overwritten:
            continue
        seg = body[tgt_i:j + 1]
        asms = [norm_asm(x["asm"]) for x in seg]
        has_load = any(re.search(r"mov(?:zx|sx)?[a-z]*\(%r[0-9a-z]+", x)
                       for x in asms)
        has_store = any(re.search(r"mov[a-z]*%r[0-9a-z]+,\(%r[0-9a-z]+", x)
                        for x in asms)
        has_step = any(re.search(r"(?:lea|add|sub)[^,]*\(%r[0-9a-z]+|add\$0x8,%r|lea0x8\(%r",
                                 x) for x in asms)
        # Counter must be the same register assigned the constant; allow r/e alias.
        cre = re.escape(counter)
        if counter.startswith("%e"):
            cre_alt = re.escape("%r" + counter[2:])
        elif counter.startswith("%r"):
            cre_alt = re.escape("%e" + counter[2:])
        else:
            cre_alt = cre
        dec_pat = re.compile(
            rf"^(?:lea-0x1\((%{cre[1:]}|%{cre_alt[1:]})\),(%{cre[1:]}|%{cre_alt[1:]})|"
            rf"sub\$0x1,(%{cre[1:]}|%{cre_alt[1:]})|"
            rf"dec(%{cre[1:]}|%{cre_alt[1:]}))$")
        has_dec = any(dec_pat.match(x) for x in asms)
        if has_load and has_store and has_step and has_dec:
            load_asm = next(x["asm"] for x in seg
                            if re.search(r"mov(?:zx|sx)?[a-z]*\(%r", norm_asm(x["asm"])))
            width = _width_from_asm(load_asm)
            nbytes = count * width
            if nbytes >= min_bytes:
                loops.append({"at": hex(ins["addr"]), "count": count,
                              "bytes": nbytes, "kind": "constant_loop"})
    return loops


def string_copy_hazards(body):
    hazards = []
    for ins in body:
        a = norm_asm(ins["asm"])
        if re.match(r"^(rep|repe|repne|repz|repnz)?(movs[blwq]?|stos[blwq]?)", a):
            hazards.append({"at": hex(ins["addr"]), "asm": ins["asm"]})
        elif re.match(r"^movs[blwq]$", a) or re.match(r"^movs[bwlq]\(%", a):
            hazards.append({"at": hex(ins["addr"]), "asm": ins["asm"]})
    return hazards


def find_syscalls(insns):
    bad = []
    for ins in insns:
        if re.search(r"\bsyscall\b", ins["asm"]):
            bad.append(hex(ins["addr"]))
        elif ins["raw"][:2] == [0x0F, 0x05]:
            bad.append(hex(ins["addr"]))
    return bad


def check_raw_syscalls(payload: bytes, segs, starts):
    raw_hits = []
    for s in segs:
        if (s["flags"] & 1) == 0:
            continue
        lo = s["offset"]
        hi = min(len(payload) - 1, lo + s["filesz"] - 1)
        for i in range(lo, hi):
            if payload[i] == 0x0F and payload[i + 1] == 0x05:
                va = s["vaddr"] + (i - lo)
                if va in starts:
                    raise VerifyError(f"decoded 0f05 syscall at {va:#x}")
                raw_hits.append(hex(va))
    return raw_hits


def elf_sections(payload: bytes):
    assert payload[:4] == b"\x7fELF" and payload[4] == 2 and payload[5] == 1
    shoff = struct.unpack_from("<Q", payload, 40)[0]
    shents, shnum = struct.unpack_from("<HH", payload, 58)
    secs = []
    for i in range(shnum):
        o = shoff + i * shents
        name, typ, flags, addr, off, size, link, info, align, entsize = \
            struct.unpack_from("<IIQQQQIIQQ", payload, o)
        secs.append({"addr": addr, "off": off, "size": size, "flags": flags})
    return secs


def read_vaddr(payload: bytes, secs, va: int, n: int):
    for s in secs:
        if s["addr"] <= va < s["addr"] + s["size"] and s["off"]:
            fo = s["off"] + (va - s["addr"])
            if fo + n <= len(payload):
                return payload[fo:fo + n]
    return None


def elf_layout(payload: bytes):
    e_entry = struct.unpack_from("<Q", payload, 24)[0]
    phoff = struct.unpack_from("<Q", payload, 32)[0]
    phent, phnum = struct.unpack_from("<HH", payload, 54)
    segs = []
    for i in range(phnum):
        o = phoff + i * phent
        p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", payload, o)
        if p_type == 1:
            if (p_flags & 2) != 0:
                raise VerifyError("payload has writable PT_LOAD")
            if (p_flags & 3) == 3:
                raise VerifyError("payload has W+X PT_LOAD")
            segs.append({
                "flags": p_flags, "offset": p_off, "vaddr": p_vaddr,
                "filesz": p_filesz, "memsz": p_memsz,
            })
    if not segs:
        raise VerifyError("payload has no PT_LOAD")
    return e_entry, segs


def analyze_text(dis_text: str, limits: dict, e_entry: int,
                 read_mem=None, do_raw_check=False,
                 payload: bytes = b"", segs=None):
    """Analyze disassembly text with optional memory lookup for indirect GOT calls.

    `read_mem(addr, n)` returns bytes for GOT resolution; trap stubs are recognized
    from `read_mem(target, 7)`.
    """
    insns = parse_instructions(dis_text)
    if not insns:
        raise VerifyError("objdump produced no decoded instructions")
    decoded_syscalls = find_syscalls(insns)
    if decoded_syscalls:
        raise VerifyError(f"decoded syscall instruction(s): {decoded_syscalls}")
    starts_set = {i["addr"] for i in insns}
    raw_hits = []
    if payload and segs:
        raw_hits = check_raw_syscalls(payload, segs, starts_set)

    funcs = split_functions(insns)
    if not funcs:
        raise VerifyError("no function prologues decoded")
    starts_sorted = [f["addr"] for f in funcs]
    fmaps = {f["addr"]: f for f in funcs}
    frames = {}
    frame_details = {}
    loops = {}
    hazards = {}
    for f in funcs:
        a = f["addr"]
        fb, details = analyze_frame(f["body"])
        frames[a] = fb
        frame_details[a] = details
        lp = copy_loops(f["body"], 1)
        if lp:
            loops[a] = lp
        sh = string_copy_hazards(f["body"])
        if sh:
            hazards[a] = sh

    def owner(addr):
        pos = bisect.bisect_right(starts_sorted, addr) - 1
        return starts_sorted[pos] if pos >= 0 else None

    # Locate main as direct call target from ELF entry.
    main_va = None
    for i, ins in enumerate(insns):
        if ins["addr"] == e_entry:
            for w in insns[i:i + 12]:
                kind, cand = parse_direct_transfer(w["asm"])
                if kind == "call" and cand in fmaps:
                    main_va = cand
                    break
            break
    if main_va is None:
        raise VerifyError("cannot locate main called from ELF entry")

    # Resolve control transfers from reachable functions only; fail closed on
    # indirect unresolved targets (except recognized noreturn trap stubs).
    callmap = {a: set() for a in starts_sorted}
    trap_calls = []
    indirect_sites = []
    unreachable_edges_ignored = 0

    def resolve_transfer(ins, frm):
        a = ins["asm"]
        if not (a.startswith("call") or a.startswith("jmp")):
            return None
        if is_indirect_transfer(a):
            if "#" in a and read_mem is not None:
                gm = re.search(r"#\s*0x([0-9a-f]+)", a)
                if gm:
                    raw = read_mem(int(gm.group(1), 16), 8)
                    if raw and len(raw) == 8:
                        tgt = struct.unpack("<Q", raw)[0]
                        return ("call" if a.startswith("call") else "jmp", tgt)
            raise VerifyError(
                f"unresolved indirect transfer at {ins['addr']:#x}: {a}")
        kind = "call" if a.startswith("call") else "jmp"
        _, tgt = parse_direct_transfer(a)
        if tgt is None:
            # Direct call with symbol suffix or other form: take first hex target.
            if kind == "call":
                tgt = parse_target(a)
            else:
                # conditional/loop jmp has no direct target parse? handled below
                return None
        if tgt is None:
            raise VerifyError(f"cannot resolve transfer at {ins['addr']:#x}: {a}")
        return (kind, tgt)

    reachable = set()
    queue = [main_va]
    while queue:
        f = queue.pop()
        if f in reachable:
            continue
        reachable.add(f)
        fb = fmaps[f]
        f_range = (fb["addr"], fb["end_idx"])
        for ins in fb["body"]:
            a = ins["asm"]
            if not (a.startswith("call") or a.startswith("jmp")):
                continue
            an = norm_asm(a)
            # Conditional jumps and intra-function branches are local.
            if an.startswith("j") and not an.startswith("jmp"):
                continue
            kind, tgt = resolve_transfer(ins, f)
            if tgt is None:
                continue
            if kind == "jmp":
                # Local unconditional jump inside same function is fine.
                if fb["addr"] <= tgt < insns[fb["end_idx"] - 1]["addr"] + 1:
                    continue
            if tgt in fmaps:
                callmap[f].add(tgt)
                queue.append(tgt)
                continue
            if read_mem is not None and is_trap_stub_bytes(read_mem(tgt, 7)):
                trap_calls.append(hex(tgt))
                continue
            raise VerifyError(
                f"reachable {kind} at {ins['addr']:#x} targets unknown/non-prologue "
                f"address {tgt:#x}")

    # Record unresolved transfers only in unreachable code for audit visibility.
    for f in starts_sorted:
        if f in reachable:
            continue
        for ins in fmaps[f]["body"]:
            a = ins["asm"]
            if not (a.startswith("call") or a.startswith("jmp")):
                continue
            if is_indirect_transfer(a):
                unreachable_edges_ignored += 1

    reachable_hazards = []
    for f in sorted(reachable):
        for h in hazards.get(f, []):
            reachable_hazards.append({"function": hex(f), **h})
    if reachable_hazards:
        raise VerifyError(
            f"reachable string-copy instruction(s) require explicit bound: {reachable_hazards[:4]}")

    # Call depth over reachable acyclic graph; cycles fail closed.
    state = {}
    memo = {}

    def depth(f):
        if state.get(f) == 1:
            raise VerifyError(f"cyclic call graph involving {f:#x}")
        if f in memo:
            return memo[f]
        state[f] = 1
        best_total = frames[f]
        best_path = [f]
        for c in sorted(callmap.get(f, ())):
            d, path = depth(c)
            if frames[f] + d > best_total:
                best_total = frames[f] + d
                best_path = [f] + path
        state[f] = 2
        memo[f] = (best_total, best_path)
        return memo[f]

    total, path = depth(main_va)
    reach_frames = {hex(f): frames[f] for f in sorted(reachable)}
    max_frame = max(frames.values()) if frames else 0
    max_reach_frame = max(frames[f] for f in reachable)
    copy_loops_all = []
    for f, lp in sorted(loops.items()):
        for item in lp:
            copy_loops_all.append({
                "function": hex(f), "reachable": f in reachable, **item,
            })
    reachable_copy_max = max(
        [c["bytes"] for c in copy_loops_all if c["reachable"]] or [0])
    all_copy_max = max([c["bytes"] for c in copy_loops_all] or [0])

    limit_frame = limits["max_reachable_frame_bytes"]
    limit_sum = limits["max_reachable_stack_sum_bytes"]
    limit_copy = limits.get("max_copy_loop_bytes", 4096)
    whole_min = limits.get("whole_vfs_copy_min_bytes", 17856)
    if max_reach_frame > limit_frame:
        raise VerifyError(
            f"reachable frame {max_reach_frame} B exceeds limit {limit_frame} B")
    upper = total + 16 * (len(path) - 1)
    if upper > limit_sum:
        raise VerifyError(
            f"reachable stack depth upper bound {upper} B exceeds limit {limit_sum} B")
    if reachable_copy_max > limit_copy:
        raise VerifyError(
            f"reachable copy loop {reachable_copy_max} B exceeds limit {limit_copy} B")
    whole_reach = [c for c in copy_loops_all
                   if c["reachable"] and c["bytes"] >= whole_min]
    if whole_reach:
        raise VerifyError(f"reachable whole-Vfs copy loop(s): {whole_reach}")

    return {
        "schema": 2,
        "entry": hex(e_entry),
        "main": hex(main_va),
        "function_count": len(funcs),
        "reachable_function_count": len(reachable),
        "reachable_functions": [hex(f) for f in sorted(reachable)],
        "frames": {hex(k): v for k, v in sorted(frames.items())},
        "reachable_frames": reach_frames,
        "frame_details": {hex(k): v for k, v in sorted(frame_details.items())},
        "max_frame_bytes": max_frame,
        "max_reachable_frame_bytes": max_reach_frame,
        "max_outgoing_stack_bytes": max(
            [frame_details[f]["max_outgoing_stack_bytes"] for f in reachable] or [0]),
        "reachable_stack_path": [hex(x) for x in path],
        "reachable_stack_path_frames": [frames[x] for x in path],
        "estimated_call_overhead_bytes": 16 * (len(path) - 1),
        "reachable_stack_sum_upper_bound_bytes": upper,
        "cyclic_call_edges_skipped": False,
        "copy_loops": copy_loops_all,
        "max_reachable_copy_loop_bytes": reachable_copy_max,
        "max_all_copy_loop_bytes": all_copy_max,
        "string_copy_hazards": [],
        "unresolved_indirect_calls": [],
        "trap_stub_calls": sorted(set(trap_calls)),
        "unreachable_indirect_edges_ignored": unreachable_edges_ignored,
        "decoded_syscall_instructions": 0,
        "raw_0f05_noninstruction_offsets": raw_hits,
        "limits": limits,
        "pass": True,
    }


def analyze(payload_path: Path, limits: dict):
    payload = payload_path.read_bytes()
    e_entry, segs = elf_layout(payload)
    secs = elf_sections(payload)
    dis = subprocess.check_output(
        ["objdump", "-d", str(payload_path)], text=True)

    def read_mem(va, n):
        return read_vaddr(payload, secs, va, n)

    report = analyze_text(dis, limits, e_entry, read_mem=read_mem,
                          do_raw_check=True, payload=payload, segs=segs)
    report["payload"] = payload_path.name
    report["payload_sha256"] = hashlib.sha256(payload).hexdigest()
    return report


def main(argv):
    if len(argv) != 4:
        print("usage: check_disassembly.py PAYLOAD OUT_JSON LIMITS_JSON", file=sys.stderr)
        return 2
    payload = Path(argv[1])
    out = Path(argv[2])
    limits = json.loads(Path(argv[3]).read_text())["disassembly_limits"]
    try:
        report = analyze(payload, limits)
    except VerifyError as exc:
        print(f"check_disassembly: FAIL: {exc}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"check_disassembly: PASS functions={report['function_count']} "
          f"reachable={report['reachable_function_count']} "
          f"max_reach_frame={report['max_reachable_frame_bytes']} "
          f"stack_upper={report['reachable_stack_sum_upper_bound_bytes']} "
          f"max_copy_loop={report['max_reachable_copy_loop_bytes']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
