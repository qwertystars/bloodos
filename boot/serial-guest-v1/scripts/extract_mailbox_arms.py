#!/usr/bin/env python3
"""Extract independently identified Write and Read mailbox publication arms from objdump."""
from __future__ import annotations
import re, sys
from pathlib import Path

def parse(lines):
    stack = {}
    last_rax = None
    pending_off = None
    stores = []
    for idx, line in enumerate(lines):
        m = re.search(r"movabs \$0x([0-9a-fA-F]+),%rax", line)
        if m:
            last_rax = int(m.group(1), 16)
        m = re.search(r"mov\s+%rax,-0x([0-9a-fA-F]+)\(%rbp\)", line)
        if m:
            stack[int(m.group(1), 16)] = last_rax
        m = re.search(r"mov\s+-0x([0-9a-fA-F]+)\(%rbp\),%r10", line)
        if m:
            last_rax = stack.get(int(m.group(1), 16))
        m = re.search(r"lea\s+0x([0-9a-fA-F]+)\(%r11\),%r11", line)
        if m:
            pending_off = int(m.group(1), 16)
        if re.search(r"mov\s+%r10,\(%r11\)", line):
            stores.append((idx, pending_off if pending_off is not None else 0, last_rax))
            pending_off = None
    return stores

def main():
    if len(sys.argv) != 4:
        print("usage: extract_mailbox_arms.py DISASM READ_OUT WRITE_OUT", file=sys.stderr)
        return 2
    dis, read_out, write_out = map(Path, sys.argv[1:])
    lines = dis.read_text().splitlines()
    stores = parse(lines)
    # Find groups (offset sequence 8, 0x10, 0x18, 0x28, 0) ending at offset 0.
    groups = {}
    for end, (li, off, val) in enumerate(stores):
        if off != 0 or val not in (1, 2):
            continue
        need = [(8, None), (0x10, None), (0x18, None), (0x28, 1 if val == 2 else 2)]
        pos = end - 1
        matched = []
        ok = True
        for want_off, want_val in reversed(need):
            while pos >= 0 and not (stores[pos][1] == want_off and (want_val is None or stores[pos][2] == want_val)):
                if stores[pos][1] == 0:
                    ok = False
                    break
                pos -= 1
            if not ok or pos < 0:
                ok = False
                break
            matched.insert(0, stores[pos])
            pos -= 1
        if not ok:
            continue
        group = matched + [(li, off, val)]
        if val == 2:
            groups["write"] = group
        else:
            groups["read"] = group
    if set(groups) != {"read", "write"}:
        print(f"failed to identify both arms: {groups.keys()} stores={stores}", file=sys.stderr)
        return 1
    # Function entry for re-entry prologue: nearest 'push %rbp' before first field store of arms.
    first_store_line = min(g[0][0] for g in groups.values())
    entry = 0
    for i in range(first_store_line, -1, -1):
        if "push   %rbp" in lines[i] or "push   %rbp" in lines[i].replace("  ", " "):
            # objdump spacing tolerant
            pass
        if re.search(r"\bpush\s+%rbp\b", lines[i]):
            entry = i
            break
    # also find header load from 0x2008000 before arms
    header = next((i for i, l in enumerate(lines) if "0x2008000" in l and i >= entry), entry)
    prologue = lines[max(entry, 0):min(len(lines), header + 22)]
    # ret following each arm's final kind store
    def emit(kind, path):
        group = groups[kind]
        first = group[0][0]; last = group[-1][0]
        start = max(entry, first - 45)
        end = last
        while end < len(lines) and not re.search(r"\bret\b", lines[end]):
            end += 1
        # include return and 8 following lines (loop continuation boundary)
        end = min(len(lines), end + 9)
        # reparse only arm lines for store table; prologue separate
        arm_lines = lines[start:end]
        out = [f"// Independently identified {kind.upper()} mailbox publication arm; "
               f"complete store order and return boundary (source kernel-payload.elf)."]
        out.append("// RE-ENTRY PROLOGUE (fresh 0x2008000 slice-header load each step invocation):")
        out += prologue
        out.append(f"// {kind.upper()} ARM (stores +8,+0x10,+0x18,+0x28,+0 then return):")
        out += arm_lines
        # annotate parsed stores for convenience
        out.append("// parsed_stores=" + repr([(hex(o), v) for _, o, v in group]))
        path.write_text("\n".join(out) + "\n")
        return group
    rg = emit("read", read_out)
    wg = emit("write", write_out)
    print("extracted read stores:", [(hex(o), v) for _, o, v in rg])
    print("extracted write stores:", [(hex(o), v) for _, o, v in wg])
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
