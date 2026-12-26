set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:45542
hbreak *0x100386
continue
printf "AT_TRAP_OUT rip=%#lx rax=%#lx rdi=%#lx rdx=%#lx rsp=%#lx\n", $rip, $rax, $rdi, $rdx, $rsp
set $mbi_magic = *(unsigned int*)0x2005000
set $ho_version = *(unsigned int*)0x2005004
set $ho_magic = *(unsigned int*)0x2005010
set $ho_count = *(unsigned int*)0x2005014
printf "HANDOFF_MBI_MAGIC=%#x\n", $mbi_magic
printf "HANDOFF_VERSION=%u\n", $ho_version
printf "HANDOFF_MAGIC=%#x\n", $ho_magic
printf "HANDOFF_RESERVED=%u\n", $ho_count
x/4wx 0x2005000
x/2wx 0x2005010
info registers rip rax rdi rdx rsp cr0 cr3 cr4
monitor info registers
x/3i $rip
detach
quit
