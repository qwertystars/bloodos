set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:45532
hbreak *0x100386
continue
printf "AT_TRAP_OUT\n"
info registers rip rax rdi rdx rsp cr0 cr3 cr4
x/3i $rip
monitor info registers
x/2wx 0x2005000
detach
quit
