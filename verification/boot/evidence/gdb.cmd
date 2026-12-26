set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:43217
hbreak *0x10031d
continue
printf "AT_OUT\n"
info registers rip rax rdx rsp cr0 cr3 cr4
x/3i $rip
monitor info registers
detach
quit
