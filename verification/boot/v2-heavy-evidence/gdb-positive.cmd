set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:45531
hbreak *0x100320
continue
printf "AT_OUT\n"
info registers rip rax rdx rsp cr0 cr3 cr4
x/3i $rip
monitor info registers
printf "HANDOFF_WORDS\n"
x/2wx 0x2005000
x/1gx 0x2005008
x/4gx 0x2005018
x/1gx 0x2005038
x/1gx 0x2005180
x/1gx 0x2005188
printf "MBI\n"
set $mbi = *(unsigned long long*)0x2005008
printf "mbi=%#llx\n", $mbi
x/4wx $mbi
x/2wx $mbi+44
set $mmap = *(unsigned int*)($mbi+48)
printf "mmap=%#x\n", $mmap
x/8wx $mmap
printf "PAGE_TABLES\n"
x/2gx 0x1000000
x/2gx 0x1002000
x/2gx 0x1003000
x/2gx 0x1004000
printf "BITMAP\n"
x/8gx 0x2006000
detach
quit
