set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:45562
hbreak *0x100380
continue
printf "AT_HANDLER rip=%#lx rsp=%#lx cr2=%#lx eflags=%#lx\n", $rip, $rsp, $cr2, $eflags
printf "ERROR_CODE=%#llx\n", *(unsigned long long*)$rsp
printf "TSS_IST1=%#llx\n", *(unsigned long long*)0x101124
printf "CR0=%#lx\n", $cr0
detach
quit
