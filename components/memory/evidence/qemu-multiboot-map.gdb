set pagination off
set architecture i386:x86-64
target remote :12346
hbreak *0x100010
continue
printf "EAX=%#x EBX=%#x ECX=%#x EDX=%#x\n", $eax, $ebx, $ecx, $edx
p/x $rip
printf "multiboot_info @ 0x%x\n", $ebx
x/56wx $ebx
printf "mmap table @ 0x9000\n"
x/48wx 0x9000
printf "cmdline @ 0x1004000\n"
x/s 0x01004000
printf "boot_loader_name @ 0x100403a\n"
x/s 0x0100403a
detach
quit
