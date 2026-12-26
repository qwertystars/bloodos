set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:45541
hbreak *0x40b4b0
hbreak *0x100320
continue
printf "AT_MAIN_ENTRY rip=%#lx rax=%#lx rsp=%#lx\n", $rip, $rax, $rsp
set $mbi_magic = *(unsigned int*)0x2005000
set $ho_version = *(unsigned int*)0x2005004
set $ho_mbi = *(unsigned long long*)0x2005008
set $ho_magic = *(unsigned int*)0x2005010
set $ho_count = *(unsigned int*)0x2005014
printf "HANDOFF_MBI_MAGIC=%#x\n", $mbi_magic
printf "HANDOFF_VERSION=%u\n", $ho_version
printf "HANDOFF_MBI=0x%llx\n", $ho_mbi
printf "HANDOFF_MAGIC=%#x\n", $ho_magic
printf "HANDOFF_RESERVED=%u\n", $ho_count
set $bw8 = *(unsigned long long*)0x2006040
set $bw16 = *(unsigned long long*)0x2006080
set $bw128 = *(unsigned long long*)0x2006400
printf "BITMAP_BEFORE_W8=%#llx\n", $bw8
printf "BITMAP_BEFORE_W16=%#llx\n", $bw16
printf "BITMAP_BEFORE_W128=%#llx\n", $bw128
x/4wx 0x2005000
x/2wx 0x2005010
x/4gx 0x2005018
x/2gx 0x2005180
x/4gx 0x2006040
x/4gx 0x2006080
x/4gx 0x2006400
continue
printf "AT_OUT rip=%#lx rax=%#lx rdx=%#lx rsp=%#lx\n", $rip, $rax, $rdx, $rsp
set $ho_magic_out = *(unsigned int*)0x2005010
set $ho_count_out = *(unsigned int*)0x2005014
printf "HANDOFF_MAGIC_AT_OUT=%#x\n", $ho_magic_out
printf "HANDOFF_RESERVED_AT_OUT=%u\n", $ho_count_out
set $aw8 = *(unsigned long long*)0x2006040
set $aw16 = *(unsigned long long*)0x2006080
set $aw128 = *(unsigned long long*)0x2006400
printf "BITMAP_AFTER_W8=%#llx\n", $aw8
printf "BITMAP_AFTER_W16=%#llx\n", $aw16
printf "BITMAP_AFTER_W128=%#llx\n", $aw128
x/4gx 0x2006040
x/4gx 0x2006080
x/4gx 0x2006400
info registers rip rax rdx rsp cr0 cr3 cr4
monitor info registers
x/3i $rip
set $mbi = *(unsigned long long*)0x2005008
printf "MBI=%#llx\n", $mbi
x/4wx $mbi
x/2wx $mbi+44
set $mmap = *(unsigned int*)($mbi+48)
printf "MMAP=%#x\n", $mmap
x/8wx $mmap
x/2gx 0x1000000
x/2gx 0x1002000
x/2gx 0x1003000
x/2gx 0x1004000
detach
quit
