set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:45561
hbreak *0x40ad70
hbreak *0x100320
continue
printf "AT_MAIN rip=%#lx rax=%#lx rsp=%#lx\n", $rip, $rax, $rsp
printf "HANDOFF_MBI_MAGIC=%#x\n", *(unsigned int*)0x2005000
printf "HANDOFF_VERSION=%u\n", *(unsigned int*)0x2005004
printf "HANDOFF_MAGIC=%#x\n", *(unsigned int*)0x2005010
printf "HANDOFF_RESERVED=%u\n", *(unsigned int*)0x2005014
printf "BITMAP_BEFORE_W8=%#llx\n", *(unsigned long long*)0x2006040
printf "BITMAP_BEFORE_W16=%#llx\n", *(unsigned long long*)0x2006080
printf "BITMAP_BEFORE_W128=%#llx\n", *(unsigned long long*)0x2006400
continue
printf "AT_OUT rip=%#lx rax=%#lx rdx=%#lx rsp=%#lx\n", $rip, $rax, $rdx, $rsp
printf "HANDOFF_MAGIC_AT_OUT=%#x\n", *(unsigned int*)0x2005010
printf "HANDOFF_VERSION_AT_OUT=%u\n", *(unsigned int*)0x2005004
printf "HANDOFF_RESERVED_AT_OUT=%u\n", *(unsigned int*)0x2005014
printf "BITMAP_AFTER_W8=%#llx\n", *(unsigned long long*)0x2006040
printf "BITMAP_AFTER_W16=%#llx\n", *(unsigned long long*)0x2006080
printf "BITMAP_AFTER_W128=%#llx\n", *(unsigned long long*)0x2006400
printf "TSS_IST1=%#llx\n", *(unsigned long long*)0x101124
printf "GDTR_LIMIT=%#x GDTR_BASE=%#x\n", *(unsigned short*)0x101040, *(unsigned int*)0x101042
printf "IDTR_LIMIT=%#x IDTR_BASE=%#x\n", *(unsigned short*)0x101060, *(unsigned int*)0x101062
printf "TSS_DESC_LIMIT=%#x TSS_DESC_ACCESS=%#x\n", *(unsigned short*)0x101018, *(unsigned char*)0x10101d
printf "IDT14_SEL=%#x IDT14_IST=%#x IDT14_TYPE=%#x\n", *(unsigned short*)0x1020e2, *(unsigned char*)0x1020e4, *(unsigned char*)0x1020e5
printf "PT_STACK_GUARD0=%#llx PT_STACK_EXC15=%#llx\n", *(unsigned long long*)0x1003000, *(unsigned long long*)0x1003078
printf "PT_BOOT_RX=%#llx PT_PAYLOAD_HOLE=%#llx\n", *(unsigned long long*)(0x1005000+0x100*8), *(unsigned long long*)(0x1004000+0x100*8)
info registers rip rax rdx rsp cr0 cr3 cr4
monitor info registers
detach
quit
