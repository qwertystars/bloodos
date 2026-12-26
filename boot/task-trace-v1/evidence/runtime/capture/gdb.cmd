set pagination off
set confirm off
set architecture i386:x86-64
target remote 127.0.0.1:57871
hbreak *0x100320
continue
printf "CAPTURE_RIP=%#lx\n", $rip
printf "CAPTURE_RAX=%#lx\n", $rax
printf "CAPTURE_RDX=%#lx\n", $rdx
printf "CAPTURE_RSP=%#lx\n", $rsp
dump binary memory <checkout>/.bloodos/work/team-trace-integration/evidence/repro1/capture/trace.bin 0x200c000 0x200e000
detach
quit
