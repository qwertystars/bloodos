#!/bin/bash
# Run one bounded QEMU/process command and emit an unambiguous status token.
#
# Usage: qemu_status.sh TIMEOUT_SECONDS STDERR_PATH QEMU [ARGS...]
# STDERR_PATH '-' discards stderr; otherwise stderr is captured there.
#
# Stdout tokens:
#   exit:<N>    normal process exit status N (0..255)
#   signal:<N>  terminated by signal N (raw wait status, distinct from exit 128+N)
#   timeout     exceeded the bound; killed by the wrapper, not an exit status
#
# The timeout bound is enforced by timeout(1); raw child wait status (to keep
# signal:N distinct from exit:128+N) is decoded by a small Perl waitpid wrapper.
set -u

if [ "$#" -lt 4 ]; then
    echo "usage: qemu_status.sh TIMEOUT STDERR_PATH QEMU [ARGS...]" >&2
    exit 2
fi

timeout_sec="$1"
stderr_path="$2"
shift 2

case "$timeout_sec" in
    ''|*[!0-9.]*|.*|*.*.*)
        echo "qemu_status: timeout must be positive" >&2
        exit 2
        ;;
esac
if ! awk -v t="$timeout_sec" 'BEGIN { exit !(t + 0 > 0) }'; then
    echo "qemu_status: timeout must be positive" >&2
    exit 2
fi

perl_status='
use strict;
use warnings;
my @cmd = @ARGV;
exit 2 unless @cmd;
my $pid = fork();
if (!defined $pid) {
    print STDERR "qemu_status: fork failed: $!\n";
    exit 2;
}
if ($pid == 0) {
    open(STDIN, "<", "/dev/null") or exit 126;
    open(STDOUT, ">", "/dev/null") or exit 126;
    exec { $cmd[0] } @cmd;
    print STDERR "qemu_status: cannot execute $cmd[0]: $!\n";
    exit 127;
}
my $waited = waitpid($pid, 0);
if ($waited != $pid) {
    print STDERR "qemu_status: waitpid failed: $!\n";
    exit 2;
}
my $st = $?;
if ($st & 127) {
    print "signal:", ($st & 127), "\n";
} else {
    print "exit:", ($st >> 8), "\n";
}
exit 0;
'

if [ "$stderr_path" = "-" ]; then
    out="$(timeout -k 1 "$timeout_sec" perl -e "$perl_status" -- "$@" 2>/dev/null)"
    rc=$?
else
    out="$(timeout -k 1 "$timeout_sec" perl -e "$perl_status" -- "$@" 2>"$stderr_path")"
    rc=$?
fi

if [ "$rc" -eq 124 ] || { [ -z "$out" ] && [ "$rc" -eq 137 ]; }; then
    printf 'timeout\n'
    exit 0
fi
if [ -n "$out" ]; then
    printf '%s\n' "$out"
    exit 0
fi
echo "qemu_status: wrapper failed (rc=$rc)" >&2
exit 2
