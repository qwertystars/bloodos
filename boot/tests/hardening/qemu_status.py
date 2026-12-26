#!/usr/bin/env python3
"""Run one bounded QEMU command and emit an unambiguous status token.

Usage: qemu_status.py TIMEOUT_SECONDS STDERR_PATH QEMU [ARGS...]
STDERR_PATH '-' discards stderr; otherwise stderr is captured there.

Stdout tokens:
  exit:<N>    normal process exit status N (0..255)
  signal:<N>  terminated by signal N (subprocess returncode == -N)
  timeout     exceeded the bound; killed by the wrapper, not an exit status
"""
import subprocess
import sys


def encode_status(returncode):
    if returncode is None:
        return "timeout"
    if returncode < 0:
        return f"signal:{-returncode}"
    return f"exit:{returncode}"


def main(argv):
    if len(argv) < 4:
        print("usage: qemu_status.py TIMEOUT STDERR_PATH QEMU [ARGS...]", file=sys.stderr)
        return 2
    try:
        timeout = float(argv[1])
        if not timeout > 0:
            raise ValueError
    except ValueError:
        print("qemu_status: timeout must be positive", file=sys.stderr)
        return 2
    stderr_path = argv[2]
    cmd = argv[3:]
    err_handle = None
    try:
        if stderr_path == "-":
            stderr = subprocess.DEVNULL
        else:
            err_handle = open(stderr_path, "wb")
            stderr = err_handle
        try:
            completed = subprocess.run(cmd, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=stderr,
                                       timeout=timeout)
        except subprocess.TimeoutExpired:
            print("timeout")
            return 0
        except OSError as exc:
            print(f"qemu_status: cannot execute {cmd[0]!r}: {exc}", file=sys.stderr)
            return 2
        print(encode_status(completed.returncode))
        return 0
    finally:
        if err_handle is not None:
            err_handle.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
