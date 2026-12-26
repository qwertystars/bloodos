#!/usr/bin/env python3
"""Run one bounded QEMU command and emit an unambiguous status token.

Usage: qemu_status.py TIMEOUT_SECONDS STDERR_PATH QEMU [ARGS...]
STDERR_PATH '-' discards stderr; otherwise stderr is captured there.

Stdout tokens:
  exit:<N>    normal process exit status N (0..255)
  signal:<N>  terminated by signal N (subprocess returncode == -N, or host signal N
              delivered to this wrapper; the child process group is killed first)
  timeout     exceeded the bound; killed by the wrapper, not an exit status

Host signals delivered to the wrapper (INT/TERM/HUP) kill the spawned child process
group and report signal:<N>, and PR_SET_PDEATHSIG ensures an unhandled wrapper kill
also terminates the child instead of leaving an orphan QEMU process behind.
"""
import ctypes
import os
import signal
import subprocess
import sys

_LIBC = None
try:
    _LIBC = ctypes.CDLL(None, use_errno=True)
except OSError:
    _LIBC = None


class _HostSignal(Exception):
    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def _child_setup():
    """Create a child process group and arm parent-death SIGKILL."""
    os.setsid()
    if _LIBC is not None:
        # PR_SET_PDEATHSIG = 1
        _LIBC.prctl(1, int(signal.SIGKILL), 0, 0, 0)


def _kill_child(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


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
    proc = None
    old_handlers = {}

    def on_signal(signum, _frame):
        raise _HostSignal(signum)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            old_handlers[sig] = signal.signal(sig, on_signal)
        except (OSError, ValueError):
            pass
    try:
        if stderr_path == "-":
            stderr = subprocess.DEVNULL
        else:
            err_handle = open(stderr_path, "wb")
            stderr = err_handle
        try:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=stderr, preexec_fn=_child_setup, close_fds=True)
        except OSError as exc:
            print(f"qemu_status: cannot execute {cmd[0]!r}: {exc}", file=sys.stderr)
            return 2
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_child(proc)
            print("timeout")
            return 0
        except _HostSignal as exc:
            _kill_child(proc)
            print(f"signal:{exc.signum}")
            return 0
        print(encode_status(returncode))
        return 0
    finally:
        _kill_child(proc)
        if err_handle is not None:
            err_handle.close()
        for sig, handler in old_handlers.items():
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError):
                pass


if __name__ == "__main__":
    sys.exit(main(sys.argv))
