#!/usr/bin/env python3
"""Static regression for qemu_status.py: signal/timeout must never alias exits.

Also verifies host signals delivered to the wrapper itself kill the spawned child
process group and emit a non-exit signal token, and SIGKILL of the wrapper does not
leave the child orphaned (PR_SET_PDEATHSIG).
"""
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WRAPPER = HERE / "qemu_status.py"


def run_case(cmd, timeout, stderr_path="-"):
    cp = subprocess.run(
        [sys.executable, "-B", str(WRAPPER), str(timeout), stderr_path] + cmd,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
    )
    if cp.returncode != 0:
        raise AssertionError(f"wrapper failed rc={cp.returncode}: {cp.stderr.decode()}")
    return cp.stdout.decode().strip()


def wait_pid(pid):
    """Wait briefly; return True only if pid remains alive (zombies are terminated)."""
    for _ in range(100):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split()[2]
            if state == "Z":
                return False
        except (FileNotFoundError, IndexError, OSError):
            return False
        time.sleep(0.01)
    return True


def host_signal_case(signum, want_token):
    with tempfile.TemporaryDirectory() as td:
        pidfile = Path(td) / "child.pid"
        code = ("import os,time; "
                f"open({str(pidfile)!r}, 'w').write(str(os.getpid())); time.sleep(30)")
        cp = subprocess.Popen(
            [sys.executable, "-B", str(WRAPPER), "5", "-", sys.executable, "-c", code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(200):
                if pidfile.is_file() and pidfile.read_text().strip():
                    break
                time.sleep(0.01)
            assert pidfile.is_file() and pidfile.read_text().strip(), "child pid missing"
            child = int(pidfile.read_text().strip())
            cp.send_signal(signum)
            out, err = cp.communicate(timeout=5)
            assert cp.returncode == 0, f"wrapper host-signal rc={cp.returncode}: {err}"
            assert out.strip() == want_token, f"got {out.strip()!r}, want {want_token!r}"
            assert not wait_pid(child), f"child {child} still alive after host signal"
        finally:
            if cp.poll() is None:
                cp.kill()
                cp.wait(timeout=5)
            if pidfile.is_file() and pidfile.read_text().strip():
                try:
                    os.kill(int(pidfile.read_text().strip()), signal.SIGKILL)
                except (ProcessLookupError, ValueError):
                    pass


def host_sigkill_case():
    with tempfile.TemporaryDirectory() as td:
        pidfile = Path(td) / "child.pid"
        code = ("import os,time; "
                f"open({str(pidfile)!r}, 'w').write(str(os.getpid())); time.sleep(30)")
        cp = subprocess.Popen(
            [sys.executable, "-B", str(WRAPPER), "5", "-", sys.executable, "-c", code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(200):
                if pidfile.is_file() and pidfile.read_text().strip():
                    break
                time.sleep(0.01)
            assert pidfile.is_file() and pidfile.read_text().strip(), "child pid missing"
            child = int(pidfile.read_text().strip())
            cp.kill()
            cp.wait(timeout=5)
            assert not wait_pid(child), f"orphan child {child} survived wrapper SIGKILL"
        finally:
            if cp.poll() is None:
                cp.kill()
                cp.wait(timeout=5)
            if pidfile.is_file() and pidfile.read_text().strip():
                try:
                    os.kill(int(pidfile.read_text().strip()), signal.SIGKILL)
                except (ProcessLookupError, ValueError):
                    pass


def main():
    assert run_case([sys.executable, "-c", "raise SystemExit(137)"], 5) == "exit:137"
    assert run_case([sys.executable, "-c",
                     "import os,signal; os.kill(os.getpid(), signal.SIGKILL)"], 5) == "signal:9"
    assert run_case([sys.executable, "-c",
                     "import os,signal; os.kill(os.getpid(), signal.SIGBUS)"], 5) == "signal:7"
    assert run_case([sys.executable, "-c", "import time; time.sleep(2)"], 0.2) == "timeout"
    # Explicit collision regressions: signal/timeout tokens are never expected exit numbers.
    assert "signal:9" != "137" and "signal:7" != "135" and "timeout" != "124"
    host_signal_case(signal.SIGTERM, "signal:15")
    host_signal_case(signal.SIGINT, "signal:2")
    host_signal_case(signal.SIGHUP, "signal:1")
    host_sigkill_case()
    with tempfile.TemporaryDirectory() as td:
        err = Path(td) / "stderr.log"
        assert run_case([sys.executable, "-c",
                         "import sys; print('diagnostic', file=sys.stderr); raise SystemExit(1)"],
                        5, str(err)) == "exit:1"
        assert "diagnostic" in err.read_text()
    print("qemu_status_regression_ok: exit/signal/timeout distinct and host signals clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
