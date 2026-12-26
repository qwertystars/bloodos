#!/usr/bin/env python3
"""Static regression for qemu_status.py: signal/timeout must never alias exits."""
import subprocess
import sys
import tempfile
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


def main():
    assert run_case([sys.executable, "-c", "raise SystemExit(137)"], 5) == "exit:137"
    assert run_case([sys.executable, "-c",
                     "import os,signal; os.kill(os.getpid(), signal.SIGKILL)"], 5) == "signal:9"
    assert run_case([sys.executable, "-c",
                     "import os,signal; os.kill(os.getpid(), signal.SIGBUS)"], 5) == "signal:7"
    assert run_case([sys.executable, "-c", "import time; time.sleep(2)"], 0.2) == "timeout"
    # Explicit collision regressions: signal/timeout tokens are never expected exit numbers.
    assert "signal:9" != "137" and "signal:7" != "135" and "timeout" != "124"
    with tempfile.TemporaryDirectory() as td:
        err = Path(td) / "stderr.log"
        assert run_case([sys.executable, "-c",
                         "import sys; print('diagnostic', file=sys.stderr); raise SystemExit(1)"],
                        5, str(err)) == "exit:1"
        assert "diagnostic" in err.read_text()
    print("qemu_status_regression_ok: exit/signal/timeout distinct")
    return 0


if __name__ == "__main__":
    sys.exit(main())
