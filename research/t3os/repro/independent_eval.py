#!/usr/bin/env python3
"""Independent, host-safe checks for the pinned t3os v0.0.6 artifact.

Usage:
    T3OS_SRC=/path/to/t3os/checkout python3 -B independent_eval.py [--release-tar PATH]

The checks never edit the host: all sockets, mappings, temporary files and
subprocesses live under a TemporaryDirectory.  They are independent of
tests/ in the upstream repository (the upstream unit suite is logged
separately).  The script prints JSON lines and a final summary.

Checks:
 A. Headless/session display policy of stick/root/usr/local/lib/t3os/agent-shell.sh
    compared with a no-hook shell baseline.
 B. MCP stdio handshake and tool list of desktop_mcp.py.
 C. Optional release tarball sha256 / version consistency.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

RESULTS = []


def record(name, ok, detail):
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    print(json.dumps(RESULTS[-1], sort_keys=True), flush=True)


def plugin_script(source: Path) -> str:
    return (source / "stick/root/usr/local/lib/t3os/agent-shell.sh").read_text()


def run_bash(command: str, env: dict, hook: Path | None = None) -> str:
    e = {"PATH": "/usr/bin:/bin", **env}
    if hook is not None:
        e["BASH_ENV"] = str(hook)
    out = subprocess.check_output(["bash", "-c", command], text=True,
                                  stdin=subprocess.DEVNULL, env=e).strip()
    return out


def display_eval(source: Path) -> None:
    hook_src = plugin_script(source)
    with tempfile.TemporaryDirectory(prefix="t3os-independent-eval-") as tmp:
        base = Path(tmp)
        hook = base / "agent-shell.sh"
        hook.write_text(hook_src.replace("/tmp/", str(base) + "/"))
        spaces = base / "t3os-spaces"
        by_key = spaces / "by-key"
        x11 = base / ".X11-unix"
        by_key.mkdir(parents=True)
        x11.mkdir()
        sockets = []
        s101 = socket.socket(socket.AF_UNIX)
        s101.bind(str(x11 / "X101"))
        sockets.append(s101)
        try:
            display_cmd = 'echo "${DISPLAY-unset}"'
            bare = lambda env: run_bash(display_cmd, env)

            # 1. Without the hook a shell inherits the shared desktop.
            got = bare({"DISPLAY": ":99", "CODEX_THREAD_ID": "s1"})
            record("headless.stock_inherits_shared_99", got == ":99", got)

            # 2. t3os strips inherited :99 before a screen exists.
            got = run_bash(display_cmd, {"DISPLAY": ":99", "CODEX_THREAD_ID": "s1"}, hook)
            record("headless.t3os_strips_99", got == "unset", got)

            # 3. Once the session owns a screen, the hook exports it.
            (by_key / "s1").write_text(":101\n")
            got = run_bash(display_cmd, {"DISPLAY": ":99", "CODEX_THREAD_ID": "s1"}, hook)
            record("headless.t3os_routes_owned_screen", got == ":101", got)

            # 4. An explicit display (SSH forwarding, xvfb-run) wins.
            got = run_bash(display_cmd, {"DISPLAY": ":380", "CODEX_THREAD_ID": "s1"}, hook)
            record("headless.t3os_preserves_explicit_display", got == ":380", got)

            # 5. A mapping whose X socket does not exist is rejected.
            (by_key / "s1").write_text(":102\n")
            try:
                got = run_bash(display_cmd, {"DISPLAY": ":99", "CODEX_THREAD_ID": "s1"}, hook)
            finally:
                (by_key / "s1").write_text(":101\n")
            record("headless.t3os_requires_live_x_socket", got == "unset", got)

            # 6. A nested agent inheriting the outer display is detached or gets its own.
            outer_env = {"DISPLAY": ":101", "T3OS_SCREEN": "outer :101", "T3OS_AGENT": "codex",
                         "CODEX_THREAD_ID": "inner", "CLAUDE_CODE_SESSION_ID": "outer"}
            got = run_bash(display_cmd, outer_env, hook)
            record("headless.nested_agent_does_not_inherit_outer", got == "unset", got)
            (by_key / "inner").write_text(":102\n")
            s102 = socket.socket(socket.AF_UNIX)
            s102.bind(str(x11 / "X102"))
            try:
                got = run_bash(display_cmd, outer_env, hook)
            finally:
                (by_key / "inner").unlink()
                s102.close()
                (x11 / "X102").unlink(missing_ok=True)
            record("headless.nested_agent_gets_own_screen", got == ":102", got)

            # 7. env -u DISPLAY survives a child Bash (BASH_ENV is sourced again).
            got = run_bash('env -u DISPLAY bash -c \'echo "${DISPLAY-unset}"\'',
                           {"DISPLAY": ":99", "CODEX_THREAD_ID": "s1"}, hook)
            record("headless.env_u_display_stays_headless", got == "unset", got)

            # 8. T3OS_DISPLAY intentionally shares the main screen.
            got = run_bash(display_cmd, {"DISPLAY": ":99", "T3OS_DISPLAY": ":99",
                                         "CODEX_THREAD_ID": "s1"}, hook)
            record("headless.t3os_display_opts_into_shared", got == ":99", got)

            # 9. A symlinked control directory is not trusted (other account in /tmp).
            (by_key / "s1").write_text(":101\n")
            spaces.rename(base / "real-spaces")
            spaces.symlink_to(base / "real-spaces")
            try:
                got = run_bash(display_cmd, {"DISPLAY": ":99", "CODEX_THREAD_ID": "s1"}, hook)
            finally:
                spaces.unlink()
                (base / "real-spaces").rename(spaces)
            record("headless.rejects_symlinked_control_dir", got == "unset", got)
        finally:
            for s in sockets:
                s.close()


def mcp_eval(source: Path) -> None:
    server = source / "stick/root/usr/local/lib/t3os/desktop_mcp.py"
    messages = [
        {"jsonrpc": "2.0", "id": 0, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "independent-eval", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "wait", "arguments": {"seconds": 0}}},
        {"jsonrpc": "2.0", "id": 3, "method": "no/such/method"},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "click", "arguments": {"x": 1, "y": 1}}},
    ]
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "T3OS_DISPLAY")}
    env["PATH"] = "/usr/bin:/bin"
    proc = subprocess.Popen([sys.executable, "-B", str(server)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1, env=env)
    replies = {}
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for m in messages:
            proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        deadline = __import__("time").time() + 15
        while 4 not in replies and __import__("time").time() < deadline:
            ready, _, _ = __import__("select").select([proc.stdout], [], [], 1)
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            line = proc.stdout.readline()
            if not line:
                break
            obj = json.loads(line)
            if "id" in obj:
                replies[obj["id"]] = obj
        proc.stdin.close()
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    tool_names = [t["name"] for t in replies.get(1, {}).get("result", {}).get("tools", [])]
    expected = {"screen_info", "screenshot", "click", "move", "drag", "type_text", "key",
                "scroll", "windows", "open_url", "launch", "wait"}
    record("mcp.initialize_and_tools", set(tool_names) == expected and len(tool_names) == 12,
           sorted(tool_names))
    wait_text = replies.get(2, {}).get("result", {}).get("content", [{}])[0].get("text")
    record("mcp.tool_call_wait", wait_text == "ok", wait_text)
    record("mcp.unknown_method_error",
           replies.get(3, {}).get("error", {}).get("code") == -32601,
           replies.get(3, {}).get("error"))
    click_content = replies.get(4, {}).get("result", {})
    record("mcp.tool_error_is_result",
           click_content.get("isError") is True and "error" not in replies.get(4, {}),
           click_content.get("content", [{}])[0].get("text", "")[:120])


def artifact_eval(source: Path, release_tar: Path | None) -> None:
    version = (source / "VERSION").read_text().strip()
    expected_version = "version=0.0.6\nstage=alpha\ncommit=808d72338a3f6459b57f8f6be5b9ac6f38ce233f"
    record("artifact.version_pin", version == expected_version, version)
    if release_tar is not None:
        digest = hashlib.sha256(release_tar.read_bytes()).hexdigest()
        record("artifact.release_tar_sha256",
               digest == "3725e700b12125b541b2cef6ec493f026c0d5b58e06c5e1f816fa7127df16731",
               digest)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default=os.environ.get("T3OS_SRC"))
    parser.add_argument("--release-tar")
    args = parser.parse_args()
    if not args.source:
        parser.error("set T3OS_SRC or pass --source with a checkout of commit 808d723")
    source = Path(args.source).resolve()
    display_eval(source)
    mcp_eval(source)
    artifact_eval(source, Path(args.release_tar) if args.release_tar else None)
    passed = sum(1 for r in RESULTS if r["ok"])
    print(json.dumps({"summary": {"passed": passed, "total": len(RESULTS)}}, sort_keys=True))
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
