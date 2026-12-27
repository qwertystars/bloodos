#!/usr/bin/env python3
"""Execute every native test assertion and demo `need(...)` against the model.

Restricted host-side Blood-subset interpreter for the lane's own test/demo
syntax: lets, calls with `?`, `assert`, `assert (try { ... } catch { ... })`,
and demo `need(...)`. It is NOT a Blood compiler/VM: it proves every source
assertion in fdtable_tests.blood and demo.blood is mirrored by and true under
the Python model, and fails closed on any unsupported syntax or untraced
assertion. Writes evidence/native_assertions.{json,txt} when run as lane script.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import fd_model as fm  # noqa: E402


# --- Blood value adapters over the host model ------------------------------

@dataclass(frozen=True)
class Tok:
    n: int
    g: int

    def number(self) -> int:
        return self.n

    def generation(self) -> int:
        return self.g

    def slot(self) -> int:
        return self.n

    def id(self) -> int:
        return self.n


@dataclass(frozen=True)
class EnumRef:
    full: str

    def __eq__(self, other):
        return isinstance(other, EnumRef) and self.full == other.full

    def __hash__(self):
        return hash(self.full)


@dataclass(frozen=True)
class OptionSome:
    value: object

    def __eq__(self, other):
        return isinstance(other, OptionSome) and self.value == other.value

    def __hash__(self):
        return hash(("Some", self.value))


class OptionNone:
    def __eq__(self, other):
        return isinstance(other, OptionNone)

    def __hash__(self):
        return hash("None")


class AttrDict:
    def __init__(self, *args, **kw):
        if args:
            if len(args) != 1 or not isinstance(args[0], dict):
                raise TypeError("AttrDict takes one mapping or keywords")
            self.__dict__.update(args[0])
        self.__dict__.update(kw)


class OptionNS:
    @staticmethod
    def Some(v):
        return OptionSome(v)

    def __getattr__(self, name):
        if name == "None":
            return OptionNone()
        raise AttributeError(name)


class EnumNS:
    def __init__(self, prefix):
        self.prefix = prefix

    def __getattr__(self, name):
        return EnumRef(f"{self.prefix}.{name}")


def _enum_ns(prefix):
    return EnumNS(prefix)


def _tup(x):
    if isinstance(x, Tok):
        return (x.n, x.g)
    if isinstance(x, (tuple, list)) and len(x) == 2:
        return (int(x[0]), int(x[1]))
    raise TypeError(f"not a token: {x!r}")


def _tok(x):
    return Tok(int(x[0]), int(x[1])) if not isinstance(x, Tok) else x


def _path_str(p):
    if isinstance(p, (bytes, bytearray)):
        return bytes(p).decode("ascii")
    if isinstance(p, str):
        return p
    raise TypeError(f"unsupported path {p!r}")


def _policy(p):
    if p is None:
        return None
    if isinstance(p, dict):
        return p
    raise TypeError(f"unsupported policy {p!r}")


def _rights(r):
    if r is None:
        return {"read": True}
    if isinstance(r, dict):
        return r
    raise TypeError(f"unsupported rights {r!r}")


class VfsB:
    def __init__(self, owner=1, config=None, trace=None):
        self.m = fm.VfsModel(owner, config or {}, trace)

    def create_file(self, owner, root, raw):
        return _tok(self.m.create_file(int(owner), _tup(root), bytes(raw)))

    def close_handle(self, owner, handle):
        self.m.close_handle(int(owner), _tup(handle))
        return None

    def open_path(self, owner, root, path, policy=None, requested=None):
        opened = self.m.open_path(int(owner), _tup(root), _path_str(path),
                                  _policy(policy), _rights(requested))
        return AttrDict(handle=_tok(opened["handle"]))

    def handle_info(self, owner, handle):
        return AttrDict(self.m.handle_info(int(owner), _tup(handle)))

    def counts(self):
        return AttrDict(self.m.counts())

    def audit(self):
        d = self.m.audit()
        return AttrDict(count=d["count"], clean=d["clean"],
                        first=OptionNone() if d["first"] is None else d["first"])


class CreatedB:
    def __init__(self, owner=1, config=None, trace=None):
        self.vfs = VfsB(owner, config, trace)
        self.root = _tok(self.vfs.m.root_handle())


class FdTableB:
    def __init__(self, model):
        self.m = model

    @staticmethod
    def new(owner, config):
        if isinstance(config, dict):
            cfg = config
        else:
            raise TypeError(f"unsupported config {config!r}")
        return FdTableB(fm.FdTableModel(int(owner), cfg))

    def open(self, store, root, path, policy, rights, cloexec):
        res = self.m.open(store.m, _tup(root), _path_str(path),
                          _policy(policy), _rights(rights), bool(cloexec))
        return _tok(res["fd"])

    def attach(self, store, handle, cloexec):
        return _tok(self.m.attach(store.m, _tup(handle), bool(cloexec))["fd"])

    def dup(self, store, old):
        return _tok(self.m.dup(store.m, _tup(old))["fd"])

    def dup2(self, store, old, new_number):
        return _tok(self.m.dup2(store.m, _tup(old), int(new_number))["fd"])

    def dup3(self, store, old, new_number, flags):
        return _tok(self.m.dup3(store.m, _tup(old), int(new_number), int(flags))["fd"])

    def dup_fd(self, store, old, min_number, cloexec):
        return _tok(self.m.dup_fd(store.m, _tup(old), int(min_number), bool(cloexec))["fd"])

    def close(self, store, fd):
        self.m.close(store.m, _tup(fd))
        return None

    def get_fd_flags(self, store, fd):
        return int(self.m.get_fd_flags(store.m, _tup(fd))["flags"])

    def set_fd_flags(self, store, fd, flags):
        return int(self.m.set_fd_flags(store.m, _tup(fd), int(flags))["flags"])

    def offset(self, store, fd):
        return int(self.m.offset(store.m, _tup(fd))["offset"])

    def set_offset(self, store, fd, offset):
        self.m.set_offset(store.m, _tup(fd), int(offset))
        return None

    def advance_offset(self, store, fd, delta):
        return int(self.m.advance_offset(store.m, _tup(fd), int(delta))["offset"])

    def exec(self, store):
        d = self.m.exec(store.m)
        return AttrDict(closed_fds=d["closed_fds"], released_ofds=d["released_ofds"])

    def fd_info(self, store, fd):
        d = self.m.fd_info(store.m, _tup(fd))
        return AttrDict(fd=_tok(d["fd"]), cloexec=bool(d["cloexec"]),
                        offset=int(d["offset"]), refs=int(d["refs"]),
                        ofd=_tok(d["ofd"]), handle=_tok(d["handle"]))

    def audit(self, store):
        d = self.m.audit(store.m)
        first = OptionNone()
        if d["first"] is not None:
            first = OptionSome(EnumRef(f"Violation.{d['first']}"))
        return AttrDict(count=int(d["count"]), clean=bool(d["clean"]), first=first)

    def fd_count(self):
        return int(self.m.fd_count())

    def ofd_count(self):
        return int(self.m.ofd_count())

    def cloexec_count(self):
        return int(self.m.cloexec_count())

    def counts(self):
        return AttrDict(fds=self.fd_count(), ofds=self.ofd_count(),
                        cloexec=self.cloexec_count())


class VfsNS:
    VfsError = _enum_ns("VfsError")

    @staticmethod
    def VfsConfig(**kw):
        return dict(kw)

    @staticmethod
    def Rights(**kw):
        return {k: bool(v) for k, v in kw.items()}

    class Path:
        @staticmethod
        def from_bytes(raw):
            return bytes(raw)

    class ResolvePolicy:
        @staticmethod
        def normal():
            return {"symlink_budget": 40}

        @staticmethod
        def beneath():
            return {"mode": "Beneath", "symlink_budget": 40}

        @staticmethod
        def in_root():
            return {"mode": "InRoot", "symlink_budget": 40}

    class HandleId:
        @staticmethod
        def from_parts(n, g):
            return Tok(int(n), int(g))

    class Vfs:
        @staticmethod
        def new(owner, config):
            return CreatedB(int(owner), config)


class FdtableNS:
    FD_CLOEXEC = fm.FD_CLOEXEC
    O_CLOEXEC = fm.O_CLOEXEC
    FdError = _enum_ns("FdError")
    Violation = _enum_ns("Violation")

    @staticmethod
    def Config(**kw):
        return dict(kw)

    class FdId:
        @staticmethod
        def from_parts(n, g):
            return Tok(int(n), int(g))

    FdTable = FdTableB


def _base_vfs(owner):
    return CreatedB(int(owner), {"max_nodes": 16, "max_handles": 16, "max_mounts": 4},
                    fm.Trace(False))


def _p(raw):
    return bytes(raw)


def _read_only():
    return {"read": True}


# --- Restricted Blood statement/expression interpreter -----------------------

def strip_comments_keep_lines(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    ins = False
    while i < n:
        if ins:
            out.append(text[i])
            if text[i] == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if text[i] == '"':
                ins = False
            i += 1
            continue
        if text[i] == '"':
            ins = True
            out.append(text[i])
            i += 1
            continue
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _balanced(text: str) -> bool:
    depth = 0
    ins = False
    i = 0
    while i < len(text):
        c = text[i]
        if ins:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                ins = False
        else:
            if c == '"':
                ins = True
            elif c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    return False
        i += 1
    return depth == 0 and not ins


def split_statements(body: str):
    lines = strip_comments_keep_lines(body).splitlines()
    statements = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip():
            i += 1
            continue
        buf = [raw.strip()]
        while True:
            joined = "\n".join(buf)
            if i + 1 < len(lines):
                nxt = lines[i + 1].strip()
                if nxt.startswith("is .Err"):
                    i += 1
                    buf.append(nxt)
                    continue
                if not _balanced(joined) and nxt:
                    i += 1
                    buf.append(nxt)
                    continue
            if not _balanced(joined) and i + 1 < len(lines):
                i += 1
                buf.append(lines[i].strip())
                continue
            break
        stmt = " ".join(x.strip() for x in buf)
        if stmt:
            statements.append(stmt)
        i += 1
    return statements


def _struct_calls(expr: str) -> str:
    # Convert simple Blood struct literals for the three lane structs.
    pat = re.compile(r"\b(fdtable\.Config|vfs\.VfsConfig|vfs\.Rights)\s*\{([^}]*)\}")
    def repl(m):
        fields = []
        for part in m.group(2).split(","):
            if not part.strip():
                continue
            k, v = part.split(":", 1)
            fields.append(f"{k.strip()}={v.strip()}")
        return f"{m.group(1)}(" + ", ".join(fields) + ")"
    prev = None
    while prev != expr:
        prev = expr
        expr = pat.sub(repl, expr)
    return expr


def to_python_expr(expr: str) -> str:
    e = _struct_calls(expr.strip())
    # Strip explicit call-site `mut` and remove postfix `?` propagation; model
    # wrapper calls raise FdError/VfsError directly, so `?` is semantics-free
    # outside try/catch handling.
    e = re.sub(r"\bmut\s+", "", e)
    e = re.sub(r"(?<!\?)\?(?!\?)", "", e)
    e = e.replace("??", "?")  # not used in lane sources; fail closed if seen
    if "?" in e:
        raise SyntaxError(f"unsupported null-coalesce in {expr}")
    e = re.sub(r"\b([0-9][0-9_]*|0x[0-9a-fA-F_]+)u(?:8|16|32|64)\b",
               lambda m: m.group(1).replace("_", ""), e)
    # Enum/type namespaces and boolean/operator syntax.
    e = re.sub(r"\btrue\b", "True", e)
    e = re.sub(r"\bfalse\b", "False", e)
    e = e.replace("&&", " and ").replace("||", " or ")
    e = re.sub(r"!(?!=)", " not ", e)
    # .number()/.generation() on Tok already work; FdError enum refs resolve
    # through fdtable.FdError.X namespace objects.
    return e


TRY_ASSERT_RE = re.compile(
    r"^\(try\s*\{\s*let\s+_\s*=\s*(?P<expr>.+?)\?\s*false\s*\}\s*catch\s*\{\s*"
    r"(?P<variant>[A-Za-z0-9_.]+)\s*=>\s*true\s*,\s*e\s*=>\s*fail\s+e\s*,?\s*\}\)$",
    re.DOTALL,
)
TRY_IS_RE = re.compile(
    r"^\(try\s+(?P<expr>.+)\)\s+is\s+\.Err\((?P<variant>[A-Za-z0-9_.]+)\)$",
    re.DOTALL,
)


class TraceFailure(AssertionError):
    pass


def _normalize_variant(v: str) -> str:
    parts = v.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return v


def _exc_kind(exc: Exception) -> str:
    return getattr(exc, "full_kind", type(exc).__name__)


def _eval_condition(expr: str, env: dict):
    if expr.strip() == "()":
        return None
    m = TRY_ASSERT_RE.match(expr.strip())
    if m:
        inner = m.group("expr").strip()
        want = _normalize_variant(m.group("variant"))
        try:
            eval(to_python_expr(inner), {"__builtins__": {}}, env)
        except (fm.FdError, fm.VfsError) as exc:
            got = _exc_kind(exc)
            if got != want:
                raise TraceFailure(f"unexpected failure {got}, expected {want}")
            return True
        return False
    m = TRY_IS_RE.match(expr.strip())
    if m:
        inner = m.group("expr").strip()
        want = _normalize_variant(m.group("variant"))
        try:
            eval(to_python_expr(inner), {"__builtins__": {}}, env)
        except (fm.FdError, fm.VfsError) as exc:
            return _exc_kind(exc) == want
        return False
    py = to_python_expr(expr)
    return bool(eval(py, {"__builtins__": {}}, env))


def _eval_value(expr: str, env: dict):
    return eval(to_python_expr(expr), {"__builtins__": {}}, env)


def _env_globals():
    return {
        "fdtable": FdtableNS(),
        "vfs": VfsNS(),
        "Option": OptionNS(),
        "base_vfs": _base_vfs,
        "p": _p,
        "read_only": _read_only,
        "FdError": fm.FdError,
        "VfsError": fm.VfsError,
    }


def execute_statements(statements, env, assertions, prefix=""):
    for stmt in statements:
        stmt = stmt.strip()
        if not stmt or stmt == "()":
            continue
        if stmt.startswith("let "):
            m = re.match(
                r"^let\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=]+?)?\s*=\s*(.+)$",
                stmt, re.DOTALL)
            if not m:
                raise TraceFailure(f"{prefix}unsupported let: {stmt}")
            name, rhs = m.group(1), m.group(2).strip()
            val = _eval_value(rhs, env)
            if name != "_":
                env[name] = val
            continue
        if stmt.startswith("assert "):
            expr = stmt[len("assert "):].strip()
            try:
                ok = _eval_condition(expr, env)
            except (fm.FdError, fm.VfsError) as exc:
                raise TraceFailure(f"{prefix}unexpected failure {_exc_kind(exc)}: {stmt}") from exc
            assertions.append({"source": expr, "ok": bool(ok)})
            if not ok:
                raise TraceFailure(f"{prefix}assertion failed: {expr}")
            continue
        if stmt.startswith("need("):
            m = re.match(r"^need\s*\((.*)\)\??$", stmt, re.DOTALL)
            if not m:
                raise TraceFailure(f"{prefix}unsupported need: {stmt}")
            expr = m.group(1).strip()
            try:
                ok = _eval_condition(expr, env)
            except (fm.FdError, fm.VfsError) as exc:
                raise TraceFailure(f"{prefix}unexpected failure {_exc_kind(exc)}: {stmt}") from exc
            assertions.append({"source": stmt, "ok": bool(ok)})
            if not ok:
                raise TraceFailure(f"{prefix}need failed: {expr}")
            continue
        # Bare call statement with optional ? propagation.
        try:
            _eval_value(stmt, env)
        except (fm.FdError, fm.VfsError) as exc:
            raise TraceFailure(f"{prefix}unexpected failure {_exc_kind(exc)}: {stmt}") from exc
    return assertions


def block_statements(raw: str):
    return split_statements(raw)


def extract_test_blocks(raw_text: str):
    blocks = []
    for m in re.finditer(r'(?m)^test "([^"]+)"\s*\{', raw_text):
        i = m.end() - 1
        depth = 0
        ins = False
        while i < len(raw_text):
            c = raw_text[i]
            if ins:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    ins = False
            else:
                if c == '"':
                    ins = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
            i += 1
        body = raw_text[m.end():i]
        blocks.append((m.group(1), body))
    return blocks


def extract_fn_body(raw_text: str, fn_name: str):
    m = re.search(
        rf"(?m)^priv fn {re.escape(fn_name)}\s*\([^)]*\)\s*(?:->[^{{}}\n]*?)?\s*"
        rf"(?:fails\s*\{{[^}}]*\}})?\s*\{{",
        raw_text,
    )
    if not m:
        raise TraceFailure(f"function not found: {fn_name}")
    i = m.end() - 1
    depth = 0
    ins = False
    while i < len(raw_text):
        c = raw_text[i]
        if ins:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                ins = False
        else:
            if c == '"':
                ins = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
        i += 1
    return raw_text[m.end():i]


def run_all(lane: Path):
    lane = Path(lane)
    tests_text = (lane / "fdtable_tests.blood").read_text(encoding="utf-8")
    demo_text = (lane / "demo.blood").read_text(encoding="utf-8")
    results = []
    errors = []
    total_assertions = 0
    glob = _env_globals()
    for name, body in extract_test_blocks(tests_text):
        stmts = block_statements(body)
        env = dict(glob)
        assertions = []
        try:
            execute_statements(stmts, env, assertions, prefix=f"{name}: ")
            if not assertions:
                raise TraceFailure("test has no executed assertions")
            total_assertions += len(assertions)
            results.append({
                "file": "fdtable_tests.blood",
                "test": name,
                "assertions": len(assertions),
                "ok": True,
                "trace": assertions,
            })
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
            results.append({
                "file": "fdtable_tests.blood",
                "test": name,
                "assertions": len(assertions),
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "trace": assertions,
            })
    # Demo run() body: every need(...) call is an assertion.
    try:
        body = extract_fn_body(demo_text, "run")
        stmts = block_statements(body)
        assertions = []
        execute_statements(stmts, dict(glob), assertions, prefix="demo.run: ")
        # Ensure we captured the need(...) calls and didn't silently skip any.
        raw_needs = re.findall(r"\bneed\s*\(", strip_comments_keep_lines(body))
        if len(raw_needs) != len(assertions):
            raise TraceFailure(f"demo assertion mismatch: need calls={len(raw_needs)} traced={len(assertions)}")
        total_assertions += len(assertions)
        results.append({
            "file": "demo.blood",
            "test": "demo.run",
            "assertions": len(assertions),
            "ok": True,
            "trace": assertions,
        })
    except Exception as exc:  # noqa: BLE001
        errors.append(f"demo.run: {type(exc).__name__}: {exc}")
        results.append({
            "file": "demo.blood",
            "test": "demo.run",
            "assertions": 0,
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        })
    source_hashes = {
        "fdtable.blood": hashlib.sha256((lane / "fdtable.blood").read_bytes()).hexdigest(),
        "fdtable_tests.blood": hashlib.sha256((lane / "fdtable_tests.blood").read_bytes()).hexdigest(),
        "demo.blood": hashlib.sha256((lane / "demo.blood").read_bytes()).hexdigest(),
    }
    payload = {
        "schema": 1,
        "scope": (
            "host Python model trace of every fdtable_tests.blood assertion and "
            "demo.blood run() need assertion; restricted interpreter, not a Blood "
            "compiler/VM/native result"
        ),
        "ok": not errors,
        "errors": errors,
        "total_assertions": total_assertions,
        "native_test_count": sum(1 for r in results if r["file"] == "fdtable_tests.blood"),
        "demo_need_count": sum(1 for r in results if r["file"] == "demo.blood"),
        "results": results,
        "source_sha256": source_hashes,
    }
    lines = [
        f"{'PASS' if r['ok'] else 'FAIL'} {r['file']}::{r['test']} "
        f"assertions={r['assertions']}" + ("" if r["ok"] else f" error={r.get('error')}")
        for r in results
    ]
    if errors:
        lines += ["ERROR " + e for e in errors]
    lines.append(f"native-assertions: {'PASS' if not errors else 'FAIL'} "
                 f"tests={payload['native_test_count']} demo={payload['demo_need_count']} "
                 f"assertions={total_assertions} errors={len(errors)}")
    return payload, lines


def check_lane(lane: Path):
    return run_all(lane)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=None)
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    lane = (args.lane or LANE).resolve()
    payload, lines = run_all(lane)
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        ev = lane / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "native_assertions.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (ev / "native_assertions.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
