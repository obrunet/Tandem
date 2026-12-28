"""Code shared by the Binary Ninja plugin and the Ghidra worker. Standard library only."""

import ast
import io
import json
import re
import sys
import time
import traceback

CODE_NAME = "<tandem>"


class CodeTimeout(BaseException):
    """BaseException, so that `except Exception` in the executed code cannot swallow it."""


class ApiError(Exception):
    """An error whose message is meant for the caller; reported without a traceback."""


def hexa(value):
    return None if value is None else hex(value)


def to_int(value):
    """Accepts 4198400, '0x401000' or '4198400'. Returns None when it is not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            return None
    return None


def render(value):
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, indent=1, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(value)


def run_code(code, namespace, timeout):
    """Runs code and returns {ok, output, error}. A trailing expression is rendered like in a REPL.

    The deadline is enforced by a trace function that only follows frames of the executed code, so
    the exception can never surface inside an engine's own wrapper or destructor.
    """
    out = io.StringIO()
    try:
        tree = ast.parse(code, CODE_NAME)
    except SyntaxError as exc:
        return {"ok": False, "output": "", "error": f"SyntaxError: {exc}"}
    tail = None
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        tail = ast.Expression(tree.body.pop().value)

    deadline = time.monotonic() + timeout

    def local_trace(frame, event, arg):
        if time.monotonic() > deadline:
            raise CodeTimeout()
        return local_trace

    def global_trace(frame, event, arg):
        return local_trace if frame.f_code.co_filename == CODE_NAME else None

    namespace = dict(namespace)
    namespace["__name__"] = "__tandem__"
    namespace["print"] = lambda *a, **k: print(*a, **{"file": out, **k})
    error = None
    previous = sys.gettrace()
    sys.settrace(global_trace)
    try:
        exec(compile(tree, CODE_NAME, "exec"), namespace)
        if tail is not None:
            value = eval(compile(tail, CODE_NAME, "eval"), namespace)
            if value is not None:
                out.write(render(value) + "\n")
    except CodeTimeout:
        error = f"Timed out after {timeout:g}s. Narrow the work, or raise the timeout."
    except SystemExit:
        pass
    except BaseException as exc:  # includes Java exceptions surfaced by JPype
        error = short_traceback(exc)
    finally:
        sys.settrace(previous)
    return {"ok": error is None, "output": out.getvalue(), "error": error}


def short_traceback(exc):
    frames = [f for f in traceback.extract_tb(exc.__traceback__) if f.filename == CODE_NAME]
    where = "".join(f"  line {f.lineno}, in {f.name}\n" for f in frames)
    return f"{where}{type(exc).__name__}: {exc}"


STDINT = {
    "int8_t": "signed char", "uint8_t": "unsigned char",
    "int16_t": "short", "uint16_t": "unsigned short",
    "int32_t": "int", "uint32_t": "unsigned int",
    "int64_t": "long long", "uint64_t": "unsigned long long",
}


def split_array(type_text):
    """'char [4][8]' -> ('char', '[4][8]')."""
    match = re.match(r"^(.*?)\s*((?:\[\w*\]\s*)*)$", type_text.strip(), re.S)
    return match.group(1).strip(), match.group(2).replace(" ", "")
