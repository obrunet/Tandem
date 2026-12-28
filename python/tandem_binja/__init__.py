"""Tandem's Binary Ninja plugin.

Registers two tools with Binary Ninja's own MCP server (headless `binaryninja_mcp` and the GUI
server alike). Tandem's Rust server is their only intended caller.
"""

import json
import traceback

from binaryninja import mcp

from .backend import Backend
from .tandem_common import ApiError


@mcp.tool()
def tandem_call(call: mcp.ToolCall, method: str, args: str = "{}") -> dict:
    """Internal to Tandem: calls one method of the portable analysis API.

    :param method: Method name.
    :param args: JSON object of keyword arguments.
    """
    try:
        return {"ok": True, "result": Backend(call.binary_view).dispatch(method, json.loads(args))}
    except ApiError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()}


@mcp.tool(destructive=True)
def tandem_exec(call: mcp.ToolCall, code: str, timeout: float = 60.0) -> dict:
    """Internal to Tandem: runs Python against the BinaryView. Changes are reverted on error.

    :param code: Python source. `bv`, `bn` and `api` are in scope.
    :param timeout: Seconds before the code is interrupted.
    """
    return Backend(call.binary_view).exec(code, timeout)
