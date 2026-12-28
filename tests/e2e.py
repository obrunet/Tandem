#!/usr/bin/env python3
"""End-to-end tests against the real Binary Ninja and Ghidra, and a mock model server.

    cargo build && tests/e2e.py            # all of them, in parallel
    tests/e2e.py mcp                       # one

Needs gcc and a finished `tandem setup`. Works in a temporary directory; the user's config,
projects and Claude Desktop settings are not touched.
"""

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TANDEM = Path(os.environ.get("TANDEM", ROOT / "target/debug/tandem"))
DATA = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "tandem"
GHIDRA_PYTHON = os.environ.get("TANDEM_GHIDRA_PYTHON", DATA / "ghidra-venv/bin/python")
BINJA_USER = os.environ.get("TANDEM_BINJA_USER", Path.home() / ".binaryninja")
STRUCT = ("struct account { uint32_t id; uint32_t flags; char name[32]; uint64_t balance; "
          "struct account *next; };")


class Model(http.server.BaseHTTPRequestHandler):
    """Answers like an OpenAI-compatible server. The model name selects the behaviour."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(body)
        if self.headers.get("Authorization") != "Bearer k" or not self.path.startswith("/v1/"):
            return self.answer(401, {"error": "bad key"})
        if self.path == "/v1/embeddings":
            rows = [{"embedding": [t.lower().count(c) for c in "xyz"]} for t in body["input"]]
            return self.answer(200, {"data": rows})
        if self.server.failures:
            self.server.failures -= 1
            return self.answer(503, {"error": "busy"})
        last = body["messages"][-1]
        message = {"content": "The final answer."}
        if "response_format" in body:
            message = {"content": "<think>hm</think>" + json.dumps(self.analysis(last["content"]))}
        elif body.get("tools") and last["role"] == "user":
            code = "print(gh.function('main')['addr'])\ntry: bn.exec('1')\nexcept AttributeError: print('no native')"
            call = {"id": "c1", "type": "function", "function": {"name": "python", "arguments": json.dumps({"code": code})}}
            message = {"content": None, "tool_calls": [call]}
        elif body["model"] == "text" and "Output:" not in last["content"]:
            message = {"content": "Let me look.\n```python\nprint(6 * 7)\n```"}
        self.answer(200, {"choices": [{"message": message, "finish_reason": "stop"}]})

    @staticmethod
    def analysis(prompt):
        addr = re.search(r"^# \S+ at (0x\w+)", prompt, re.M).group(1)
        out = {"summary": f"Mock summary of {addr}.", "variables": [], "structs": [], "comments": [],
               "function_name": {"name": f"fn_{addr[2:]}", "confidence": 0.9, "rationale": "mock"}}
        if "strncpy" in prompt and "calloc" in prompt:
            out["structs"] = [{"source": STRUCT, "var": "puVar1", "confidence": 0.9, "rationale": ""}]
            out["variables"] = [
                {"var": "arg1", "new_name": "id", "new_type": "uint32_t", "confidence": 0.8, "rationale": ""},
                {"var": "param_2", "new_name": "guess", "new_type": "", "confidence": 0.2, "rationale": ""}]
        return out

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Env:
    def __init__(self, name):
        self.dir = Path(tempfile.mkdtemp(prefix=f"tandem-{name}-"))
        self.model = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
        self.model.requests, self.model.failures = [], 0
        threading.Thread(target=self.model.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{self.model.server_port}/v1"
        (self.dir / "config.toml").write_text(f"""
data_dir = "{self.dir}/data"
default_llm = "native"
[binja]
user_dir = "{BINJA_USER}"
[ghidra]
python = "{GHIDRA_PYTHON}"
[llm.native]
base_url = "{url}"
model = "native"
api_key = "k"
[llm.text]
base_url = "{url}"
model = "text"
api_key = "k"
tool_mode = "text"
[llm.badkey]
base_url = "{url}"
model = "native"
[embeddings]
base_url = "{url}"
model = "e"
api_key = "k"
""")
        self.env = {**os.environ, "TANDEM_CONFIG": str(self.dir / "config.toml"), "NO_PROXY": "127.0.0.1"}
        self.binary = self.dir / "vault"
        subprocess.run(["gcc", "-O1", "-w", "-s", "-fno-stack-protector", "-o", self.binary, ROOT / "tests/vault.c"],
                       check=True)

    def run(self, *args, stdin=None, ok=True):
        done = subprocess.run([TANDEM, *map(str, args)], input=stdin, env=self.env, text=True, capture_output=True,
                              timeout=170)
        assert (done.returncode == 0) == ok, f"{args}: {done.stdout}\n{done.stderr}"
        return done.stdout if ok else done.stderr

    def script(self, code):
        return self.run("exec", self.binary, stdin=code)

    def close(self):
        self.model.shutdown()
        shutil.rmtree(self.dir)


def test_changes(t):
    """Changes reach both databases, survive reopening, and can be undone in both."""
    out = t.script(f"""
import json
ana.sync_functions()
new = next(f["addr"] for f in ana.rank(20) if set(ana.neighbors(f["addr"])["apis"]) == {{"calloc", "strncpy"}})
before = bn.decompile(new), gh.decompile(new)
r = ana.apply([
    {{"kind": "create_struct", "source": {STRUCT!r}, "function": new, "var": "puVar1"}},
    {{"kind": "rename_function", "function": new, "name": "new_account"}},
    {{"kind": "rename_variable", "function": new, "var": "result", "name": "acct"}},
    {{"kind": "rename_variable", "function": new, "var": "param_3", "name": "balance"}},
    {{"kind": "retype_variable", "function": new, "var": "arg3", "type": "uint64_t"}},
    {{"kind": "comment_at", "address": new, "text": "hello"}}])
assert all(x["status"] == "applied" and "warnings" not in x for x in r), r
bad = ana.apply([{{"kind": "rename_variable", "function": new, "var": "nope", "name": "x"}}])[0]
assert bad["status"] == "failed", bad
print(json.dumps([new, before, [x["id"] for x in r]]))
""")
    new, before, ids = json.loads(out.strip().splitlines()[-1])
    out = t.script(f"""
for e in (bn, gh):
    code = e.decompile("new_account")
    for want in ("acct->id", "acct->balance = balance", "uint64_t balance"):
        assert want in code, (want, code)
    assert len(e.xrefs({new!r})) >= 2
assert ana.search("account")[0]["name"] == "new_account"
print(ana.undo({ids}))
after = bn.decompile({new!r}), gh.decompile({new!r})
print(after[0]); print(after[1])
assert "new_account" not in after[0] + after[1] and "acct" not in after[0] + after[1]
assert "account" not in bn.types() and "account" not in gh.types()
""")
    assert "'errors'" not in out, out


def test_analysis(t):
    """The unattended analysis, model questions, and the model client's error handling."""
    t.model.failures = 1
    result = json.loads(t.run("analyze", t.binary, "-n", "6"))
    assert result["analyzed"] == 6 and not result["failures"], result
    assert result["proposed"] == 1 and result["overview"] == "The final answer.", result
    report = Path(result["report"]).read_text()
    assert "Mock summary" in report and "param_2 -> guess" in report, report
    order = [re.search(r"^# (\S+) at", r["messages"][1]["content"], re.M).group(1)
             for r in t.model.requests if "response_format" in r]
    assert order[-1] == "main", order  # callees first
    out = t.script("""
top = ana.rank(1, True)[0]["addr"]
for e in (bn, gh):
    code = "\\n".join(e.decompile(f["addr"]) for f in e.functions() if f["name"].startswith("fn_"))
    assert "->balance" in code and "uint32_t id" in code, code
    assert "Mock summary" in e.function(top)["comment"]
p = ana.actions("proposed"); print(len(p))
print(ana.accept([p[0]["id"]])[0]["status"], ana.rank(5))
e = ai.explain(top, "mlil"); print(e["text"], ai.rate(e["feedback_id"], 1), len(ai.feedback(True)))
print(ai.ask(f"What? #func({top})", agentic=False)["scripts_run"])
rag.add("a", "xxxx"); rag.add("b", "yyyy zzzz"); print(rag.search("x x", 1, "vector")[0]["document"])
""")
    assert out.split("\n")[:5] == ["1", "applied []", "The final answer. True 1", "0", "a"], out


def test_ask(t):
    """The agent loop with native tool calls and with fenced code, continuing a chat, and a bad key."""
    main = t.script("print(bn.function('main')['addr'])")
    t.script("ana.sync_functions(); assert 'main' in [n['name'] for n in ana.sync_names()]")
    assert t.run("ask", t.binary, "What is this?") == "The final answer.\n"
    tool = [m for r in t.model.requests for m in r["messages"] if m["role"] == "tool"][-1]
    assert tool["content"] == f"{main}no native\n", tool
    system = t.model.requests[-1]["messages"][0]["content"]
    assert "ana.rank" in system or "rank(n=" in system
    assert "exec(code" not in system and "ai, through" not in system
    t.run("ask", t.binary, "And?", "--model", "text", "--chat", "1")
    contents = [m["content"] or "" for m in t.model.requests[-1]["messages"]]
    assert "What is this?" in contents and any(c == "Output:\n42\n" for c in contents), contents
    assert "401" in t.run("ask", t.binary, "x", "--model", "badkey", ok=False)


def test_mcp(t):
    """What Claude Desktop sees, over stdio."""
    p = subprocess.Popen([TANDEM, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         env=t.env, text=True)
    count = 0

    def rpc(method, params=None):
        nonlocal count
        count += 1
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": count, "method": method, "params": params or {}}) + "\n")
        p.stdin.flush()
        while True:
            message = json.loads(p.stdout.readline())
            if message.get("id") == count:
                return message["result"]

    def tool(name, ok=True, **args):
        r = rpc("tools/call", {"name": name, "arguments": args})
        assert bool(r.get("isError")) != ok, r
        return r["content"][0]["text"]

    rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
    p.stdin.write('{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
    tools = {x["name"]: x for x in rpc("tools/list")["tools"]}
    assert set(tools) == {"open", "execute", "native_api", "analyze_with_model", "job", "save"}, set(tools)
    assert "struct_accesses(f)" in tools["execute"]["description"]
    print("  tool definitions:", len(json.dumps(list(tools.values()))), "characters")
    assert rpc("prompts/list")["prompts"][0]["name"] == "analyze_binary"
    assert "open one first" in tool("execute", ok=False, code="1")
    opened = json.loads(tool("open", path=str(t.binary)))
    assert opened["engines"] == ["binja", "ghidra"] and not opened["warnings"], opened
    assert opened["look_at_first"][0]["name"] == "main"
    assert tool("execute", code="1 + 1") == "2\n"
    assert "ZeroDivisionError" in tool("execute", ok=False, code="print('a')\n1 / 0")
    assert "Timed out" in tool("execute", ok=False, code="while True: pass", timeout=1)
    assert "[cut:" in tool("execute", code="'x' * 100000")
    assert tool("execute", code="""
import os, socket
try: socket.create_connection(("1.1.1.1", 53), 2); print("network")
except OSError: print("no network")
print(os.path.exists("/home"), hasattr(bn, "write_raw"), hasattr(bn, "save"))
n = open("../skills/mine.py", "w").write("x = 5")""") == "no network\nFalse False False\n"
    assert tool("execute", code="import mine; mine.x") == "5\n"
    assert tool("execute", code="print(bn.exec('len(list(bv.functions)) > 5'), gh.exec('program.getName()'))"
                ).split() == ["true", "vault"]
    # A failing native script leaves nothing behind.
    tool("execute", ok=False, code="gh.exec(\"flat.createLabel(flat.toAddr(0x401344), 'zz', True)\\n1/0\")")
    assert "zz" not in tool("execute", code="gh.exec(\"[s.getName() for s in program.getSymbolTable().getAllSymbols(True)]\")")
    assert "get_function_at" in tool("native_api", engine="binja", query="BinaryView get_function_at")
    assert "getFunctionAt" in tool("native_api", engine="ghidra", query="FunctionManager")
    paths = json.loads(tool("save"))
    assert all(Path(x).exists() for x in paths.values()), paths
    job = json.loads(tool("analyze_with_model", functions=2))
    for _ in range(3):
        job = json.loads(tool("job", id=job["job"], wait=50))
    assert job["status"] == "done" and job["result"]["analyzed"] == 2, job
    p.stdin.close()
    assert p.wait(60) == 0


def test_http(t):
    """The transport of GUI mode: the headless server behind an HTTP bridge that answers as SSE.
    The GUI itself needs a display and is not covered."""
    engine = subprocess.Popen(["/opt/binaryninja/binaryninja_mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, env={**os.environ, "BN_USER_DIRECTORY": str(BINJA_USER)})

    class Bridge(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.headers["Authorization"] == "Bearer s3"
            assert body["method"] == "initialize" or self.headers["Mcp-Session-Id"] == "abc"
            engine.stdin.write(json.dumps(body) + "\n")
            engine.stdin.flush()
            line = b"" if "id" not in body else b"event: message\ndata: " + engine.stdout.readline().encode() + b"\n"
            self.send_response(200 if line else 202)
            self.send_header("Mcp-Session-Id", "abc")
            self.send_header("Content-Length", str(len(line)))
            self.end_headers()
            self.wfile.write(line)

    bridge = http.server.HTTPServer(("127.0.0.1", 0), Bridge)
    threading.Thread(target=bridge.serve_forever, daemon=True).start()
    path = t.dir / "config.toml"
    path.write_text(path.read_text().replace(
        "[binja]", f'[binja]\ngui_url = "http://127.0.0.1:{bridge.server_port}/mcp"\ngui_token = "s3"'))
    out = t.script("print(ana.status()['engines'], bn.exec('1 + 1'), bn.function('main')['name'])")
    assert out == "['binja', 'ghidra'] 2\n main\n", out
    bridge.shutdown()
    engine.stdin.close()
    engine.wait(30)


TESTS = {k[5:]: v for k, v in list(globals().items()) if k.startswith("test_")}


def main():
    names = sys.argv[1:] or list(TESTS)
    if len(names) > 1:
        # Two at a time: each runs a JVM and a Binary Ninja.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(2) as pool:
            codes = list(pool.map(lambda n: subprocess.run([sys.executable, __file__, n]).returncode, names))
        sys.exit(any(codes))
    env = Env(names[0])
    try:
        TESTS[names[0]](env)
        print("ok  ", names[0])
    except BaseException:
        print("FAIL", names[0])
        raise
    finally:
        env.close()


if __name__ == "__main__":
    main()
