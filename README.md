# Tandem

Inspired by [BinAssist](https://github.com/symgraph/BinAssist) and [binja-codemode-mcp](https://github.com/akrutsinger/binja-codemode-mcp).  

An MCP server that puts Binary Ninja and Ghidra side by side for a language model. Claude Desktop (or any MCP
client) opens a binary in both, reads both decompilations, sees where they disagree, and writes names, types, structs
and comments into **both** databases. The same analysis can run unattended with a local model behind LiteLLM, vLLM or
OpenRouter.

It uses [code execution](https://www.anthropic.com/engineering/code-execution-with-mcp) instead of dozens of tools:
the model gets six, and does nearly everything by writing Python for `execute`.

```python
ana.sync_functions(); ana.sync_names()         # each engine gets what only the other found
for f in ana.rank(5): print(f["addr"], f["name"], f["why"])
print(ana.context("0x40120c"))                 # both decompilations, disagreements, struct evidence
ana.apply([
    {"kind": "create_struct", "function": "0x40120c", "var": "puVar1", "source":
     "struct account { uint32_t id; uint32_t flags; char name[32]; uint64_t balance; struct account *next; };"},
    {"kind": "rename_function", "function": "0x40120c", "name": "new_account"},
    {"kind": "rename_variable", "function": "0x40120c", "var": "arg3", "name": "balance"},   # param_3 in Ghidra
])
```

## Install

Needs Linux, Rust, Ghidra 12 and a Binary Ninja edition with the headless MCP server `binaryninja_mcp` (Personal has
it). Start Binary Ninja once first, so that its user directory exists. Recommended: `uv` and `bubblewrap`.

```sh
cargo build --release
target/release/tandem setup --desktop
target/release/tandem doctor
```

`setup` installs a plugin in `~/.binaryninja/plugins/tandem`, a private Python environment with the PyGhidra that ships
with Ghidra, and a commented config in `~/.config/tandem/config.toml`. `--desktop` also adds the server to Claude
Desktop's config, after a backup. Run `setup` again after updating. Then restart Claude Desktop and ask, for example,
*"Open /path/to/crackme with tandem and analyze it"*, or pick the prompt `analyze_binary`.

## Local and other models

With Claude Desktop, Claude does the thinking and no other model is needed. For anything else, add a section for an
OpenAI-compatible server to the config:

```toml
default_llm = "vllm"

[llm.vllm]
base_url = "http://localhost:8000/v1"
model = "Qwen/Qwen3-Coder-30B-A3B-Instruct"
tool_mode = "text"        # or "native", if the server was started with a tool call parser
```

```sh
tandem analyze ./crackme -n 20                 # names, types, structs, comments, report; saves both databases
tandem ask ./crackme "How is the password checked?"
tandem explain ./crackme main
tandem rag add protocol-spec.md                # reference documents for --rag
tandem exec ./crackme script.py                # the same scripts Claude writes
```

Claude can start the same analysis with the tool `analyze_with_model`. Suggestions below `min_confidence` are not
applied but listed in the report; `ana.accept([ids])` applies them and `ana.undo([ids])` reverts any change.

## Where things are

Each binary gets a directory in `~/.local/share/tandem/projects`:

| | |
|---|---|
| `<name>.bndb` | Binary Ninja database |
| `ghidra/<name>.gpr` | Ghidra project |
| `tandem.db` | index, summaries, journal of changes, chats |
| `workspace/`, `skills/` | files and modules the scripts wrote; `report.md` |

If you open a `.bndb` of your own, changes are saved into that file. Ghidra locks its projects, so close a project in
the Ghidra GUI before opening the binary here, and the other way round.

To work in the running Binary Ninja GUI instead of a headless process, turn on `ui.mcp.enabled` there, choose
*Plugins > MCP > Start Server*, and set `gui_url` in the config.

## Security

- Scripts run in a bubblewrap sandbox: no network, no home directory, only their workspace. `tandem doctor` tells
  whether it works on your system. Without it scripts run with your rights, unless `code.sandbox = "on"`.
- `bn.exec()` and `gh.exec()` run code *inside* the engines, with your full rights. A malicious binary can contain text
  aimed at the model, so for hostile samples set `code.native = false` or use a VM. The unattended agent never has
  them unless you set `agent_native = true`.
- The binary itself is never run.
- Code of the binary goes to whichever model you use.

## How it cross-checks

- **Addresses.** Ghidra's image is moved to Binary Ninja's base, so an address means the same in both.
- **Functions and strings** only one engine found: `ana.xcheck_all()`, `ana.sync_functions()`.
- **Variables** are paired by parameter index, by stack slot, or by the instructions that touch them. That is how a
  rename reaches `param_3` when you say `arg3`. If there is no counterpart, the action reports `partial`.
- **Structs.** Both engines report which offsets are accessed through a pointer. A new struct is checked against that,
  and its layout is compared between the two.
- `ana.security()` follows the call graph from input to dangerous functions. It shows what is reachable, not proven
  data flow.

## Compared to BinAssist

| [BinAssist](https://github.com/symgraph/BinAssist) | Here |
|---|---|
| Explain function / instruction, IL levels, editable | `ai.explain`, `ai.explain_at`, `ana.note` |
| Query, chat history, `#func` `#addr` `#range` | `tandem ask`, `ai.ask`, `ai.chats` |
| ReAct agent | `ai.ask` and `tandem ask`, with scripts as the actions |
| Actions with confidence and selective apply | `ai.suggest`, `ana.propose/apply/accept/reject/undo` |
| Semantic graph, search, communities, security, visual graph | `ana.search/neighbors/communities/security/graph` (Mermaid, Graphviz) |
| RAG: text, vector, hybrid | `tandem rag`, `rag.*` |
| RLHF data set | `ai.rate`, `ai.feedback` |
| Reasoning effort, providers | `[llm.*]`, any OpenAI-compatible server |

Left out: the SymGraph cloud service, OAuth logins to model providers, connecting to further MCP servers, the sidebar
inside Binary Ninja, and streaming output.

## Development

```sh
cargo test                       # units
cargo build && tests/e2e.py      # against the real engines, with a mock model server
```

`python/tandem_binja/backend.py` and `python/ghidra_worker.py` implement the same methods; `src/api.rs` lists what
scripts can call and generates the reference the model reads.
