//! What scripts can call. This one table feeds the dispatcher, the argument checks in the driver
//! and the reference shown to the model.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

use crate::{
    actions::{self, Action},
    ai,
    driver::Origin,
    engine::Kind,
    graph,
    session::{App, Binary, hex, parse_addr},
    xcheck,
};

/// (signature, description). Engine methods exist on both `bn` and `gh`.
const ENGINE: &[(&str, &str)] = &[
    ("info()", "architecture, base, entry, sections, database path"),
    ("functions()", "every function: addr, name, size, callees, strings..."),
    ("function(f)", "prototype, comment, callers, callees, vars [{name, type, kind, offset, param, refs}]"),
    ("decompile(f)", "C text"),
    ("disasm(f)", "assembly text"),
    ("il(f, level=)", "bn: llil, mlil or hlil; gh: p-code"),
    ("xrefs(a)", "references to an address or symbol"),
    ("strings(min_length=)", "[{addr, value}]"),
    ("imports()", ""),
    ("exports()", ""),
    ("read(a, length)", "bytes as hex; use bytes.fromhex()"),
    ("types()", "names of the types in the database"),
    ("struct_accesses(f)", "offsets dereferenced from each pointer"),
    ("create_function(a)", "where the engine missed one"),
];

const NATIVE: (&str, &str) = (
    "exec(code, timeout=)",
    "runs Python inside the engine with its native API (bn: `bv`, `bn`; gh: `program`, `flat`, `monitor`) and returns what it prints",
);

const ANA: &[(&str, &str)] = &[
    ("status()", "open binary, engines, databases, index size"),
    ("rank(n=, include_done=)", "most interesting functions first, with reasons; skips summarized ones"),
    (
        "context(f)",
        "text with all there is on a function: both decompilations, disagreements, variable pairs, struct evidence, callee summaries. Start here",
    ),
    ("search(query, limit=)", "full text over names, summaries, strings, imports"),
    ("neighbors(f, depth=)", "callers and callees with their summaries"),
    ("apply(actions, min_confidence=)", "changes both databases; less confident actions become proposals"),
    ("propose(actions)", "records actions without applying them"),
    ("actions(status=, limit=)", "journal: proposed, applied, partial, failed, undone..."),
    ("accept(ids)", "applies proposals"),
    ("reject(ids)", ""),
    ("undo(ids)", "reverts applied actions, newest first"),
    ("summarize(f, text)", "stores a function's summary and writes it as its comment in both databases"),
    ("structs(f)", "merged struct evidence of both engines"),
    ("make_struct(f, var, name)", "builds a struct from that evidence, defines it and retypes var"),
    ("xcheck(f)", "how the engines disagree on a function"),
    ("xcheck_all(limit=)", "the same program-wide: missing functions, strings, top functions"),
    ("sync_functions()", "creates in each engine the functions only the other found"),
    ("sync_names()", "copies function names one engine has and the other lacks"),
    ("security()", "source-to-sink call paths, format strings, risky functions"),
    ("communities()", "clusters of related functions"),
    ("graph(format=, f=, depth=)", "call graph as mermaid or dot"),
    ("index()", "rebuilds the index after changes made outside ana.apply"),
    ("note(key, text=)", "reads or writes a note kept with the binary"),
    ("notes()", ""),
    ("report()", "writes report.md to the workspace and returns it"),
    ("save()", "saves the Binary Ninja and Ghidra databases"),
];

const AI: &[(&str, &str)] = &[
    (
        "explain(f, level=, rag=)",
        "explanation by the configured model, kept as note explain:<addr>; level adds llil, mlil, hlil or disasm",
    ),
    ("explain_at(a)", "explains one instruction in its context"),
    ("suggest(f)", "proposes names, types, structs; review with ana.actions('proposed')"),
    ("analyze(f, min_confidence=)", "suggest, apply and summarize one function"),
    ("ask(question, chat=, agentic=, rag=)", "question about the binary; expands #func(x), #addr(x), #range(a, b)"),
    ("chats()", ""),
    ("chat(id)", ""),
    ("delete_chat(id)", ""),
    ("rate(id, rating)", "1 or -1 for an answer, for the training set"),
    ("feedback(rated_only=)", "collected prompts, answers and ratings"),
];

const RAG: &[(&str, &str)] = &[
    ("search(query, limit=, mode=)", "reference documents; mode text, vector or hybrid"),
    ("add(name, text)", ""),
    ("list()", ""),
    ("delete(name)", ""),
];

fn parts(signature: &str) -> (&str, Vec<&str>) {
    let (name, rest) = signature.split_once('(').unwrap();
    let params = rest.trim_end_matches(')').split(", ").filter(|p| !p.is_empty());
    (name, params.collect())
}

fn namespaces(origin: Origin, native: bool, llm: bool) -> Vec<(&'static str, Vec<(&'static str, &'static str)>)> {
    let mut engine = ENGINE.to_vec();
    if native {
        engine.push(NATIVE);
    }
    let mut out = vec![("bn", engine.clone()), ("gh", engine), ("ana", ANA.to_vec()), ("rag", RAG.to_vec())];
    // The agent does not get to start agents.
    if llm && origin == Origin::Client {
        out.push(("ai", AI.to_vec()));
    }
    out
}

fn available(app: &App, origin: Origin) -> Vec<(&'static str, Vec<(&'static str, &'static str)>)> {
    let native = if origin == Origin::Client { app.config.code.native } else { app.config.code.agent_native };
    namespaces(origin, native, !app.config.llm.is_empty())
}

/// `{ns: {method: [param, ...]}}` for the driver.
pub fn spec(app: &App, origin: Origin) -> Value {
    let mut out = json!({});
    for (ns, methods) in available(app, origin) {
        for (signature, _) in methods {
            let (name, params) = parts(signature);
            out[ns][name] = params.iter().map(|p| p.trim_end_matches('=')).collect();
        }
    }
    out
}

pub fn reference(app: &App, origin: Origin) -> String {
    let mut out = String::from(
        "Python 3 with these objects in scope. `x=` marks an optional argument. A function `f` is an address \
         (\"0x401000\") or a name; both engines use the same addresses. Failed calls raise CallError.\n",
    );
    for (ns, methods) in available(app, origin) {
        let title = match ns {
            "bn" => "\nbn (Binary Ninja) and gh (Ghidra), one engine at a time:\n",
            "gh" => continue,
            "ana" => "\nana, across both engines:\n",
            "ai" => "\nai, through the user's own model:\n",
            _ => "\nrag:\n",
        };
        out += title;
        for (signature, description) in methods {
            out += &format!("  {signature}{}{description}\n", if description.is_empty() { "" } else { "  - " });
        }
    }
    out + "
Actions are dicts:
  {\"kind\": \"rename_function\", \"function\": f, \"name\": n}
  {\"kind\": \"rename_variable\", \"function\": f, \"var\": v, \"name\": n}   v is its name in either engine; the twin is found
  {\"kind\": \"retype_variable\", \"function\": f, \"var\": v, \"type\": \"struct account *\"}
  {\"kind\": \"create_struct\", \"source\": \"struct account { uint32_t id; ... };\", \"function\": f, \"var\": v}   function and var optional: also retypes v
  {\"kind\": \"set_prototype\", \"function\": f, \"source\": \"int check(const char *input)\"}
  {\"kind\": \"comment_function\", \"function\": f, \"text\": t}   {\"kind\": \"comment_at\", \"address\": a, \"text\": t}
  {\"kind\": \"rename_data\", \"address\": a, \"name\": n}   {\"kind\": \"retype_data\", \"address\": a, \"type\": t}
  each optionally with \"confidence\" (0-1) and \"rationale\". Both engines are changed and it can be undone.
The current directory is a workspace kept with the binary. Modules written to ../skills can be imported by later scripts.
"
}

struct Args<'a>(&'a Map<String, Value>);

impl Args<'_> {
    fn value(&self, key: &str) -> Value {
        self.0.get(key).cloned().unwrap_or(Value::Null)
    }
    fn need(&self, key: &str) -> Result<Value> {
        self.0.get(key).filter(|v| !v.is_null()).cloned().with_context(|| format!("missing argument {key}"))
    }
    fn text(&self, key: &str) -> Result<String> {
        self.need(key)?.as_str().map(str::to_owned).with_context(|| format!("{key} must be a string"))
    }
    fn opt_text(&self, key: &str) -> Option<String> {
        self.0.get(key).and_then(Value::as_str).map(str::to_owned)
    }
    fn number(&self, key: &str, default: u64) -> u64 {
        self.0.get(key).and_then(Value::as_u64).unwrap_or(default)
    }
    fn float(&self, key: &str) -> Option<f64> {
        self.0.get(key).and_then(Value::as_f64)
    }
    fn flag(&self, key: &str) -> Option<bool> {
        self.0.get(key).and_then(Value::as_bool)
    }
    fn ids(&self) -> Result<Vec<i64>> {
        let ids = self.need("ids")?;
        let list = ids.as_array().cloned().unwrap_or_else(|| vec![ids]);
        list.iter().map(|i| i.as_i64().context("ids are numbers")).collect()
    }
    fn actions(&self) -> Result<Vec<Action>> {
        let actions = self.need("actions")?;
        let list = if actions.is_object() { vec![actions] } else { serde_json::from_value(actions)? };
        list.into_iter()
            .enumerate()
            .map(|(i, a)| serde_json::from_value(a).with_context(|| format!("action {i}")))
            .collect()
    }
}

pub async fn dispatch(
    app: &Arc<App>,
    bin: &Arc<Binary>,
    origin: Origin,
    ns: &str,
    method: &str,
    args: &Map<String, Value>,
) -> Result<Value> {
    // The driver checks this too, but the driver runs inside the sandbox, on the script's side.
    let known = available(app, origin)
        .into_iter()
        .any(|(n, methods)| n == ns && methods.iter().any(|(s, _)| parts(s).0 == method));
    if !known {
        bail!("{ns}.{method} is not available");
    }
    let a = Args(args);
    match ns {
        "bn" | "gh" => {
            let kind = if ns == "bn" { Kind::Binja } else { Kind::Ghidra };
            if method == "exec" {
                let seconds = a.number("timeout", app.config.code.timeout_seconds);
                let done = app.exec(bin, kind, &a.text("code")?, seconds).await?;
                if done["ok"] != true {
                    bail!("{}{}", done["output"].as_str().unwrap_or(""), done["error"].as_str().unwrap_or("failed"));
                }
                return Ok(done["output"].clone());
            }
            let mut args = args.clone();
            args.retain(|_, v| !v.is_null());
            app.call(bin, kind, method, args.into()).await
        }
        "ana" => ana(app, bin, method, a).await,
        "ai" => ai_call(app, bin, method, a).await,
        "rag" => match method {
            "search" => {
                let mode = a.opt_text("mode").unwrap_or("hybrid".into());
                app.rag.search(&a.text("query")?, a.number("limit", 5) as usize, &mode).await
            }
            "add" => app.rag.add(&a.text("name")?, &a.text("text")?).await,
            "list" => app.rag.list(),
            "delete" => Ok(app.rag.delete(&a.text("name")?)?.into()),
            _ => bail!("no such method"),
        },
        _ => bail!("no such namespace"),
    }
}

async fn ana(app: &Arc<App>, bin: &Arc<Binary>, method: &str, a: Args<'_>) -> Result<Value> {
    let func = async || bin.resolve(app, &a.need("f")?).await;
    Ok(match method {
        "status" => status(bin)?,
        "index" => graph::index(app, bin).await?,
        "rank" => graph::rank(bin, a.number("n", 15) as usize, a.flag("include_done").unwrap_or(false))?.into(),
        "search" => {
            let found = bin.store.search(&a.text("query")?, a.number("limit", 20) as usize)?;
            let row = |f: crate::store::Func| json!({"addr": hex(f.addr), "name": f.name, "summary": f.summary, "flags": f.flags});
            found.into_iter().map(row).collect()
        }
        "context" => ai::context(app, bin, func().await?).await?.into(),
        "neighbors" => graph::neighborhood(bin, func().await?, a.number("depth", 1) as usize)?,
        "communities" => graph::communities(bin)?,
        "security" => graph::security(app, bin).await?,
        "graph" => {
            let root = if a.value("f").is_null() { None } else { Some(func().await?) };
            let format = a.opt_text("format").unwrap_or("mermaid".into());
            graph::export(bin, &format, root, a.number("depth", 2) as usize)?.into()
        }
        "xcheck" => xcheck::function(app, bin, func().await?).await?,
        "xcheck_all" => xcheck::binary(app, bin, a.number("limit", 25) as usize).await?,
        "sync_functions" => graph::sync_functions(app, bin).await?,
        "sync_names" => graph::sync_names(app, bin).await?,
        "structs" => xcheck::struct_evidence(app, bin, func().await?).await?.into(),
        "make_struct" => {
            let (f, var, name) = (func().await?, a.text("var")?, a.text("name")?);
            let evidence = xcheck::struct_evidence(app, bin, f).await?;
            let group = evidence
                .iter()
                .find(|g| g["var"]["binja"] == *var || g["var"]["ghidra"] == *var)
                .with_context(|| format!("no struct-like accesses through {var:?}"))?;
            let (source, skipped) = actions::struct_source(&name, &group["fields"])?;
            let action = Action {
                kind: "create_struct".into(),
                function: hex(f).into(),
                var: Some(var),
                source: Some(source.clone()),
                ..Default::default()
            };
            let done = actions::apply(app, bin, vec![action], 0.0).await?;
            json!({"source": source, "skipped": skipped, "result": done[0]})
        }
        "apply" => actions::apply(app, bin, a.actions()?, a.float("min_confidence").unwrap_or(0.0)).await?.into(),
        "propose" => actions::propose(bin, a.actions()?)?.into(),
        "actions" => bin.store.actions(a.opt_text("status").as_deref(), a.number("limit", 50) as usize)?.into(),
        "accept" => actions::accept(app, bin, &a.ids()?).await?.into(),
        "reject" => {
            actions::reject(bin, &a.ids()?)?;
            Value::Null
        }
        "undo" => {
            let mut ids = a.ids()?;
            ids.sort_by_key(|i| std::cmp::Reverse(*i));
            let mut out = vec![];
            for id in ids {
                out.push(actions::undo(app, bin, id).await?);
            }
            out.into()
        }
        "summarize" => ai::store_summary(app, bin, func().await?, &a.text("text")?).await?,
        "note" => {
            let key = a.text("key")?;
            if let Some(text) = a.opt_text("text") {
                bin.store.set_note(&key, &text)?;
            }
            bin.store.note(&key)?.into()
        }
        "notes" => bin.store.notes()?.into_iter().map(|(k, v)| (k, Value::from(v))).collect::<Map<_, _>>().into(),
        "report" => ai::report(bin)?.into(),
        "save" => app.save(bin).await?,
        _ => bail!("no such method"),
    })
}

async fn ai_call(app: &Arc<App>, bin: &Arc<Binary>, method: &str, a: Args<'_>) -> Result<Value> {
    let store = &bin.store;
    let func = async || bin.resolve(app, &a.need("f")?).await;
    Ok(match method {
        "explain" => {
            let rag = a.flag("rag").unwrap_or(false);
            ai::explain(app, bin, None, func().await?, a.opt_text("level").as_deref(), rag).await?
        }
        "explain_at" => {
            let addr = parse_addr(&a.need("a")?).context("a must be an address")?;
            ai::explain_at(app, bin, None, addr).await?
        }
        "suggest" => {
            let suggestion = ai::suggest(app, bin, None, func().await?).await?;
            actions::propose(bin, suggestion.actions)?.into()
        }
        "analyze" => {
            let min = a.float("min_confidence").unwrap_or(app.config.analysis.min_confidence);
            ai::analyze_function(app, bin, None, func().await?, min).await?
        }
        "ask" => {
            let options = ai::Ask {
                chat: a.value("chat").as_i64(),
                agentic: a.flag("agentic").unwrap_or(true),
                rag: a.flag("rag").unwrap_or(false),
            };
            Box::pin(ai::ask(app, bin, None, &a.text("question")?, options)).await?
        }
        "chats" => store.chats()?.into(),
        "chat" => store.chat(a.need("id")?.as_i64().context("id is a number")?)?,
        "delete_chat" => store.delete_chat(a.need("id")?.as_i64().context("id is a number")?)?.into(),
        "rate" => {
            let rating = a.need("rating")?.as_i64().filter(|r| r.abs() == 1).context("rating is 1 or -1")?;
            store.rate(a.need("id")?.as_i64().context("id is a number")?, rating)?.into()
        }
        "feedback" => store.feedback(a.flag("rated_only").unwrap_or(false))?.into(),
        _ => bail!("no such method"),
    })
}

pub fn status(bin: &Binary) -> Result<Value> {
    let engines: Vec<&str> = bin.engines().into_iter().map(Kind::name).collect();
    let any = bin.engines()[0].name();
    Ok(json!({
        "id": bin.id, "name": bin.name, "engines": engines, "warnings": bin.warnings,
        "arch": bin.info[any]["arch"], "base": bin.info[any]["base"], "entry": bin.info[any]["entry"],
        "databases": bin.databases(), "workspace": bin.workspace(), "index": graph::stats(bin)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_parse() {
        assert_eq!(parts("rank(n=, include_done=)"), ("rank", vec!["n=", "include_done="]));
        assert_eq!(parts("save()"), ("save", vec![]));
    }

    #[test]
    fn both_python_backends_implement_the_engine_methods() {
        let files = [include_str!("../python/tandem_binja/backend.py"), include_str!("../python/ghidra_worker.py")];
        for (signature, _) in ENGINE {
            let (name, params) = parts(signature);
            for file in files {
                let at = file.find(&format!("def {name}(self")).unwrap_or_else(|| panic!("{name} is missing"));
                let header = file[at..].lines().next().unwrap();
                for p in &params {
                    assert!(header.contains(p.trim_end_matches('=')), "{name}: {p} is not in {header}");
                }
            }
        }
    }
}
