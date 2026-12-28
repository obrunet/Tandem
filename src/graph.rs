//! The function graph: indexing, ranking, communities, source-to-sink paths, exports.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::{
    actions::{self, Action},
    engine::Kind,
    features::{SINKS, SOURCES, classify, nonliteral_formats, normalize_api},
    session::{App, Binary, hex, parse_addr},
    store::Func,
};

/// Compiler and C runtime helpers: real code, but never what anyone is looking for.
const RUNTIME: &[&str] = &[
    "_init",
    "_fini",
    "_start",
    "entry",
    "_DT_INIT",
    "_DT_FINI",
    "_INIT_0",
    "_FINI_0",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "__libc_csu_init",
    "__libc_csu_fini",
    "_dl_relocate_static_pie",
    "__security_check_cookie",
    "__security_init_cookie",
    "__scrt_common_main_seh",
    "mainCRTStartup",
    "WinMainCRTStartup",
    "__stack_chk_fail_local",
];

/// Reads the functions of both engines and stores their union.
pub async fn index(app: &App, bin: &Binary) -> Result<Value> {
    let mut merged: BTreeMap<u64, Func> = BTreeMap::new();
    let mut callees: BTreeMap<u64, BTreeSet<(Option<u64>, String)>> = BTreeMap::new();
    for (engine, rows) in app.call_all(bin, "functions", json!({})).await {
        for row in rows?.as_array().context("functions: not a list")? {
            let Some(addr) = parse_addr(&row["addr"]) else { continue };
            let text = |k: &str| row[k].as_str().unwrap_or("").to_string();
            let new = Func {
                addr,
                name: text("name"),
                size: row["size"].as_u64().unwrap_or(0),
                blocks: row["blocks"].as_u64().unwrap_or(0),
                params: row["params"].as_u64().unwrap_or(0),
                is_import: row["is_import"] == true,
                is_thunk: row["is_thunk"] == true,
                is_library: row["is_library"] == true,
                auto_name: row["auto_name"] == true,
                section: text("section"),
                engines: engine.into(),
                strings: strings(&row["strings"]),
                ..Default::default()
            };
            for callee in row["callees"].as_array().into_iter().flatten() {
                let name = callee[1].as_str().unwrap_or("").to_string();
                callees.entry(addr).or_default().insert((parse_addr(&callee[0]), name));
            }
            match merged.get_mut(&addr) {
                None => drop(merged.insert(addr, new)),
                Some(f) => {
                    f.engines = "both".into();
                    f.is_import |= new.is_import;
                    f.is_library |= new.is_library;
                    if f.auto_name && !new.auto_name {
                        (f.name, f.auto_name) = (new.name, false);
                    }
                    f.strings.extend(new.strings);
                    f.strings.sort();
                    f.strings.dedup();
                }
            }
        }
    }
    let mut calls = vec![];
    for (src, targets) in callees {
        let mut apis = BTreeSet::new();
        for (dst, name) in targets {
            match dst.and_then(|d| merged.get(&d)) {
                Some(f) if f.is_real() => calls.push((src, f.addr)),
                Some(f) => drop(apis.insert(normalize_api(&f.name))),
                None => drop(apis.insert(normalize_api(&name))),
            }
        }
        if let Some(f) = merged.get_mut(&src) {
            f.apis = apis.into_iter().collect();
        }
    }
    let mut funcs: Vec<Func> = merged.into_values().collect();
    for f in &mut funcs {
        classify(f);
    }
    assign_communities(&mut funcs, &calls);
    bin.store.replace_graph(&funcs, &calls)?;
    stats(bin)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_owned)).collect()
}

pub fn stats(bin: &Binary) -> Result<Value> {
    let funcs = bin.store.funcs()?;
    let real: Vec<&Func> = funcs.iter().filter(|f| f.is_real()).collect();
    let count = |engines: &str| real.iter().filter(|f| f.engines == engines).count();
    Ok(json!({
        "functions": real.len(), "imports": funcs.iter().filter(|f| f.is_import).count(),
        "calls": bin.store.calls()?.len(),
        "communities": real.iter().filter_map(|f| f.community).collect::<HashSet<_>>().len(),
        "summarized": real.iter().filter(|f| !f.summary.is_empty()).count(),
        "found_by": {"both": count("both"), "only_binja": count("binja"), "only_ghidra": count("ghidra")},
    }))
}

struct Adjacency {
    callees: HashMap<u64, Vec<u64>>,
    callers: HashMap<u64, Vec<u64>>,
}

impl Adjacency {
    fn new(calls: &[(u64, u64)]) -> Self {
        let (mut callees, mut callers) = (HashMap::<_, Vec<_>>::new(), HashMap::<_, Vec<_>>::new());
        for (src, dst) in calls {
            callees.entry(*src).or_default().push(*dst);
            callers.entry(*dst).or_default().push(*src);
        }
        Self { callees, callers }
    }

    fn callees(&self, f: u64) -> &[u64] {
        self.callees.get(&f).map_or(&[], |v| v)
    }

    fn callers(&self, f: u64) -> &[u64] {
        self.callers.get(&f).map_or(&[], |v| v)
    }
}

/// Label propagation over the undirected call graph, visiting in address order so that the same
/// binary always gets the same communities. A neighbour counts more the more neighbours it shares,
/// which keeps one call between two modules from merging them.
fn assign_communities(funcs: &mut [Func], calls: &[(u64, u64)]) {
    let real: Vec<u64> = funcs.iter().filter(|f| f.is_real()).map(|f| f.addr).collect();
    let graph = Adjacency::new(calls);
    let mut label: HashMap<u64, u64> = real.iter().map(|a| (*a, *a)).collect();
    let near: HashMap<u64, BTreeSet<u64>> = real
        .iter()
        .map(|a| (*a, graph.callees(*a).iter().chain(graph.callers(*a)).copied().filter(|n| n != a).collect()))
        .collect();
    for _ in 0..30 {
        let mut changed = false;
        for addr in &real {
            let mut votes: BTreeMap<u64, usize> = BTreeMap::new();
            for n in &near[addr] {
                if let Some(l) = label.get(n) {
                    *votes.entry(*l).or_default() += 1 + near[addr].intersection(&near[n]).count();
                }
            }
            let Some(most) = votes.values().max().copied() else { continue };
            let best = *votes.iter().find(|(_, n)| **n == most).unwrap().0;
            if votes.get(&label[addr]).copied().unwrap_or(0) < most && label[addr] != best {
                label.insert(*addr, best);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut ids: BTreeMap<u64, i64> = BTreeMap::new();
    for f in funcs.iter_mut().filter(|f| f.is_real()) {
        let next = ids.len() as i64;
        f.community = Some(*ids.entry(label[&f.addr]).or_insert(next));
    }
}

pub fn communities(bin: &Binary) -> Result<Value> {
    let mut groups: BTreeMap<i64, Vec<Func>> = BTreeMap::new();
    for f in bin.store.funcs()? {
        if let Some(id) = f.community {
            groups.entry(id).or_default().push(f);
        }
    }
    let mut out: Vec<Value> = groups
        .into_iter()
        .filter(|(_, members)| members.len() > 1)
        .map(|(id, members)| {
            let mut flags: BTreeMap<&str, usize> = BTreeMap::new();
            for f in &members {
                for flag in &f.flags {
                    *flags.entry(flag).or_default() += 1;
                }
            }
            let mut flags: Vec<_> = flags.into_iter().collect();
            flags.sort_by_key(|(name, n)| (std::cmp::Reverse(*n), *name));
            let purpose: Vec<&str> = flags.iter().take(3).map(|(f, _)| *f).collect();
            json!({"id": id, "size": members.len(), "purpose": purpose,
                "functions": members.iter().take(30).map(|f| format!("{} {}", hex(f.addr), f.name)).collect::<Vec<_>>()})
        })
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g["size"].as_u64()));
    Ok(out.into())
}

/// The functions worth looking at first, with the reasons.
pub fn rank(bin: &Binary, count: usize, include_done: bool) -> Result<Vec<Value>> {
    let funcs = bin.store.funcs()?;
    let graph = Adjacency::new(&bin.store.calls()?);
    let findings: HashSet<u64> = bin.store.findings()?.into_iter().map(|(_, f, _)| f).collect();
    let mut scored: Vec<(f64, &Func, Vec<String>)> = funcs
        .iter()
        .filter(|f| f.is_real() && !f.is_library && !RUNTIME.contains(&f.name.as_str()))
        .filter(|f| include_done || f.summary.is_empty())
        .map(|f| {
            let mut why = vec![];
            let mut score = 0.0;
            let mut add = |points: f64, reason: String| {
                score += points;
                why.push(reason);
            };
            if matches!(f.name.as_str(), "main" | "wmain" | "WinMain" | "wWinMain" | "DllMain" | "_main") {
                add(10.0, "program entry".into());
            }
            for flag in &f.flags {
                let points = match flag.as_str() {
                    "VERDICT_STRINGS" | "SECRET_STRINGS" => 5.0,
                    "CRYPTO" | "ANTI_DEBUG" | "READS_INPUT" => 4.0,
                    "UNCHECKED_LENGTH_RISK" => 2.0,
                    _ => 3.0,
                };
                add(points, flag.to_lowercase());
            }
            if findings.contains(&f.addr) {
                add(4.0, "security finding".into());
            }
            let callers = graph.callers(f.addr).len();
            if callers > 0 {
                add((callers as f64).ln_1p(), format!("{callers} callers"));
            }
            if f.blocks > 3 {
                add((f.blocks as f64).ln(), format!("{} blocks", f.blocks));
            }
            (score, f, why)
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.addr.cmp(&b.1.addr)));
    Ok(scored
        .into_iter()
        .take(count)
        .map(|(score, f, why)| {
            json!({"addr": hex(f.addr), "name": f.name, "score": (score * 10.0).round() / 10.0, "why": why,
                "size": f.size, "engines": f.engines, "summary": f.summary})
        })
        .collect())
}

/// Orders functions so that callees come before their callers, as far as recursion allows.
pub fn callees_first(bin: &Binary, wanted: &[u64]) -> Result<Vec<u64>> {
    fn visit(f: u64, graph: &Adjacency, seen: &mut HashSet<u64>, out: &mut Vec<u64>) {
        // An explicit stack: call chains in large binaries overflow the thread's.
        let mut stack = vec![(f, 0)];
        if !seen.insert(f) {
            return;
        }
        while let Some((node, next)) = stack.pop() {
            match graph.callees(node).get(next) {
                None => out.push(node),
                Some(child) => {
                    stack.push((node, next + 1));
                    if seen.insert(*child) {
                        stack.push((*child, 0));
                    }
                }
            }
        }
    }
    let graph = Adjacency::new(&bin.store.calls()?);
    let (mut seen, mut order) = (HashSet::new(), vec![]);
    for f in wanted {
        visit(*f, &graph, &mut seen, &mut order);
    }
    let wanted: HashSet<u64> = wanted.iter().copied().collect();
    Ok(order.into_iter().filter(|f| wanted.contains(f)).collect())
}

/// Callers and callees around a function, breadth first.
pub fn neighborhood(bin: &Binary, root: u64, depth: usize) -> Result<Value> {
    let graph = Adjacency::new(&bin.store.calls()?);
    let walk = |next: &dyn Fn(u64) -> Vec<u64>| -> Result<Vec<Value>> {
        let (mut seen, mut queue, mut out) = (HashSet::from([root]), VecDeque::from([(root, 0)]), vec![]);
        while let Some((node, level)) = queue.pop_front() {
            if level > 0 {
                let f = bin.store.func(node)?.unwrap_or_default();
                out.push(json!({"addr": hex(node), "name": f.name, "depth": level, "summary": f.summary}));
            }
            if level < depth && out.len() < 200 {
                queue.extend(next(node).into_iter().filter(|n| seen.insert(*n)).map(|n| (n, level + 1)));
            }
        }
        Ok(out)
    };
    let f = bin.store.func(root)?.context("function is not in the index")?;
    Ok(json!({
        "function": {"addr": hex(root), "name": f.name, "summary": f.summary, "flags": f.flags, "risk": f.risk},
        "callers": walk(&|n| graph.callers(n).to_vec())?,
        "callees": walk(&|n| graph.callees(n).to_vec())?,
        "apis": f.apis,
    }))
}

/// Security overview. Paths follow the call graph only: they say that input *could* reach a sink,
/// not that it does.
pub async fn security(app: &App, bin: &Binary) -> Result<Value> {
    let funcs: HashMap<u64, Func> = bin.store.funcs()?.into_iter().map(|f| (f.addr, f)).collect();
    let graph = Adjacency::new(&bin.store.calls()?);
    let mut order: Vec<&Func> = funcs.values().filter(|f| f.is_real() && !f.is_library).collect();
    order.sort_by_key(|f| f.addr);
    let sinks_of = |f: &Func| -> Vec<(&str, &str)> {
        SINKS.iter().filter(|(api, _)| f.apis.iter().any(|a| a == api)).copied().collect()
    };

    bin.store.clear_findings("path")?;
    let mut paths = vec![];
    for source in order.iter().filter(|f| f.apis.iter().any(|a| SOURCES.contains(&a.as_str()))) {
        let api = source.apis.iter().find(|a| SOURCES.contains(&a.as_str())).unwrap();
        // The data goes to callees directly, or back to a caller which passes it on.
        let mut starts = vec![vec![source.addr]];
        starts.extend(graph.callers(source.addr).iter().map(|c| vec![source.addr, *c]));
        let mut seen = HashSet::from([source.addr]);
        let mut queue: VecDeque<Vec<u64>> = starts.into();
        while let Some(path) = queue.pop_front() {
            let last = path[path.len() - 1];
            for (sink, danger) in funcs.get(&last).map(&sinks_of).unwrap_or_default() {
                let names: Vec<&str> = path.iter().map(|a| funcs[a].name.as_str()).collect();
                let text = format!("{api}() in {} -> {sink}()  [{danger}]", names.join(" -> "));
                bin.store.add_finding("path", last, &text)?;
                paths.push(text);
            }
            if path.len() < 6 && paths.len() < 300 {
                for next in graph.callees(last) {
                    if funcs.contains_key(next) && seen.insert(*next) {
                        queue.push_back([path.clone(), vec![*next]].concat());
                    }
                }
            }
        }
    }

    bin.store.clear_findings("format")?;
    let mut formats = vec![];
    let formatters: HashSet<&str> = crate::features::FORMATTERS.iter().map(|(n, _)| *n).collect();
    let kind = bin.engines()[0];
    for f in order.iter().filter(|f| f.apis.iter().any(|a| formatters.contains(a.as_str()))).take(300) {
        // An engine that did not find the function cannot decompile it.
        let kind = Kind::ALL.into_iter().find(|k| f.engines == k.name()).unwrap_or(kind);
        let Ok(code) = app.call(bin, kind, "decompile", json!({"f": hex(f.addr)})).await else { continue };
        for call in nonliteral_formats(code.as_str().unwrap_or("")) {
            let text = format!("{call} in {}: format is not a literal", f.name);
            bin.store.add_finding("format", f.addr, &text)?;
            formats.push(text);
        }
    }
    let risky: Vec<Value> = order
        .iter()
        .filter(|f| f.risk != "low")
        .map(|f| json!({"addr": hex(f.addr), "name": f.name, "risk": f.risk, "flags": f.flags}))
        .collect();
    Ok(json!({
        "note": "paths are call-graph reachability, not proven data flow; read the code before believing one",
        "source_to_sink_paths": paths, "format_strings": formats, "risky_functions": risky,
    }))
}

/// The call graph as Mermaid or Graphviz, around one function or of the whole program.
pub fn export(bin: &Binary, format: &str, root: Option<u64>, depth: usize) -> Result<String> {
    let funcs: BTreeMap<u64, Func> =
        bin.store.funcs()?.into_iter().filter(Func::is_real).map(|f| (f.addr, f)).collect();
    let calls = bin.store.calls()?;
    let keep: HashSet<u64> = match root {
        None => funcs.keys().copied().collect(),
        Some(root) => {
            let graph = Adjacency::new(&calls);
            let mut keep = HashSet::from([root]);
            let mut edge = vec![root];
            for _ in 0..depth {
                edge = edge.iter().flat_map(|n| [graph.callees(*n), graph.callers(*n)].concat()).collect();
                edge.retain(|n| keep.insert(*n));
            }
            keep
        }
    };
    let shown = || funcs.values().filter(|f| keep.contains(&f.addr));
    let edges = || calls.iter().filter(|(a, b)| [a, b].iter().all(|x| keep.contains(x) && funcs.contains_key(x)));
    let label = |f: &Func| f.name.replace('"', "'");
    Ok(match format {
        "mermaid" => {
            let mut out = String::from("graph TD\n");
            for f in shown() {
                out += &format!("  f{:x}[\"{}\"]:::{}\n", f.addr, label(f), f.risk);
            }
            for (a, b) in edges() {
                out += &format!("  f{a:x} --> f{b:x}\n");
            }
            out + "  classDef high fill:#f8d7da,color:#000\n  classDef medium fill:#fff3cd,color:#000\n  classDef low fill:#e7f1e7,color:#000\n"
        }
        "dot" => {
            let mut out = String::from("digraph calls {\n  node [shape=box, style=filled, colorscheme=set312];\n");
            for f in shown() {
                let color = f.community.unwrap_or(0) % 12 + 1;
                out += &format!("  f{:x} [label=\"{}\", fillcolor={color}];\n", f.addr, label(f));
            }
            for (a, b) in edges() {
                out += &format!("  f{a:x} -> f{b:x};\n");
            }
            out + "}\n"
        }
        _ => bail!("format is mermaid or dot"),
    })
}

/// Creates in each engine the functions only the other one found. Returns what was created.
pub async fn sync_functions(app: &App, bin: &Binary) -> Result<Value> {
    if bin.engines().len() < 2 {
        return Ok(json!({"created": [], "note": "only one engine is available"}));
    }
    let (mut created, mut failed) = (vec![], vec![]);
    let _guard = bin.changing.lock().await;
    for f in bin.store.funcs()?.iter().filter(|f| f.is_real() && f.engines != "both") {
        let missing = if f.engines == "binja" { Kind::Ghidra } else { Kind::Binja };
        match app.call(bin, missing, "create_function", json!({"a": hex(f.addr)})).await {
            Ok(_) => created.push(format!("{} {} in {}", hex(f.addr), f.name, missing.name())),
            Err(e) => failed.push(format!("{} {}: {e}", hex(f.addr), f.name)),
        }
    }
    if !created.is_empty() {
        index(app, bin).await?;
    }
    Ok(json!({"created": created, "failed": failed}))
}

/// Gives functions named in one engine only that name in the other as well.
pub async fn sync_names(app: &App, bin: &Binary) -> Result<Value> {
    let mut names: BTreeMap<u64, Vec<(String, bool)>> = BTreeMap::new();
    for (_, rows) in app.call_all(bin, "functions", json!({})).await {
        for row in rows?.as_array().into_iter().flatten().filter(|r| r["is_import"] != true && r["is_thunk"] != true) {
            if let (Some(addr), Some(name)) = (parse_addr(&row["addr"]), row["name"].as_str()) {
                names.entry(addr).or_default().push((name.into(), row["auto_name"] == true));
            }
        }
    }
    let mut renames = vec![];
    for (addr, found) in names {
        let [(a, a_auto), (b, b_auto)] = &found[..] else { continue };
        if a_auto != b_auto {
            let action = Action {
                kind: "rename_function".into(),
                function: hex(addr).into(),
                name: Some(if *a_auto { b } else { a }.clone()),
                ..Default::default()
            };
            // Demangled C++ names can hold characters that a plain name cannot.
            if action.validate().is_ok() {
                renames.push(action);
            }
        }
    }
    let done = actions::apply(app, bin, renames, 0.0).await?;
    Ok(done.into_iter().map(|d| json!({"id": d["id"], "status": d["status"], "name": d["what"]})).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn communities_split_at_the_weak_link() {
        let mut funcs: Vec<Func> =
            (1..=6).map(|a| Func { addr: a, section: ".text".into(), ..Default::default() }).collect();
        // Two triangles, joined by one call.
        let calls = [(1, 2), (2, 3), (3, 1), (4, 5), (5, 6), (6, 4), (3, 4)];
        assign_communities(&mut funcs, &calls);
        let ids: Vec<_> = funcs.iter().map(|f| f.community.unwrap()).collect();
        assert_eq!(ids[0..3], [ids[0]; 3]);
        assert_eq!(ids[3..6], [ids[3]; 3]);
        assert_ne!(ids[0], ids[3]);
    }
}
