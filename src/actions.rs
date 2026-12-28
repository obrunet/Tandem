//! Changes to the databases: applied to both engines, recorded, and undoable.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    engine::Kind,
    session::{App, Binary, hex, parse_addr},
    xcheck::{match_vars, struct_evidence},
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// rename_function, rename_variable, retype_variable, create_struct, set_prototype,
    /// comment_function, comment_at, rename_data, retype_data
    pub kind: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub function: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub address: Value,
    /// The variable, by its name in either engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    /// C source of a struct, or a prototype.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

const KINDS: &[&str] = &[
    "rename_function",
    "rename_variable",
    "retype_variable",
    "create_struct",
    "set_prototype",
    "comment_function",
    "comment_at",
    "rename_data",
    "retype_data",
];

fn check_identifier(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 200
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "_$:~".contains(c));
    ensure!(ok, "{name:?} is not a usable name");
    Ok(())
}

impl Action {
    /// Checks that the fields its kind needs are there, before anything is touched.
    pub fn validate(&self) -> Result<()> {
        ensure!(KINDS.contains(&self.kind.as_str()), "unknown kind {:?}; one of {}", self.kind, KINDS.join(", "));
        let need = |ok: bool, what: &str| {
            ensure!(ok, "{} needs `{what}`", self.kind);
            Ok(())
        };
        if !matches!(self.kind.as_str(), "comment_at" | "rename_data" | "retype_data" | "create_struct") {
            need(!self.function.is_null(), "function")?;
        }
        match self.kind.as_str() {
            "rename_function" => check_identifier(self.name.as_deref().unwrap_or(""))?,
            "rename_variable" => {
                need(self.var.is_some(), "var")?;
                check_identifier(self.name.as_deref().unwrap_or(""))?;
            }
            "retype_variable" => {
                need(self.var.is_some(), "var")?;
                need(self.type_.is_some(), "type")?;
            }
            "create_struct" => {
                need(self.source.is_some(), "source")?;
                ensure!(
                    self.var.is_none() || !self.function.is_null(),
                    "create_struct with `var` needs `function` as well"
                );
            }
            "set_prototype" => need(self.source.is_some(), "source")?,
            "comment_function" => need(self.text.is_some(), "text")?,
            "comment_at" => {
                need(!self.address.is_null(), "address")?;
                need(self.text.is_some(), "text")?;
            }
            "rename_data" => {
                need(!self.address.is_null(), "address")?;
                check_identifier(self.name.as_deref().unwrap_or(""))?;
            }
            _ => {
                need(!self.address.is_null(), "address")?;
                need(self.type_.is_some(), "type")?;
            }
        }
        Ok(())
    }
}

/// What the engines knew about a function when a batch started. Renaming or retyping one variable
/// makes a decompiler renumber others, so later actions find theirs through this.
struct Snapshot {
    addr: u64,
    infos: Vec<(Kind, Value)>,
}

impl Snapshot {
    async fn take(app: &App, bin: &Binary, addr: u64) -> Self {
        let mut all = app.call_all(bin, "function", json!({"f": hex(addr)})).await;
        let infos = Kind::ALL.into_iter().filter_map(|k| Some((k, all.remove(k.name())?.ok()?))).collect();
        Self { addr, infos }
    }

    fn info(&self, kind: Kind) -> Option<&Value> {
        self.infos.iter().find(|(k, _)| *k == kind).map(|(_, v)| v)
    }

    /// The variable's index in the engine's snapshot, given its name in either engine.
    fn locate(&self, name: &str, kind: Kind) -> Option<usize> {
        let position = |info: &Value| info["vars"].as_array().and_then(|v| v.iter().position(|v| v["name"] == name));
        let mine = self.info(kind)?;
        if let Some(i) = position(mine) {
            return Some(i);
        }
        let other = self.info(kind.other())?;
        let theirs = position(other)?;
        match_vars(mine, other).into_iter().find(|(_, j)| *j == theirs).map(|(i, _)| i)
    }

    /// The name that variable has now.
    async fn current_name(&self, app: &App, bin: &Binary, kind: Kind, name: &str) -> Result<String> {
        let known = self.locate(name, kind);
        let now = app.call(bin, kind, "function", json!({"f": hex(self.addr)})).await?;
        let index = match known {
            Some(i) => match_vars(self.info(kind).unwrap(), &now).into_iter().find(|(a, _)| *a == i).map(|(_, b)| b),
            // Not in the snapshot: an earlier action of this batch may have introduced the name.
            None => now["vars"].as_array().and_then(|v| v.iter().position(|v| v["name"] == name)),
        };
        let index = index.with_context(|| format!("{}: no counterpart of variable {name:?}", kind.name()))?;
        Ok(now["vars"][index]["name"].as_str().unwrap_or(name).to_string())
    }
}

/// Runs one engine call per engine and reports each outcome.
async fn on_each(app: &App, bin: &Binary, method: &str, args: Value) -> Value {
    let mut out = json!({});
    for (engine, result) in app.call_all(bin, method, args).await {
        out[engine] = outcome(result);
    }
    out
}

fn outcome(result: Result<Value>) -> Value {
    match result {
        Ok(v) => json!({"ok": true, "result": v}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    }
}

fn status(result: &Value) -> &'static str {
    let engines: Vec<bool> =
        ["binja", "ghidra"].iter().filter_map(|k| result.get(k)).map(|r| r["ok"] == true).collect();
    match (engines.iter().any(|ok| *ok), engines.iter().all(|ok| *ok)) {
        (true, true) => "applied",
        (true, false) => "partial",
        _ => "failed",
    }
}

async fn on_variable(app: &App, bin: &Binary, shot: &Snapshot, var: &str, method: &str, extra: (&str, &str)) -> Value {
    let one = |kind: Kind| async move {
        if !bin.has(kind) {
            return None;
        }
        let result = async {
            let name = shot.current_name(app, bin, kind, var).await?;
            if method == "rename_variable" && name == extra.1 {
                return Ok(json!({"old": name, "new": name}));
            }
            let mut args = json!({"f": hex(shot.addr), "var": name});
            args[extra.0] = extra.1.into();
            let mut done = app.call(bin, kind, method, args).await?;
            done["var"] = name.into();
            Ok(done)
        };
        Some((kind.name(), outcome(result.await)))
    };
    let (b, g) = tokio::join!(one(Kind::Binja), one(Kind::Ghidra));
    let mut out = json!({});
    for (engine, result) in [b, g].into_iter().flatten() {
        out[engine] = result;
    }
    out
}

async fn run(app: &App, bin: &Binary, shot: Option<&Snapshot>, a: &Action) -> Result<Value> {
    let f = shot.map(|s| hex(s.addr));
    Ok(match a.kind.as_str() {
        "rename_function" => {
            let result = on_each(app, bin, "rename_function", json!({"f": f, "name": a.name})).await;
            if status(&result) != "failed"
                && let Some(mut func) = bin.store.func(shot.unwrap().addr)?
            {
                (func.name, func.auto_name) = (a.name.clone().unwrap(), false);
                bin.store.put_funcs(&[func])?;
            }
            result
        }
        "rename_variable" => {
            let new = ("name", a.name.as_deref().unwrap());
            on_variable(app, bin, shot.unwrap(), a.var.as_deref().unwrap(), "rename_variable", new).await
        }
        "retype_variable" => {
            let new = ("type", a.type_.as_deref().unwrap());
            on_variable(app, bin, shot.unwrap(), a.var.as_deref().unwrap(), "retype_variable", new).await
        }
        "set_prototype" => on_each(app, bin, "set_prototype", json!({"f": f, "prototype": a.source})).await,
        "comment_function" => on_each(app, bin, "comment_function", json!({"f": f, "text": a.text})).await,
        "comment_at" => on_each(app, bin, "comment_at", json!({"a": a.address, "text": a.text})).await,
        "rename_data" => on_each(app, bin, "rename_data", json!({"a": a.address, "name": a.name})).await,
        "retype_data" => on_each(app, bin, "retype_data", json!({"a": a.address, "type": a.type_})).await,
        "create_struct" => create_struct(app, bin, shot, a).await?,
        other => bail!("unknown kind {other}"),
    })
}

async fn create_struct(app: &App, bin: &Binary, shot: Option<&Snapshot>, a: &Action) -> Result<Value> {
    let evidence = match (&a.var, shot) {
        // Looked up first: once the variable has a struct type the raw offsets are gone.
        (Some(_), Some(s)) => struct_evidence(app, bin, s.addr).await.unwrap_or_default(),
        _ => vec![],
    };
    let mut result = on_each(app, bin, "define_types", json!({"source": a.source})).await;
    let layouts: Vec<Value> =
        ["binja", "ghidra"].iter().filter_map(|k| result[*k]["result"].as_array().cloned().map(Value::from)).collect();
    let mut warnings = vec![];
    if let [b, g] = &layouts[..] {
        warnings.extend(layout_differences(b, g));
    }
    if let (Some(var), Some(shot), Some(layout)) = (&a.var, shot, layouts.first()) {
        // The last type defined is the one the source builds up to.
        let main = layout.as_array().and_then(|l| l.last()).cloned().unwrap_or_default();
        let group = evidence.iter().find(|g| g["var"]["binja"] == **var || g["var"]["ghidra"] == **var);
        if let Some(group) = group {
            warnings.extend(evidence_conflicts(&main, group));
        }
        let pointer = format!("struct {} *", main["name"].as_str().unwrap_or(""));
        result["retype"] = on_variable(app, bin, shot, var, "retype_variable", ("type", &pointer)).await;
    }
    if !warnings.is_empty() {
        result["warnings"] = warnings.into();
    }
    Ok(result)
}

fn layout_differences(b: &Value, g: &Value) -> Vec<String> {
    let mut out = vec![];
    for x in b.as_array().into_iter().flatten() {
        let Some(y) = g.as_array().and_then(|g| g.iter().find(|y| y["name"] == x["name"])) else { continue };
        let offsets = |v: &Value| -> Vec<(Value, Value)> {
            let members = v["members"].as_array().into_iter().flatten();
            members.map(|m| (m["offset"].clone(), m["size"].clone())).collect()
        };
        if x["size"] != y["size"] || offsets(x) != offsets(y) {
            out.push(format!(
                "{} is laid out differently: {} bytes in binja, {} in ghidra",
                x["name"], x["size"], y["size"]
            ));
        }
    }
    out
}

/// Observed accesses that do not fall on a member of the struct.
fn evidence_conflicts(layout: &Value, group: &Value) -> Vec<String> {
    let members: Vec<(u64, u64)> = layout["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| Some((m["offset"].as_u64()?, m["size"].as_u64()?)))
        .collect();
    let fields = group["fields"].as_array().into_iter().flatten();
    fields
        .filter_map(|f| {
            let (offset, size) = (f["offset"].as_u64()?, f["size"].as_u64()?);
            // Narrow reads of a wider member are ordinary: `flags & 1` compiles to a byte test.
            let fits = members.iter().any(|(o, s)| offset >= *o && offset + size.max(1) <= o + s);
            (!fits).then(|| format!("the code accesses {size} bytes at offset {offset:#x}, which no member covers"))
        })
        .collect()
}

/// Applies actions in order. Those under `min_confidence` are recorded as proposals instead.
pub async fn apply(app: &App, bin: &Binary, actions: Vec<Action>, min_confidence: f64) -> Result<Vec<Value>> {
    // Everything is checked first, so that a typo in the last action does not leave half a batch.
    for (i, a) in actions.iter().enumerate() {
        a.validate().with_context(|| format!("action {i}"))?;
    }
    let about_variables = actions.iter().any(|a| a.var.is_some());
    let _guard = bin.changing.lock().await;
    let mut shots: Vec<Snapshot> = vec![];
    let mut out = vec![];
    for mut a in actions {
        let mut addr = None;
        if !a.function.is_null() {
            let f = bin.resolve(app, &a.function).await?;
            a.function = hex(f).into();
            addr = Some(f);
            if !shots.iter().any(|s| s.addr == f) {
                // Decompiling takes time, and only changes to variables need to know them.
                shots.push(match about_variables {
                    true => Snapshot::take(app, bin, f).await,
                    false => Snapshot { addr: f, infos: vec![] },
                });
            }
        }
        let value = serde_json::to_value(&a)?;
        if a.confidence.is_some_and(|c| c < min_confidence) {
            let id = bin.store.add_action(addr, "proposed", &value, &Value::Null)?;
            out.push(json!({"id": id, "status": "proposed", "action": value}));
            continue;
        }
        let shot = shots.iter().find(|s| Some(s.addr) == addr);
        let result = run(app, bin, shot, &a).await?;
        let state = status(&result);
        let id = bin.store.add_action(addr, state, &value, &result)?;
        out.push(report(id, state, &value, &result));
    }
    Ok(out)
}

/// The outcome of an action, leaving out what went as asked.
fn report(id: i64, state: &str, action: &Value, result: &Value) -> Value {
    let what = ["var", "name", "type"].iter().filter_map(|k| action[k].as_str()).collect::<Vec<_>>().join(" -> ");
    let mut out = json!({"id": id, "status": state, "kind": action["kind"], "what": what});
    for engine in ["binja", "ghidra"] {
        for (key, r) in [(engine.to_string(), &result[engine]), (format!("{engine}_retype"), &result["retype"][engine])]
        {
            if r["ok"] == false {
                out["errors"][key] = r["error"].clone();
            }
        }
    }
    if let Some(w) = result.get("warnings") {
        out["warnings"] = w.clone();
    }
    out
}

pub fn propose(bin: &Binary, actions: Vec<Action>) -> Result<Vec<Value>> {
    actions
        .into_iter()
        .map(|a| {
            a.validate()?;
            let value = serde_json::to_value(&a)?;
            let id = bin.store.add_action(parse_addr(&a.function), "proposed", &value, &Value::Null)?;
            Ok(json!({"id": id, "status": "proposed", "action": value}))
        })
        .collect()
}

/// Applies proposals by id.
pub async fn accept(app: &App, bin: &Binary, ids: &[i64]) -> Result<Vec<Value>> {
    let mut out = vec![];
    for id in ids {
        let row = bin.store.action(*id)?;
        ensure!(row["status"] == "proposed", "action {id} is {}, not proposed", row["status"]);
        let action: Action = serde_json::from_value(row["action"].clone())?;
        let done = apply(app, bin, vec![Action { confidence: None, ..action }], 0.0).await?;
        bin.store.set_action(*id, "accepted", &json!({"applied_as": done[0]["id"]}))?;
        out.extend(done);
    }
    Ok(out)
}

pub fn reject(bin: &Binary, ids: &[i64]) -> Result<()> {
    for id in ids {
        let row = bin.store.action(*id)?;
        ensure!(row["status"] == "proposed", "action {id} is {}, not proposed", row["status"]);
        bin.store.set_action(*id, "rejected", &Value::Null)?;
    }
    Ok(())
}

/// Reverts one applied action in every engine it reached.
pub async fn undo(app: &App, bin: &Binary, id: i64) -> Result<Value> {
    let _guard = bin.changing.lock().await;
    let row = bin.store.action(id)?;
    ensure!(row["status"] == "applied" || row["status"] == "partial", "action {id} is {}", row["status"]);
    let (action, result) = (&row["action"], &row["result"]);
    let kind_name = action["kind"].as_str().unwrap_or("");
    let mut out = json!({});
    for kind in bin.engines() {
        let done = &result[kind.name()];
        if done["ok"] != true {
            continue;
        }
        let (old, new, var) = (&done["result"]["old"], &done["result"]["new"], &done["result"]["var"]);
        let (f, a) = (&action["function"], &action["address"]);
        let mut calls: Vec<(&str, Value)> = vec![];
        match kind_name {
            "rename_function" => calls.push(("rename_function", json!({"f": f, "name": old}))),
            "rename_variable" => calls.push(("rename_variable", json!({"f": f, "var": new, "name": old}))),
            "retype_variable" => calls.push(("retype_variable", json!({"f": f, "var": var, "type": old}))),
            "set_prototype" => calls.push(("set_prototype", json!({"f": f, "prototype": old}))),
            "comment_function" => calls.push(("comment_function", json!({"f": f, "text": old}))),
            "comment_at" => calls.push(("comment_at", json!({"a": a, "text": old}))),
            "rename_data" => calls.push(("rename_data", json!({"a": a, "name": old}))),
            "retype_data" => calls.push(("retype_data", json!({"a": a, "type": old}))),
            "create_struct" => {
                let retype = &result["retype"][kind.name()];
                if retype["ok"] == true {
                    let r = &retype["result"];
                    calls.push(("retype_variable", json!({"f": f, "var": r["var"], "type": r["old"]})));
                }
                for t in done["result"].as_array().into_iter().flatten().filter(|t| t["existed"] != true) {
                    calls.push(("delete_type", json!({"name": t["name"]})));
                }
            }
            other => bail!("{other} cannot be undone"),
        }
        let mut last = Ok(Value::Null);
        for (method, args) in calls {
            last = app.call(bin, kind, method, args).await;
            if last.is_err() {
                break;
            }
        }
        out[kind.name()] = outcome(last);
    }
    let state = status(&out);
    if state != "failed" {
        bin.store.set_action(id, if state == "applied" { "undone" } else { "partly undone" }, result)?;
        if kind_name == "rename_function" {
            let addr = parse_addr(&action["function"]).context("bad address")?;
            for kind in bin.engines() {
                if let Ok(info) = app.call(bin, kind, "function", json!({"f": hex(addr)})).await
                    && let Some(mut func) = bin.store.func(addr)?
                {
                    func.name = info["name"].as_str().unwrap_or("").into();
                    func.auto_name = func.name.starts_with("sub_") || func.name.starts_with("FUN_");
                    bin.store.put_funcs(&[func])?;
                    break;
                }
            }
        }
    }
    Ok(report(id, if state == "applied" { "undone" } else { state }, action, &out))
}

/// Writes a struct from the observed accesses alone, without a model's opinion on the names.
pub fn struct_source(name: &str, fields: &Value) -> Result<(String, Vec<String>)> {
    check_identifier(name)?;
    let mut accesses: Vec<(u64, u64)> = fields
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| Some((f["offset"].as_u64()?, f["size"].as_u64()?)))
        .collect();
    // At one offset the widest access is the member; narrower ones look at part of it.
    accesses.sort_by_key(|(o, s)| (*o, std::cmp::Reverse(*s)));
    let (mut lines, mut skipped, mut end) = (vec![], vec![], 0);
    let gap = |lines: &mut Vec<String>, from: u64, to: u64| {
        if to > from {
            lines.push(format!("    uint8_t field_{from:x}[{}];", to - from));
        }
    };
    for (offset, size) in accesses {
        if size == 0 || (offset < end && offset + size <= end) {
            continue; // an address passed elsewhere, or part of the previous member
        }
        if offset < end || !matches!(size, 1 | 2 | 4 | 8) || offset % size != 0 {
            skipped.push(format!("{size} bytes at {offset:#x} overlap another member or are misaligned"));
            continue;
        }
        gap(&mut lines, end, offset);
        lines.push(format!("    uint{}_t field_{offset:x};", size * 8));
        end = offset + size;
    }
    ensure!(!lines.is_empty(), "no usable accesses");
    Ok((format!("struct {name} {{\n{}\n}};", lines.join("\n")), skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_from_accesses() {
        let fields = json!([
            {"offset": 0, "size": 4}, {"offset": 4, "size": 4}, {"offset": 4, "size": 1}, {"offset": 8, "size": 0},
            {"offset": 40, "size": 8}, {"offset": 44, "size": 8}
        ]);
        let (source, skipped) = struct_source("account", &fields).unwrap();
        assert_eq!(
            source,
            "struct account {\n    uint32_t field_0;\n    uint32_t field_4;\n    uint8_t field_8[32];\n    uint64_t field_28;\n};"
        );
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn evidence_outside_the_struct_is_reported() {
        let layout = json!({"members": [{"offset": 0, "size": 4}, {"offset": 4, "size": 4}]});
        let group = json!({"fields": [{"offset": 4, "size": 1}, {"offset": 2, "size": 4}, {"offset": 8, "size": 8}]});
        assert_eq!(evidence_conflicts(&layout, &group).len(), 2);
    }

    #[test]
    fn bad_actions_are_refused_before_anything_changes() {
        let parse = |v: Value| serde_json::from_value::<Action>(v).unwrap().validate();
        assert!(parse(json!({"kind": "rename_function", "function": "0x1", "name": "ok_name"})).is_ok());
        assert!(parse(json!({"kind": "rename_function", "function": "0x1", "name": "not ok"})).is_err());
        assert!(parse(json!({"kind": "rename_variable", "function": "0x1", "name": "x"})).is_err());
        assert!(parse(json!({"kind": "explode"})).is_err());
    }
}
