//! Comparing what the two engines say about the same code.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::Result;
use serde_json::{Value, json};

use crate::{
    engine::Kind,
    features::normalize_api,
    session::{App, Binary, hex, parse_addr},
    store::Func,
};

fn refs(v: &Value) -> HashSet<&str> {
    v["refs"].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

/// How likely two variables are the same one: 1 when parameter index or stack slot say so,
/// otherwise the overlap of the instructions that touch them.
fn similarity(a: &Value, b: &Value) -> f64 {
    if a["param"].is_u64() || b["param"].is_u64() {
        return (a["param"] == b["param"]) as u8 as f64;
    }
    if a["kind"] == "stack" && b["kind"] == "stack" {
        return (a["offset"] == b["offset"]) as u8 as f64;
    }
    let (x, y) = (refs(a), refs(b));
    let union = x.union(&y).count();
    if union == 0 { 0.0 } else { x.intersection(&y).count() as f64 / union as f64 }
}

const SAME: f64 = 0.3;

/// Pairs up the variables of two descriptions of a function, best matches first, each used once.
pub fn match_vars(a: &Value, b: &Value) -> Vec<(usize, usize)> {
    let empty = vec![];
    let (a, b) = (a["vars"].as_array().unwrap_or(&empty), b["vars"].as_array().unwrap_or(&empty));
    let mut scores = vec![];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            let score = similarity(x, y);
            if score >= SAME {
                scores.push((score, x["size"] == y["size"], i, j));
            }
        }
    }
    scores.sort_by(|p, q| q.0.total_cmp(&p.0).then(q.1.cmp(&p.1)).then((p.2, p.3).cmp(&(q.2, q.3))));
    let (mut used_a, mut used_b, mut out) = (HashSet::new(), HashSet::new(), vec![]);
    for (_, _, i, j) in scores {
        if !used_a.contains(&i) && !used_b.contains(&j) {
            used_a.insert(i);
            used_b.insert(j);
            out.push((i, j));
        }
    }
    out.sort();
    out
}

/// "void const*", "undefined8 *" -> pointer; "int32_t", "undefined4" -> int32...
fn type_class(name: &str) -> String {
    let n = name.replace("const", "").replace("struct ", "").trim().to_string();
    if n.contains('*') {
        return "pointer".into();
    }
    if n.contains('[') {
        return "array".into();
    }
    match n.as_str() {
        "void" => "void",
        "char" | "uchar" | "byte" | "bool" | "int8_t" | "uint8_t" | "undefined1" | "undefined" | "sbyte" => "8-bit",
        "short" | "ushort" | "word" | "int16_t" | "uint16_t" | "undefined2" => "16-bit",
        "int" | "uint" | "dword" | "int32_t" | "uint32_t" | "undefined4" => "32-bit",
        "long" | "ulong" | "longlong" | "ulonglong" | "qword" | "int64_t" | "uint64_t" | "undefined8" | "size_t"
        | "ssize_t" => "64-bit",
        other => other,
    }
    .into()
}

/// Callees of `a` that `b` does not list, neither by address nor by name: import thunks have an
/// address in one engine only, and automatic names differ.
fn missing_callees(a: &Value, b: &Value) -> Vec<String> {
    let rows = |info: &Value| -> Vec<(Option<String>, String)> {
        let list = info["callees"].as_array().into_iter().flatten();
        list.map(|c| (c[0].as_str().map(str::to_owned), normalize_api(c[1].as_str().unwrap_or("")))).collect()
    };
    let other = rows(b);
    rows(a)
        .into_iter()
        .filter(|(addr, name)| !other.iter().any(|(x, n)| (addr.is_some() && x == addr) || n == name))
        .map(|(addr, name)| addr.map_or(name.clone(), |a| format!("{name} ({a})")))
        .collect()
}

/// Compares two `function()` results.
pub fn compare(b: &Value, g: &Value) -> Value {
    let mut differences = vec![];
    let (bv, gv) =
        (b["vars"].as_array().cloned().unwrap_or_default(), g["vars"].as_array().cloned().unwrap_or_default());
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();

    let (bs, gs) = (b["size"].as_u64().unwrap_or(0), g["size"].as_u64().unwrap_or(0));
    if bs.abs_diff(gs) > 16.max(bs.max(gs) / 20) {
        differences.push(format!("size: {bs} bytes in binja, {gs} in ghidra; one of them has the wrong extent"));
    }
    for (only, name) in [(missing_callees(b, g), "binja"), (missing_callees(g, b), "ghidra")] {
        if !only.is_empty() {
            differences.push(format!("callees only {name} sees: {}", only.join(", ")));
        }
    }
    let params = |v: &[Value]| v.iter().filter(|v| v["param"].is_u64()).count();
    if params(&bv) != params(&gv) {
        differences.push(format!("parameters: {} in binja, {} in ghidra", params(&bv), params(&gv)));
    }
    let (br, gr) = (text(&b["return_type"]), text(&g["return_type"]));
    if type_class(&br) != type_class(&gr) {
        differences.push(format!("return type: {br} in binja, {gr} in ghidra"));
    }
    let pairs = match_vars(b, g);
    let mut same = vec![];
    for (i, j) in &pairs {
        let (x, y) = (&bv[*i], &gv[*j]);
        let (tx, ty) = (text(&x["type"]), text(&y["type"]));
        if type_class(&tx) != type_class(&ty) {
            differences.push(format!(
                "type of {}/{}: {tx} in binja, {ty} in ghidra",
                text(&x["name"]),
                text(&y["name"])
            ));
        }
        same.push(json!([x["name"], y["name"]]));
    }
    json!({"agree": differences.is_empty(), "differences": differences, "same_variables": same})
}

pub async fn function(app: &App, bin: &Binary, addr: u64) -> Result<Value> {
    let mut both = app.call_all(bin, "function", json!({"f": hex(addr)})).await;
    match (both.remove("binja"), both.remove("ghidra")) {
        (Some(Ok(b)), Some(Ok(g))) => {
            // Asked for an address inside a function, the engines may disagree on where it starts.
            if b["addr"] != g["addr"] {
                return Ok(json!({"agree": false, "differences": [
                    format!("{} belongs to {} in binja and {} in ghidra", hex(addr), b["addr"], g["addr"])]}));
            }
            Ok(compare(&b, &g))
        }
        (b, g) => {
            let why = |r: Option<Result<Value>>| match r {
                None => "engine not available".to_string(),
                Some(Ok(_)) => "ok".into(),
                Some(Err(e)) => e.to_string(),
            };
            Ok(json!({"agree": false, "differences": [format!("binja: {}; ghidra: {}", why(b), why(g))]}))
        }
    }
}

/// Program-wide comparison: functions, imports, strings, and the details of `limit` functions.
pub async fn binary(app: &App, bin: &Binary, limit: usize) -> Result<Value> {
    if bin.engines().len() < 2 {
        return Ok(json!({"note": "only one engine is available", "warnings": bin.warnings}));
    }
    let funcs = bin.store.funcs()?;
    let only = |engine: Kind| -> Vec<String> {
        let mine = |f: &&Func| f.is_real() && f.engines == engine.name();
        funcs.iter().filter(mine).map(|f| format!("{} {}", hex(f.addr), f.name)).collect()
    };
    let mut strings: BTreeMap<&str, BTreeMap<u64, String>> = BTreeMap::new();
    for (engine, rows) in app.call_all(bin, "strings", json!({"min_length": 6})).await {
        let rows = rows?;
        let list = rows.as_array().into_iter().flatten();
        let found = list.filter_map(|s| Some((parse_addr(&s["addr"])?, s["value"].as_str()?.to_string())));
        strings.insert(engine, found.collect());
    }
    let missing = |a: &str, b: &str| -> Vec<String> {
        let other: HashSet<&String> = strings[b].values().collect();
        let mine = strings[a].iter().filter(|(addr, s)| !strings[b].contains_key(addr) && !other.contains(s));
        mine.take(30).map(|(addr, s)| format!("{} {s:?}", hex(*addr))).collect()
    };
    let mut disagreeing = vec![];
    let ranked = crate::graph::rank(bin, limit, true)?;
    for f in &ranked {
        let Some(addr) = parse_addr(&f["addr"]) else { continue };
        let check = function(app, bin, addr).await?;
        if check["agree"] == false {
            disagreeing.push(json!({"addr": f["addr"], "name": f["name"], "differences": check["differences"]}));
        }
    }
    Ok(json!({
        "functions_only_binja": only(Kind::Binja), "functions_only_ghidra": only(Kind::Ghidra),
        "strings_only_binja": missing("binja", "ghidra"), "strings_only_ghidra": missing("ghidra", "binja"),
        "compared": ranked.len(), "disagreeing": disagreeing,
    }))
}

/// How an offset is accessed, and which engines noticed.
type Seen<'a> = (BTreeSet<String>, BTreeSet<&'a str>);

/// Offsets accessed through each pointer, merged across engines.
/// Returns `[{var: {binja, ghidra}, fields: [{offset, size, how, seen_by}]}]`.
pub async fn struct_evidence(app: &App, bin: &Binary, addr: u64) -> Result<Vec<Value>> {
    let args = json!({"f": hex(addr)});
    let (mut infos, mut found) =
        tokio::join!(app.call_all(bin, "function", args.clone()), app.call_all(bin, "struct_accesses", args));
    let mut take = |k: &str| {
        let get = |m: &mut BTreeMap<&'static str, Result<Value>>| m.remove(k).and_then(Result::ok).unwrap_or(json!({}));
        (get(&mut infos), get(&mut found))
    };
    let ((bi, bf), (gi, gf)) = (take("binja"), take("ghidra"));
    let pairs: Vec<(String, String)> = match_vars(&bi, &gi)
        .into_iter()
        .map(|(i, j)| {
            let name = |v: &Value, i: usize| v["vars"][i]["name"].as_str().unwrap_or("").to_string();
            (name(&bi, i), name(&gi, j))
        })
        .collect();
    let mut groups: Vec<(Option<String>, Option<String>)> = vec![];
    for name in bf.as_object().into_iter().flatten().map(|(k, _)| k) {
        let twin = pairs.iter().find(|(b, _)| b == name).map(|(_, g)| g.clone());
        groups.push((Some(name.clone()), twin));
    }
    for name in gf.as_object().into_iter().flatten().map(|(k, _)| k) {
        if !groups.iter().any(|(_, g)| g.as_ref() == Some(name)) {
            let twin = pairs.iter().find(|(_, g)| g == name).map(|(b, _)| b.clone());
            groups.push((twin, Some(name.clone())));
        }
    }
    let mut out = vec![];
    for (b, g) in groups {
        let mut fields: BTreeMap<(u64, u64), Seen> = BTreeMap::new();
        for (name, source, engine) in [(&b, &bf, "binja"), (&g, &gf, "ghidra")] {
            let Some(name) = name else { continue };
            for a in source[name].as_array().into_iter().flatten() {
                let key = (a["offset"].as_u64().unwrap_or(0), a["size"].as_u64().unwrap_or(0));
                let entry = fields.entry(key).or_default();
                entry.0.extend(a["how"].as_array().into_iter().flatten().filter_map(|h| h.as_str().map(str::to_owned)));
                entry.1.insert(engine);
            }
        }
        let fields: Vec<Value> = fields
            .into_iter()
            .map(|((offset, size), (how, seen_by))| json!({"offset": offset, "size": size, "how": how, "seen_by": seen_by}))
            .collect();
        out.push(json!({"var": {"binja": b, "ghidra": g}, "fields": fields}));
    }
    // One dereference at offset 0 is a plain pointer, not a structure.
    out.retain(|g| g["fields"].as_array().unwrap().iter().any(|f| f["offset"] != 0));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(name: &str, kind: &str, offset: Option<i64>, param: Option<u64>, refs: &[&str]) -> Value {
        json!({"name": name, "type": "int32_t", "size": 4, "kind": kind, "offset": offset, "param": param, "refs": refs})
    }

    #[test]
    fn variables_match_by_parameter_slot_and_references() {
        let b = json!({"vars": [
            var("arg1", "reg", None, Some(0), &["0x1"]),
            var("var_18", "stack", Some(-24), None, &[]),
            var("rax_1", "reg", None, None, &["0x10", "0x14", "0x18"]),
            var("rcx", "reg", None, None, &["0x30"]),
        ]});
        let g = json!({"vars": [
            var("uVar2", "reg", None, None, &["0x40"]),
            var("iVar1", "reg", None, None, &["0x10", "0x14"]),
            var("local_18", "stack", Some(-24), None, &[]),
            var("param_1", "reg", None, Some(0), &[]),
        ]});
        assert_eq!(match_vars(&b, &g), [(0, 3), (1, 2), (2, 1)]);
    }

    #[test]
    fn equal_functions_agree_and_different_ones_say_why() {
        let b = json!({"size": 100, "return_type": "int32_t*", "vars": [], "callees": [["0x1", "sub_1"], ["0x2", "__isoc99_scanf"]]});
        let g = json!({"size": 100, "return_type": "undefined4 *", "vars": [], "callees": [["0x1", "FUN_00000001"], [null, "scanf"]]});
        assert_eq!(compare(&b, &g)["agree"], true);
        let g =
            json!({"size": 10, "return_type": "void", "vars": [var("p", "reg", None, Some(0), &[])], "callees": []});
        assert_eq!(compare(&b, &g)["differences"].as_array().unwrap().len(), 4);
    }
}
