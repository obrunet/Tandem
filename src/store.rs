//! One SQLite file per binary: the function graph, suggested and applied changes, notes, chats.

use std::{path::Path, sync::Mutex};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub struct Store {
    db: Mutex<Connection>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Func {
    pub addr: u64,
    pub name: String,
    pub size: u64,
    pub blocks: u64,
    pub params: u64,
    pub is_import: bool,
    pub is_thunk: bool,
    pub is_library: bool,
    pub auto_name: bool,
    pub section: String,
    /// Which engines found it: "binja", "ghidra" or "both".
    pub engines: String,
    pub strings: Vec<String>,
    /// Imported functions it calls, by normalized name.
    pub apis: Vec<String>,
    pub flags: Vec<String>,
    pub risk: String,
    pub community: Option<i64>,
    pub summary: String,
}

impl Func {
    /// Code that belongs to the program, rather than linkage.
    pub fn is_real(&self) -> bool {
        !self.is_import && !self.is_thunk && !is_stub_section(&self.section)
    }
}

pub fn is_stub_section(name: &str) -> bool {
    name.starts_with(".plt") || matches!(name, ".extern" | "EXTERNAL" | ".synthetic_builtins" | "__stubs")
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS functions(addr INTEGER PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS edges(src INTEGER, dst INTEGER, kind TEXT, detail TEXT, PRIMARY KEY(src, dst, kind));
CREATE VIRTUAL TABLE IF NOT EXISTS functions_fts USING fts5(name, summary, strings, apis);
CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY, func INTEGER, status TEXT, action TEXT, result TEXT,
    created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS notes(key TEXT PRIMARY KEY, text TEXT, updated TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS chats(id INTEGER PRIMARY KEY, title TEXT, messages TEXT, updated TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, kind TEXT, func INTEGER, detail TEXT, UNIQUE(kind, func, detail));
CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY, kind TEXT, prompt TEXT, response TEXT, model TEXT, rating INTEGER,
    created TEXT DEFAULT CURRENT_TIMESTAMP);
";

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db: Mutex::new(db) })
    }

    // --- functions

    /// Replaces the graph, keeping summaries of functions that still exist.
    pub fn replace_graph(&self, funcs: &[Func], calls: &[(u64, u64)]) -> Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        {
            let mut old = std::collections::HashMap::new();
            let mut q = tx.prepare("SELECT data FROM functions")?;
            for row in q.query_map([], |r| r.get::<_, String>(0))? {
                let f: Func = serde_json::from_str(&row?)?;
                old.insert(f.addr, f.summary);
            }
            tx.execute_batch("DELETE FROM functions; DELETE FROM functions_fts; DELETE FROM edges;")?;
            for f in funcs {
                let mut f = f.clone();
                if let Some(summary) = old.remove(&f.addr) {
                    f.summary = summary;
                }
                put(&tx, &f)?;
            }
            let mut edge = tx.prepare("INSERT OR IGNORE INTO edges VALUES(?, ?, 'calls', '')")?;
            for (src, dst) in calls {
                edge.execute(params![*src as i64, *dst as i64])?;
            }
        }
        Ok(tx.commit()?)
    }

    pub fn put_funcs(&self, funcs: &[Func]) -> Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for f in funcs {
            put(&tx, f)?;
        }
        Ok(tx.commit()?)
    }

    pub fn func(&self, addr: u64) -> Result<Option<Func>> {
        let db = self.db.lock().unwrap();
        let data: Option<String> =
            db.query_row("SELECT data FROM functions WHERE addr = ?", [addr as i64], |r| r.get(0)).optional()?;
        Ok(data.map(|d| serde_json::from_str(&d)).transpose()?)
    }

    pub fn funcs(&self) -> Result<Vec<Func>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT data FROM functions ORDER BY addr")?;
        let rows = q.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        rows.iter().map(|d| Ok(serde_json::from_str(d)?)).collect()
    }

    pub fn calls(&self) -> Result<Vec<(u64, u64)>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT src, dst FROM edges WHERE kind = 'calls' ORDER BY src, dst")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Func>> {
        // Quoting each word keeps FTS operators in the query from being syntax errors.
        let query: Vec<String> = query.split_whitespace().map(|w| format!("\"{}\"*", w.replace('"', "\"\""))).collect();
        if query.is_empty() {
            return Ok(vec![]);
        }
        let addrs: Vec<i64> = {
            let db = self.db.lock().unwrap();
            let mut q =
                db.prepare("SELECT rowid FROM functions_fts WHERE functions_fts MATCH ? ORDER BY rank LIMIT ?")?;
            let rows = q.query_map(params![query.join(" OR "), limit as i64], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        Ok(addrs.into_iter().filter_map(|a| self.func(a as u64).ok().flatten()).collect())
    }

    // --- actions

    pub fn add_action(&self, func: Option<u64>, status: &str, action: &Value, result: &Value) -> Result<i64> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO actions(func, status, action, result) VALUES(?, ?, ?, ?)",
            params![func.map(|a| a as i64), status, action.to_string(), result.to_string()],
        )?;
        Ok(db.last_insert_rowid())
    }

    pub fn set_action(&self, id: i64, status: &str, result: &Value) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE actions SET status = ?, result = ? WHERE id = ?", params![status, result.to_string(), id])?;
        Ok(())
    }

    /// Newest first. `status` None lists all of them.
    pub fn actions(&self, status: Option<&str>, limit: usize) -> Result<Vec<Value>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare(
            "SELECT id, status, action, result, created FROM actions
             WHERE ?1 IS NULL OR status = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = q.query_map(params![status, limit as i64], action_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn action(&self, id: i64) -> Result<Value> {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT id, status, action, result, created FROM actions WHERE id = ?", [id], action_row)
            .optional()?
            .with_context(|| format!("no action {id}"))
    }

    // --- notes, chats, findings, feedback

    pub fn note(&self, key: &str) -> Result<Option<String>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT text FROM notes WHERE key = ?", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_note(&self, key: &str, text: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO notes(key, text) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET text = ?2, updated = CURRENT_TIMESTAMP",
            params![key, text],
        )?;
        Ok(())
    }

    pub fn notes(&self) -> Result<Vec<(String, String)>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT key, text FROM notes ORDER BY key")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn save_chat(&self, id: Option<i64>, title: &str, messages: &Value) -> Result<i64> {
        let db = self.db.lock().unwrap();
        if let Some(id) = id {
            db.execute(
                "UPDATE chats SET messages = ?, updated = CURRENT_TIMESTAMP WHERE id = ?",
                params![messages.to_string(), id],
            )?;
            return Ok(id);
        }
        db.execute("INSERT INTO chats(title, messages) VALUES(?, ?)", params![title, messages.to_string()])?;
        Ok(db.last_insert_rowid())
    }

    pub fn chat(&self, id: i64) -> Result<Value> {
        let db = self.db.lock().unwrap();
        let text: String = db
            .query_row("SELECT messages FROM chats WHERE id = ?", [id], |r| r.get(0))
            .optional()?
            .with_context(|| format!("no chat {id}"))?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn chats(&self) -> Result<Vec<Value>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT id, title, updated FROM chats ORDER BY id DESC")?;
        let rows = q.query_map([], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "updated": r.get::<_, String>(2)?}))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn delete_chat(&self, id: i64) -> Result<bool> {
        Ok(self.db.lock().unwrap().execute("DELETE FROM chats WHERE id = ?", [id])? > 0)
    }

    pub fn clear_findings(&self, kind: &str) -> Result<()> {
        self.db.lock().unwrap().execute("DELETE FROM findings WHERE kind = ?", [kind])?;
        Ok(())
    }

    pub fn add_finding(&self, kind: &str, func: u64, detail: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR IGNORE INTO findings(kind, func, detail) VALUES(?, ?, ?)",
            params![kind, func as i64, detail],
        )?;
        Ok(())
    }

    pub fn findings(&self) -> Result<Vec<(String, u64, String)>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT kind, func, detail FROM findings ORDER BY kind, func")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn add_feedback(&self, kind: &str, prompt: &str, response: &str, model: &str) -> Result<i64> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO feedback(kind, prompt, response, model) VALUES(?, ?, ?, ?)",
            params![kind, prompt, response, model],
        )?;
        Ok(db.last_insert_rowid())
    }

    pub fn rate(&self, id: i64, rating: i64) -> Result<bool> {
        Ok(self.db.lock().unwrap().execute("UPDATE feedback SET rating = ? WHERE id = ?", params![rating, id])? > 0)
    }

    pub fn feedback(&self, rated_only: bool) -> Result<Vec<Value>> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare(
            "SELECT id, kind, prompt, response, model, rating FROM feedback WHERE ?1 = 0 OR rating IS NOT NULL ORDER BY id",
        )?;
        let rows = q.query_map([rated_only as i64], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "prompt": r.get::<_, String>(2)?,
                "response": r.get::<_, String>(3)?, "model": r.get::<_, String>(4)?, "rating": r.get::<_, Option<i64>>(5)?}))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

fn put(db: &Connection, f: &Func) -> Result<()> {
    let addr = f.addr as i64;
    db.execute("INSERT OR REPLACE INTO functions VALUES(?, ?)", params![addr, serde_json::to_string(f)?])?;
    db.execute("DELETE FROM functions_fts WHERE rowid = ?", [addr])?;
    db.execute(
        "INSERT INTO functions_fts(rowid, name, summary, strings, apis) VALUES(?, ?, ?, ?, ?)",
        params![addr, f.name.replace('_', " ") + " " + &f.name, f.summary, f.strings.join("\n"), f.apis.join(" ")],
    )?;
    Ok(())
}

fn action_row(r: &Row) -> rusqlite::Result<Value> {
    let parse = |s: String| serde_json::from_str(&s).unwrap_or(Value::Null);
    Ok(json!({"id": r.get::<_, i64>(0)?, "status": r.get::<_, String>(1)?, "action": parse(r.get(2)?),
        "result": parse(r.get(3)?), "created": r.get::<_, String>(4)?}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn func(addr: u64, name: &str) -> Func {
        Func { addr, name: name.into(), section: ".text".into(), ..Default::default() }
    }

    #[test]
    fn reindexing_keeps_summaries_and_search_finds_them() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.db")).unwrap();
        store.replace_graph(&[func(1, "sub_1"), func(2, "sub_2")], &[(1, 2), (1, 2)]).unwrap();
        store.put_funcs(&[Func { summary: "decrypts the flag".into(), ..func(2, "sub_2") }]).unwrap();
        store.replace_graph(&[func(1, "sub_1"), func(2, "decrypt_flag")], &[(1, 2)]).unwrap();
        assert_eq!(store.func(2).unwrap().unwrap().summary, "decrypts the flag");
        assert_eq!(store.search("flag", 10).unwrap().len(), 1);
        assert!(store.search("\"AND ( NOT", 10).unwrap().is_empty());
        assert_eq!(store.calls().unwrap(), [(1, 2)]);
    }
}
