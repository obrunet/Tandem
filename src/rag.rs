//! Reference documents, shared by all binaries: full-text search, and vectors when configured.

use std::sync::Mutex;

use anyhow::{Result, bail};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::{
    config::{Config, Embeddings},
    llm,
};

pub struct Rag {
    db: Mutex<Connection>,
    embeddings: Option<Embeddings>,
}

const CHUNK: usize = 1500;

impl Rag {
    pub fn open(config: &Config) -> Result<Self> {
        let db = Connection::open(config.data_dir().join("rag.db"))?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS chunks(id INTEGER PRIMARY KEY, doc TEXT, text TEXT, vector BLOB);
             CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(text);",
        )?;
        Ok(Self { db: Mutex::new(db), embeddings: config.embeddings.clone() })
    }

    /// Adds a document, replacing one of the same name.
    pub async fn add(&self, name: &str, text: &str) -> Result<Value> {
        let chunks = split(text, CHUNK);
        if chunks.is_empty() {
            bail!("the document is empty");
        }
        let vectors = match &self.embeddings {
            Some(e) => llm::embed(e, &chunks).await?.into_iter().map(Some).collect(),
            None => vec![None; chunks.len()],
        };
        self.delete(name)?;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for (chunk, vector) in chunks.iter().zip(vectors) {
            let blob = vector.map(|v: Vec<f32>| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>());
            tx.execute("INSERT INTO chunks(doc, text, vector) VALUES(?, ?, ?)", params![name, chunk, blob])?;
            tx.execute("INSERT INTO chunks_fts(rowid, text) VALUES(?, ?)", params![tx.last_insert_rowid(), chunk])?;
        }
        tx.commit()?;
        Ok(json!({"name": name, "chunks": chunks.len(), "vectors": self.embeddings.is_some()}))
    }

    pub fn delete(&self, name: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM chunks_fts WHERE rowid IN (SELECT id FROM chunks WHERE doc = ?)", [name])?;
        Ok(db.execute("DELETE FROM chunks WHERE doc = ?", [name])? > 0)
    }

    pub fn list(&self) -> Result<Value> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT doc, COUNT(*), SUM(LENGTH(text)) FROM chunks GROUP BY doc ORDER BY doc")?;
        let rows = q.query_map([], |r| {
            Ok(json!({"name": r.get::<_, String>(0)?, "chunks": r.get::<_, i64>(1)?, "characters": r.get::<_, i64>(2)?}))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?.into())
    }

    fn text_search(&self, query: &str, limit: usize) -> Result<Vec<i64>> {
        let words: Vec<String> = query.split_whitespace().map(|w| format!("\"{}\"", w.replace('"', "\"\""))).collect();
        if words.is_empty() {
            return Ok(vec![]);
        }
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT rowid FROM chunks_fts WHERE chunks_fts MATCH ? ORDER BY rank LIMIT ?")?;
        let rows = q.query_map(params![words.join(" OR "), limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    async fn vector_search(&self, query: &str, limit: usize) -> Result<Vec<i64>> {
        let Some(settings) = &self.embeddings else {
            bail!("vector search needs an [embeddings] section in the config")
        };
        let wanted = llm::embed(settings, &[query.to_string()]).await?.remove(0);
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT id, vector FROM chunks WHERE vector IS NOT NULL")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut scored = vec![];
        for row in rows {
            let (id, blob) = row?;
            let v: Vec<f32> = blob.as_chunks::<4>().0.iter().map(|b| f32::from_le_bytes(*b)).collect();
            scored.push((cosine(&wanted, &v), id));
        }
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        Ok(scored.into_iter().take(limit).map(|(_, id)| id).collect())
    }

    pub async fn search(&self, query: &str, limit: usize, mode: &str) -> Result<Value> {
        let lists = match mode {
            "text" => vec![self.text_search(query, limit)?],
            "vector" => vec![self.vector_search(query, limit).await?],
            "hybrid" if self.embeddings.is_none() => vec![self.text_search(query, limit)?],
            "hybrid" => vec![self.text_search(query, limit * 2)?, self.vector_search(query, limit * 2).await?],
            _ => bail!("mode is text, vector or hybrid"),
        };
        // Reciprocal rank fusion: the two scores are not comparable, the positions are.
        let mut fused: std::collections::BTreeMap<i64, f64> = Default::default();
        for list in lists {
            for (rank, id) in list.into_iter().enumerate() {
                *fused.entry(id).or_default() += 1.0 / (60.0 + rank as f64);
            }
        }
        let mut best: Vec<_> = fused.into_iter().collect();
        best.sort_by(|a, b| b.1.total_cmp(&a.1));
        let db = self.db.lock().unwrap();
        let mut out = vec![];
        for (id, _) in best.into_iter().take(limit) {
            out.push(db.query_row("SELECT doc, text FROM chunks WHERE id = ?", [id], |r| {
                Ok(json!({"document": r.get::<_, String>(0)?, "text": r.get::<_, String>(1)?}))
            })?);
        }
        Ok(out.into())
    }
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let dot = |x: &[f32], y: &[f32]| x.iter().zip(y).map(|(p, q)| p * q).sum::<f32>();
    dot(a, b) / (dot(a, a) * dot(b, b)).sqrt().max(f32::MIN_POSITIVE)
}

/// Splits at paragraph ends where possible, at line ends or anywhere where not.
fn split(text: &str, size: usize) -> Vec<String> {
    let mut out = vec![];
    let mut rest = text.trim();
    while rest.len() > size {
        let mut limit = size;
        while !rest.is_char_boundary(limit) {
            limit -= 1;
        }
        let head = &rest[..limit];
        let cut = head
            .rfind("\n\n")
            .or_else(|| head.rfind('\n'))
            .or_else(|| head.rfind(' '))
            .filter(|c| *c > size / 4)
            .unwrap_or(limit);
        out.push(rest[..cut].trim().to_string());
        rest = rest[cut..].trim_start();
    }
    if !rest.is_empty() {
        out.push(rest.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting_loses_nothing_and_respects_the_size() {
        let text = format!("{}\n\n{}\n{}", "é ".repeat(300), "b".repeat(2000), "c d ".repeat(100));
        let chunks = split(&text, 500);
        assert!(chunks.iter().all(|c| c.len() <= 500 && !c.is_empty()));
        let squash = |s: &str| s.split_whitespace().collect::<String>();
        assert_eq!(squash(&chunks.concat()), squash(&text));
    }

    #[tokio::test]
    async fn documents_are_replaced_and_found() {
        let dir = tempfile::tempdir().unwrap();
        let rag = Rag::open(&Config { data_dir: Some(dir.path().into()), ..Default::default() }).unwrap();
        rag.add("notes", "The packet starts with a magic number.").await.unwrap();
        rag.add("notes", "The header has a checksum field.").await.unwrap();
        assert_eq!(rag.search("checksum", 5, "hybrid").await.unwrap()[0]["document"], "notes");
        assert_eq!(rag.search("magic", 5, "text").await.unwrap(), json!([]));
        assert!(rag.search("x", 5, "vector").await.is_err());
        assert!(rag.delete("notes").unwrap());
    }
}
