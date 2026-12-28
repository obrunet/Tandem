//! Long work that outlives an MCP request.

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::sync::Notify;

#[derive(Default)]
pub struct Jobs {
    jobs: Mutex<BTreeMap<u64, Arc<Job>>>,
}

pub struct Job {
    pub id: u64,
    what: String,
    started: Instant,
    cancelled: AtomicBool,
    finished: Notify,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    done: usize,
    total: usize,
    log: Vec<String>,
    result: Option<Result<Value, String>>,
    seconds: u64,
}

impl Job {
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn progress(&self, done: usize, total: usize) {
        let mut s = self.state.lock().unwrap();
        (s.done, s.total) = (done, total);
    }

    pub fn log(&self, line: impl Into<String>) {
        let line = line.into();
        eprintln!("[job {}] {line}", self.id);
        self.state.lock().unwrap().log.push(line);
    }

    pub fn describe(&self) -> Value {
        let s = self.state.lock().unwrap();
        let status = match &s.result {
            None if self.cancelled() => "cancelling",
            None => "running",
            Some(Ok(_)) if self.cancelled() => "cancelled",
            Some(Ok(_)) => "done",
            Some(Err(_)) => "failed",
        };
        let mut out = json!({
            "job": self.id, "what": self.what, "status": status, "progress": format!("{}/{}", s.done, s.total),
            "seconds": if s.result.is_some() { s.seconds } else { self.started.elapsed().as_secs() },
            "log": s.log.iter().rev().take(15).rev().collect::<Vec<_>>(),
        });
        match &s.result {
            Some(Ok(v)) => out["result"] = v.clone(),
            Some(Err(e)) => out["error"] = e.clone().into(),
            None => {}
        }
        out
    }

    /// Returns when the job has finished, or after `limit`.
    pub async fn wait(&self, limit: Duration) {
        let finished = self.finished.notified();
        if self.state.lock().unwrap().result.is_none() {
            let _ = tokio::time::timeout(limit, finished).await;
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

impl Jobs {
    pub fn start<F>(&self, what: String, work: impl FnOnce(Arc<Job>) -> F) -> Arc<Job>
    where
        F: Future<Output = Result<Value>> + Send + 'static,
    {
        let mut jobs = self.jobs.lock().unwrap();
        let id = jobs.keys().last().unwrap_or(&0) + 1;
        let job = Arc::new(Job {
            id,
            what,
            started: Instant::now(),
            cancelled: AtomicBool::new(false),
            finished: Notify::new(),
            state: Default::default(),
        });
        jobs.insert(id, job.clone());
        let (future, running) = (work(job.clone()), job.clone());
        tokio::spawn(async move {
            // A task of its own, so that a panic fails the job rather than leaving it "running".
            let result = match tokio::spawn(future).await {
                Ok(r) => r.map_err(|e| format!("{e:#}")),
                Err(e) => Err(e.to_string()),
            };
            let mut s = running.state.lock().unwrap();
            s.seconds = running.started.elapsed().as_secs();
            s.result = Some(result);
            drop(s);
            running.finished.notify_waiters();
        });
        job
    }

    pub fn get(&self, id: Option<u64>) -> Result<Arc<Job>> {
        let jobs = self.jobs.lock().unwrap();
        match id {
            Some(id) => jobs.get(&id).cloned().with_context(|| format!("no job {id}")),
            None => jobs.values().last().cloned().context("no job was started"),
        }
    }
}
