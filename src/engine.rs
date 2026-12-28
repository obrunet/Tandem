//! Talking to Binary Ninja and Ghidra. Both sides answer the same portable method names; see
//! `python/tandem_binja/backend.py` and `python/ghidra_worker.py`.

use std::{
    collections::HashMap,
    process::Stdio,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::{Mutex, oneshot},
};

use crate::config::Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Binja,
    Ghidra,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Binja, Kind::Ghidra];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Binja => "binja",
            Kind::Ghidra => "ghidra",
        }
    }

    pub fn other(self) -> Kind {
        match self {
            Kind::Binja => Kind::Ghidra,
            Kind::Ghidra => Kind::Binja,
        }
    }
}

type Pending = Arc<StdMutex<HashMap<u64, oneshot::Sender<Value>>>>;

/// A child process that answers JSON lines, matched to requests by `id`.
struct LineProcess {
    stdin: Mutex<ChildStdin>,
    pending: Pending,
    next: AtomicU64,
    alive: Arc<AtomicBool>,
    _child: Child,
}

impl LineProcess {
    fn spawn(mut command: Command, log: std::fs::File) -> Result<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {:?}", command.as_std().get_program()))?;
        let stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let pending: Pending = Default::default();
        let alive = Arc::new(AtomicBool::new(true));
        let (waiting, running) = (pending.clone(), alive.clone());
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(message) = serde_json::from_str::<Value>(&line) else { continue };
                if let Some(id) = message["id"].as_u64()
                    && let Some(reply) = waiting.lock().unwrap().remove(&id)
                {
                    let _ = reply.send(message);
                }
            }
            running.store(false, Ordering::SeqCst);
            waiting.lock().unwrap().clear(); // dropping the senders fails the callers
        });
        Ok(Self { stdin: Mutex::new(stdin), pending, next: AtomicU64::new(1), alive, _child: child })
    }

    async fn send(&self, message: &Value) -> Result<()> {
        let mut stdin = self.stdin.lock().await;
        stdin.write_all(format!("{message}\n").as_bytes()).await?;
        Ok(stdin.flush().await?)
    }

    async fn request(&self, mut message: Value, timeout: Duration) -> Result<Value> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        message["id"] = id.into();
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        if !self.alive.load(Ordering::SeqCst) {
            bail!("the process has exited");
        }
        self.send(&message).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => bail!("the process exited while working on this"),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                bail!("no answer after {}s; it may still be working, and later calls wait for it", timeout.as_secs())
            }
        }
    }
}

/// Binary Ninja's GUI MCP server, over streamable HTTP.
struct HttpMcp {
    client: reqwest::Client,
    url: String,
    token: Option<String>,
    session: StdMutex<Option<String>>,
    next: AtomicU64,
}

impl HttpMcp {
    async fn post(&self, message: &Value, timeout: Duration) -> Result<Option<Value>> {
        let mut request = self
            .client
            .post(&self.url)
            .timeout(timeout)
            .header("Accept", "application/json, text/event-stream")
            .json(message);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Some(session) = self.session.lock().unwrap().clone() {
            request = request.header("Mcp-Session-Id", session);
        }
        let response = request.send().await.context(
            "cannot reach Binary Ninja's GUI MCP server (enable ui.mcp.enabled, then Plugins > MCP > Start Server)",
        )?;
        if let Some(id) = response.headers().get("Mcp-Session-Id").and_then(|v| v.to_str().ok()) {
            *self.session.lock().unwrap() = Some(id.to_string());
        }
        let response = response.error_for_status()?;
        let text = response.text().await?;
        let id = &message["id"];
        let bodies = text.lines().map(|l| l.strip_prefix("data:").unwrap_or(l).trim());
        Ok(std::iter::once(text.trim())
            .chain(bodies)
            .filter_map(|b| serde_json::from_str::<Value>(b).ok())
            .find(|m| !id.is_null() && m["id"] == *id))
    }

    async fn request(&self, mut message: Value, timeout: Duration) -> Result<Value> {
        message["id"] = self.next.fetch_add(1, Ordering::SeqCst).into();
        self.post(&message, timeout).await?.context("Binary Ninja's GUI MCP server sent no answer")
    }
}

enum Link {
    Lines(LineProcess),
    Http(HttpMcp),
}

impl Link {
    fn alive(&self) -> bool {
        match self {
            Link::Lines(p) => p.alive.load(Ordering::SeqCst),
            Link::Http(_) => true,
        }
    }

    async fn request(&self, message: Value, timeout: Duration) -> Result<Value> {
        match self {
            Link::Lines(p) => p.request(message, timeout).await,
            Link::Http(h) => h.request(message, timeout).await,
        }
    }

    async fn notify(&self, message: Value) -> Result<()> {
        match self {
            Link::Lines(p) => p.send(&message).await,
            Link::Http(h) => h.post(&message, Duration::from_secs(10)).await.map(|_| ()),
        }
    }
}

pub struct Engine {
    pub kind: Kind,
    config: Arc<Config>,
    link: Mutex<Option<Arc<Link>>>,
}

const CALL: Duration = Duration::from_secs(300);
/// Opening includes the first full analysis, which takes a while on large binaries.
const ANALYSIS: Duration = Duration::from_secs(3 * 3600);

impl Engine {
    pub fn new(kind: Kind, config: Arc<Config>) -> Self {
        Self { kind, config, link: Mutex::new(None) }
    }

    pub fn enabled(&self) -> bool {
        match self.kind {
            Kind::Binja => self.config.binja.enabled,
            Kind::Ghidra => self.config.ghidra.enabled,
        }
    }

    pub fn log_path(&self) -> std::path::PathBuf {
        self.config.data_dir().join(format!("{}.log", self.kind.name()))
    }

    async fn link(&self, start: bool) -> Result<Arc<Link>> {
        let mut slot = self.link.lock().await;
        if let Some(link) = slot.as_ref().filter(|l| l.alive()) {
            return Ok(link.clone());
        }
        if !start {
            bail!("{} is not running (see {}); open the binary again", self.kind.name(), self.log_path().display());
        }
        std::fs::create_dir_all(self.config.data_dir())?;
        let link = Arc::new(match self.kind {
            Kind::Binja => self.start_binja().await?,
            Kind::Ghidra => self.start_ghidra()?,
        });
        *slot = Some(link.clone());
        Ok(link)
    }

    fn start_ghidra(&self) -> Result<Link> {
        let python = self.config.ghidra_python();
        if !python.exists() {
            bail!("{} does not exist; run `tandem setup`", python.display());
        }
        let mut command = Command::new(python);
        command
            .arg(self.config.python_dir().join("ghidra_worker.py"))
            .env("GHIDRA_INSTALL_DIR", self.config.ghidra_dir()?);
        Ok(Link::Lines(LineProcess::spawn(command, std::fs::File::create(self.log_path())?)?))
    }

    async fn start_binja(&self) -> Result<Link> {
        let settings = &self.config.binja;
        let link = if let Some(url) = &settings.gui_url {
            Link::Http(HttpMcp {
                client: reqwest::Client::builder().no_proxy().build()?,
                url: url.clone(),
                token: settings.gui_token.clone(),
                session: Default::default(),
                next: AtomicU64::new(1),
            })
        } else {
            let mut command = Command::new(settings.install_dir.join("binaryninja_mcp"));
            command.arg("-e");
            if let Some(dir) = &settings.user_dir {
                command.env("BN_USER_DIRECTORY", dir);
            }
            Link::Lines(LineProcess::spawn(command, std::fs::File::create(self.log_path())?)?)
        };
        let hello = json!({"jsonrpc": "2.0", "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "tandem", "version": env!("CARGO_PKG_VERSION")}}});
        link.request(hello, Duration::from_secs(60)).await?;
        link.notify(json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})).await?;
        let list = json!({"jsonrpc": "2.0", "method": "tools/list", "params": {}});
        let tools = link.request(list, Duration::from_secs(30)).await?;
        let has_plugin =
            tools["result"]["tools"].as_array().is_some_and(|t| t.iter().any(|t| t["name"] == "tandem_exec"));
        if !has_plugin {
            bail!("Binary Ninja did not load Tandem's plugin; run `tandem setup` (and restart the GUI if you use it)");
        }
        Ok(link)
    }

    async fn tool(&self, link: &Link, name: &str, args: Value, timeout: Duration) -> Result<Value> {
        let message = json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": name, "arguments": args}});
        let reply = link.request(message, timeout).await.map_err(|e| anyhow!("binja: {e}"))?;
        if let Some(error) = reply.get("error") {
            bail!("binja: {}", error["message"].as_str().unwrap_or("unknown error"));
        }
        let result = &reply["result"];
        let content = match result.get("structuredContent") {
            Some(v) if v.is_object() => v.clone(),
            _ => {
                let text = result["content"][0]["text"].as_str().unwrap_or("null");
                serde_json::from_str(text).unwrap_or_else(|_| text.into())
            }
        };
        if result["isError"].as_bool() == Some(true) {
            bail!("binja: {}", content["errorMessage"].as_str().map(str::to_owned).unwrap_or(content.to_string()));
        }
        Ok(content)
    }

    async fn worker(&self, link: &Link, op: &str, handle: &str, args: Value, timeout: Duration) -> Result<Value> {
        let message = json!({"op": op, "handle": handle, "args": args});
        unwrap(link.request(message, timeout).await.map_err(|e| anyhow!("ghidra: {e}"))?)
    }

    /// Opens a binary or an existing database and returns the handle for later calls.
    pub async fn open(&self, source: &str, project_dir: &str, name: &str) -> Result<String> {
        let link = self.link(true).await?;
        match self.kind {
            Kind::Binja => {
                let opened = self.tool(&link, "bn_binary_open", json!({"path": source}), ANALYSIS).await?;
                let handle =
                    opened["binary"]["handle"].as_str().context("binja: no handle for the opened binary")?.to_string();
                self.tool(&link, "bn_analysis_update_and_wait", json!({"binary": handle}), ANALYSIS).await?;
                Ok(handle)
            }
            Kind::Ghidra => {
                let args = json!({"binary": source, "directory": project_dir, "name": name});
                self.worker(&link, "open", project_dir, args, ANALYSIS).await?;
                Ok(project_dir.to_string())
            }
        }
    }

    pub async fn close(&self, handle: &str) -> Result<()> {
        let link = self.link(false).await?;
        match self.kind {
            Kind::Binja => {
                let args = json!({"binary": handle, "save": "discard"});
                self.tool(&link, "bn_binary_close", args, CALL).await?;
            }
            Kind::Ghidra => {
                self.worker(&link, "close", handle, json!({}), CALL).await?;
            }
        }
        Ok(())
    }

    pub async fn call(&self, handle: &str, method: &str, args: Value) -> Result<Value> {
        let link = self.link(false).await?;
        let timeout = if method == "analyze" { ANALYSIS } else { CALL };
        match self.kind {
            Kind::Binja => {
                let args = json!({"binary": handle, "method": method, "args": args.to_string()});
                unwrap(self.tool(&link, "tandem_call", args, timeout).await?)
            }
            Kind::Ghidra => self.worker(&link, method, handle, args, timeout).await,
        }
    }

    /// Runs Python inside the engine. Returns `{ok, output, error}`.
    pub async fn exec(&self, handle: &str, code: &str, seconds: u64) -> Result<Value> {
        let link = self.link(false).await?;
        // The engine stops the code itself; the margin covers a native call it cannot interrupt.
        let timeout = Duration::from_secs(seconds + 60);
        match self.kind {
            Kind::Binja => {
                let args = json!({"binary": handle, "code": code, "timeout": seconds as f64});
                self.tool(&link, "tandem_exec", args, timeout).await
            }
            Kind::Ghidra => {
                self.worker(&link, "exec", handle, json!({"code": code, "timeout": seconds}), timeout).await
            }
        }
    }
}

fn unwrap(mut reply: Value) -> Result<Value> {
    if reply["ok"].as_bool() == Some(true) {
        Ok(reply["result"].take())
    } else {
        bail!("{}", reply["error"].as_str().unwrap_or("unknown error"))
    }
}
