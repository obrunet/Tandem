//! Code mode: runs a script in its own process, in a sandbox, and serves its calls.

use std::{path::Path, process::Stdio, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::OnceCell,
};

use crate::{
    api,
    config::Sandbox,
    session::{App, Binary},
};

/// Who wrote the script: the user's MCP client or CLI, or Tandem's own unattended agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Client,
    Agent,
}

static BWRAP: OnceCell<bool> = OnceCell::const_new();

pub async fn sandbox_works() -> bool {
    *BWRAP
        .get_or_init(|| async {
            let mut c = bwrap();
            c.arg("/usr/bin/true").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            c.status().await.is_ok_and(|s| s.success())
        })
        .await
}

fn bwrap() -> Command {
    let mut c = Command::new("bwrap");
    c.args(["--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--ro-bind", "/usr", "/usr"]);
    for dir in ["/bin", "/lib", "/lib64"] {
        // Links into /usr on merged-usr systems, directories elsewhere.
        match std::fs::read_link(dir) {
            Ok(target) => c.arg("--symlink").arg(target).arg(dir),
            Err(_) => c.args(["--ro-bind-try", dir, dir]),
        };
    }
    c.args(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    c
}

async fn command(app: &App, work: &Path, skills: &Path) -> Result<(Command, &'static str)> {
    let code = &app.config.code;
    let sandboxed = code.sandbox != Sandbox::Off && sandbox_works().await;
    if code.sandbox == Sandbox::On && !sandboxed {
        bail!("code.sandbox is \"on\" but bubblewrap does not work here");
    }
    if !sandboxed {
        let mut c = Command::new(&code.python);
        c.arg("-I").arg(app.config.python_dir().join("driver.py")).current_dir(work);
        return Ok((c, ""));
    }
    let mut c = bwrap();
    c.arg("--ro-bind").arg(app.config.python_dir()).arg("/tandem");
    c.arg("--bind").arg(work).arg("/work/files");
    c.arg("--bind").arg(skills).arg("/work/skills");
    if !code.python.starts_with("/usr") {
        // A virtualenv: <root>/bin/python, seen at the same path inside.
        let root = code.python.parent().and_then(Path::parent).context("code.python has no parent directory")?;
        c.arg("--ro-bind").arg(root).arg(root);
    }
    c.args(["--chdir", "/work/files"]).arg(&code.python).args(["-I", "/tandem/driver.py"]);
    Ok((c, "/work/skills"))
}

/// Returns `{ok, output, error}`.
pub async fn execute(
    app: &Arc<App>,
    bin: &Arc<Binary>,
    code: &str,
    seconds: Option<u64>,
    origin: Origin,
) -> Result<Value> {
    let (work, skills) = (bin.workspace(), bin.dir.join("skills"));
    std::fs::create_dir_all(&work)?;
    std::fs::create_dir_all(&skills)?;
    let seconds = seconds.unwrap_or(app.config.code.timeout_seconds).clamp(1, 3600);
    let (mut command, inner_skills) = command(app, &work, &skills).await?;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("starting the script process")?;
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
    let errors = tokio::spawn(async move {
        let mut tail = std::collections::VecDeque::new();
        while let Ok(Some(line)) = stderr.next_line().await {
            tail.push_back(line);
            if tail.len() > 20 {
                tail.pop_front();
            }
        }
        Vec::from(tail).join("\n")
    });
    let skills = if inner_skills.is_empty() { skills.to_string_lossy().to_string() } else { inner_skills.into() };
    let job = json!({"code": code, "timeout": seconds, "api": api::spec(app, origin), "skills": skills});
    stdin.write_all(format!("{job}\n").as_bytes()).await?;

    let serve = async {
        while let Some(line) = lines.next_line().await? {
            let mut message: Value = serde_json::from_str(&line).context("bad message from the script process")?;
            if message["done"].is_object() {
                return Ok(Some(message["done"].take()));
            }
            let empty = Map::new();
            let args = message["args"].as_object().unwrap_or(&empty);
            let (ns, method) = (message["ns"].as_str().unwrap_or(""), message["method"].as_str().unwrap_or(""));
            let reply = match api::dispatch(app, bin, origin, ns, method, args).await {
                Ok(v) => json!({"ok": true, "result": v}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            };
            stdin.write_all(format!("{reply}\n").as_bytes()).await?;
        }
        anyhow::Ok(None)
    };
    // The script stops itself at its deadline; this is for one stuck in a C call or in one of ours.
    let result = match tokio::time::timeout(Duration::from_secs(seconds + 5), serve).await {
        Ok(done) => done?,
        Err(_) => Some(json!({"ok": false, "output": "", "error": format!(
            "Stopped after {seconds}s. Use a longer timeout, or `analyze` for long model runs.")})),
    };
    let _ = child.start_kill();
    let mut result = match result {
        Some(r) => r,
        None => json!({"ok": false, "output": "", "error": format!("the script process died: {}", errors.await?)}),
    };
    let output = result["output"].as_str().unwrap_or("").to_string();
    result["output"] = truncate(&output, app.config.code.max_output_chars).into();
    Ok(result)
}

pub fn truncate(text: &str, max: usize) -> String {
    let total = text.chars().count();
    if total <= max {
        return text.to_string();
    }
    let kept: String = text.chars().take(max).collect();
    format!("{kept}\n[cut: {max} of {total} characters shown; print less, e.g. filter or slice]")
}
