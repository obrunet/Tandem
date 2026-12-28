//! `tandem setup` and `tandem doctor`.

use std::{path::Path, process::Command};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::config::Config;

const COMMON: &str = include_str!("../python/tandem_common.py");
const RUNTIME: &[(&str, &str)] = &[
    ("tandem_common.py", COMMON),
    ("ghidra_worker.py", include_str!("../python/ghidra_worker.py")),
    ("driver.py", include_str!("../python/driver.py")),
];
const PLUGIN: &[(&str, &str)] = &[
    ("tandem_common.py", COMMON),
    ("__init__.py", include_str!("../python/tandem_binja/__init__.py")),
    ("backend.py", include_str!("../python/tandem_binja/backend.py")),
];
const EXAMPLE: &str = include_str!("../config.example.toml");

fn write_all(dir: &Path, files: &[(&str, &str)]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, text) in files {
        std::fs::write(dir.join(name), text).with_context(|| format!("writing {}", dir.join(name).display()))?;
    }
    Ok(())
}

/// The worker and driver scripts always match this executable.
pub fn install_runtime(config: &Config) -> Result<()> {
    write_all(&config.python_dir(), RUNTIME)
}

fn run(command: &mut Command) -> Result<()> {
    let status = command.status().with_context(|| format!("running {:?}", command.get_program()))?;
    if !status.success() {
        bail!("{:?} failed", command);
    }
    Ok(())
}

pub fn setup(config: &Config, desktop: bool) -> Result<()> {
    let path = Config::path();
    if !path.exists() {
        std::fs::create_dir_all(path.parent().context("no config directory")?)?;
        std::fs::write(&path, EXAMPLE)?;
        println!("wrote {}", path.display());
    }
    install_runtime(config)?;
    if config.binja.enabled {
        let user = config.binja_user_dir();
        if !user.is_dir() {
            bail!("{} does not exist; start Binary Ninja once, or set binja.user_dir", user.display());
        }
        let plugin = user.join("plugins/tandem");
        write_all(&plugin, PLUGIN)?;
        println!("installed the Binary Ninja plugin in {}", plugin.display());
    }
    if config.ghidra.enabled {
        let python = config.ghidra_python();
        if !python.exists() {
            let venv = python.parent().and_then(Path::parent).context("ghidra.python has no parent directory")?;
            let wheels = config.ghidra_dir()?.join("Ghidra/Features/PyGhidra/pypkg/dist");
            // The wheels come with Ghidra, so nothing is downloaded and the versions match.
            if Command::new("uv").arg("--version").output().is_ok() {
                run(Command::new("uv").args(["venv", "-q", "--python", "/usr/bin/python3"]).arg(venv))?;
                run(Command::new("uv")
                    .args(["pip", "install", "-q", "--no-index", "--python"])
                    .arg(&python)
                    .arg("-f")
                    .arg(&wheels)
                    .arg("pyghidra"))?;
            } else {
                run(Command::new("/usr/bin/python3").args(["-m", "venv"]).arg(venv))?;
                run(Command::new(&python)
                    .args(["-m", "pip", "install", "-q", "--no-index", "-f"])
                    .arg(&wheels)
                    .arg("pyghidra"))?;
            }
        }
        println!("PyGhidra is in {}", python.display());
    }
    if desktop {
        let path = dirs::config_dir().unwrap_or_default().join("Claude/claude_desktop_config.json");
        register(&path, &std::env::current_exe()?)?;
        println!("registered in {}; restart Claude Desktop", path.display());
    } else {
        println!("run `tandem setup --desktop` to register with Claude Desktop as well");
    }
    Ok(())
}

fn register(path: &Path, executable: &Path) -> Result<()> {
    let mut settings: Value = match std::fs::read_to_string(path) {
        Ok(text) => {
            let parsed = serde_json::from_str(&text)
                .with_context(|| format!("{} is not valid JSON; not touching it", path.display()))?;
            std::fs::write(path.with_extension("json.before-tandem"), text)?;
            parsed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path.parent().context("no directory")?)?;
            json!({})
        }
        Err(e) => return Err(e).with_context(|| path.display().to_string()),
    };
    settings["mcpServers"]["tandem"] = json!({"command": executable, "args": ["serve"]});
    std::fs::write(path, serde_json::to_string_pretty(&settings)? + "\n")?;
    Ok(())
}

pub async fn doctor(config: &Config) -> Result<()> {
    let mut bad = false;
    let mut check = |what: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("ok    {what}: {detail}"),
        Err(detail) => {
            bad = true;
            println!("FAIL  {what}: {detail}");
        }
    };
    let exists = |p: &Path| if p.exists() { Ok(p.display().to_string()) } else { Err(format!("no {}", p.display())) };
    if config.binja.enabled {
        if config.binja.gui_url.is_none() {
            check("Binary Ninja headless MCP server", exists(&config.binja.install_dir.join("binaryninja_mcp")));
        }
        let installed = config.binja_user_dir().join("plugins/tandem/backend.py");
        let current = std::fs::read_to_string(&installed).is_ok_and(|t| t == PLUGIN[2].1);
        let state = if current {
            Ok(installed.display().to_string())
        } else {
            Err("missing or outdated; run `tandem setup`".into())
        };
        check("Binary Ninja plugin", state);
    }
    if config.ghidra.enabled {
        check("Ghidra", config.ghidra_dir().map(|d| d.display().to_string()).map_err(|e| e.to_string()));
        check("PyGhidra", exists(&config.ghidra_python()));
    }
    let sandbox = crate::driver::sandbox_works().await;
    check(
        "script sandbox",
        if sandbox {
            Ok("bubblewrap".into())
        } else {
            Err("bubblewrap does not work; scripts run with your full rights".into())
        },
    );
    for (name, llm) in &config.llm {
        let ping = [json!({"role": "user", "content": "Reply with the word ok."})];
        let answer = llm.chat(&ping, None).await;
        check(&format!("model {name}"), answer.map(|_| llm.model.clone()).map_err(|e| format!("{e:#}")));
    }
    if config.llm.is_empty() {
        println!("note  no [llm.*] section: Claude Desktop does the thinking; `ai.*` and `tandem analyze` are off");
    }
    if bad {
        bail!("some checks failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registering_keeps_other_settings_and_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claude_desktop_config.json");
        let before = r#"{"mcpServers": {"other": {"command": "x"}}, "preferences": {"a": 1}}"#;
        std::fs::write(&path, before).unwrap();
        register(&path, Path::new("/bin/tandem")).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["mcpServers"]["other"]["command"], "x");
        assert_eq!(after["preferences"]["a"], 1);
        assert_eq!(after["mcpServers"]["tandem"]["command"], "/bin/tandem");
        assert_eq!(std::fs::read_to_string(path.with_extension("json.before-tandem")).unwrap(), before);
        std::fs::write(&path, "{broken").unwrap();
        assert!(register(&path, Path::new("/bin/tandem")).is_err());
    }

    #[test]
    fn the_example_config_is_valid() {
        let config: Config = toml::from_str(EXAMPLE).unwrap();
        assert!(config.llm.is_empty());
        // Every commented-out setting has to be valid too.
        let all: String = EXAMPLE
            .lines()
            .map(|l| l.strip_prefix("#").filter(|r| !r.starts_with(' ')).unwrap_or(l).to_string() + "\n")
            .collect();
        let config: Config = toml::from_str(&all).unwrap();
        assert_eq!(config.llm.len(), 3);
    }
}
