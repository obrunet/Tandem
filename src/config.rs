//! `~/.config/tandem/config.toml`, and where things live on disk.

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Databases, workspaces and indexes. Defaults to `~/.local/share/tandem`.
    pub data_dir: Option<PathBuf>,
    pub binja: Binja,
    pub ghidra: Ghidra,
    pub code: Code,
    pub analysis: Analysis,
    /// Which entry of `llm` is used when none is named.
    pub default_llm: Option<String>,
    pub llm: BTreeMap<String, Llm>,
    pub embeddings: Option<Embeddings>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Binja {
    pub enabled: bool,
    pub install_dir: PathBuf,
    /// Set to drive a running GUI through its own MCP server instead of starting a headless one.
    pub gui_url: Option<String>,
    pub gui_token: Option<String>,
    /// Overrides `~/.binaryninja`.
    pub user_dir: Option<PathBuf>,
}

impl Default for Binja {
    fn default() -> Self {
        Self { enabled: true, install_dir: "/opt/binaryninja".into(), gui_url: None, gui_token: None, user_dir: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ghidra {
    pub enabled: bool,
    /// Defaults to `$GHIDRA_INSTALL_DIR`, then the newest `/opt/ghidra_*`.
    pub install_dir: Option<PathBuf>,
    /// A Python with PyGhidra. Defaults to the environment `tandem setup` creates.
    pub python: Option<PathBuf>,
}

impl Default for Ghidra {
    fn default() -> Self {
        Self { enabled: true, install_dir: None, python: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sandbox {
    /// Use bubblewrap when it works, run without it otherwise.
    Auto,
    /// Refuse to run scripts without it.
    On,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Code {
    pub timeout_seconds: u64,
    pub max_output_chars: usize,
    pub sandbox: Sandbox,
    /// Python for scripts. Point it at a virtualenv to give them z3, capstone and so on.
    pub python: PathBuf,
    /// Let MCP clients run code inside Binary Ninja and Ghidra, which no sandbox contains.
    pub native: bool,
    /// The same for Tandem's own unattended agent.
    pub agent_native: bool,
}

impl Default for Code {
    fn default() -> Self {
        Self {
            timeout_seconds: 120,
            max_output_chars: 24_000,
            sandbox: Sandbox::Auto,
            python: "/usr/bin/python3".into(),
            native: true,
            agent_native: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Analysis {
    /// Autonomous analysis applies suggestions at least this confident and leaves the rest pending.
    pub min_confidence: f64,
    pub max_functions: usize,
    /// Characters of decompilation per engine put in one prompt.
    pub max_code_chars: usize,
    pub max_agent_steps: usize,
}

impl Default for Analysis {
    fn default() -> Self {
        Self { min_confidence: 0.6, max_functions: 25, max_code_chars: 16_000, max_agent_steps: 25 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolMode {
    /// The API's own tool calling.
    Native,
    /// Python in fenced blocks, for models or servers without tool calling.
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonMode {
    /// `response_format: json_schema`: vLLM, LiteLLM, most of OpenRouter.
    Schema,
    /// `response_format: json_object`.
    Object,
    /// Ask in the prompt only.
    Prompt,
}

/// Any server that speaks the OpenAI chat completions API: LiteLLM, vLLM, OpenRouter, Ollama...
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Llm {
    /// Up to and including `/v1`.
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub api_key_env: Option<String>,
    pub temperature: Option<f64>,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    /// Sent as `reasoning_effort` when set: low, medium, high.
    pub reasoning_effort: Option<String>,
    #[serde(default = "default_tool_mode")]
    pub tool_mode: ToolMode,
    #[serde(default = "default_json_mode")]
    pub json_mode: JsonMode,
    #[serde(default = "default_llm_timeout")]
    pub timeout_seconds: u64,
    /// Older tool results are dropped from an agent's history beyond this size.
    #[serde(default = "default_context_chars")]
    pub context_chars: usize,
    /// Merged into every request body.
    #[serde(default)]
    pub extra_body: serde_json::Map<String, serde_json::Value>,
}

fn default_max_tokens() -> u32 {
    8192
}
fn default_context_chars() -> usize {
    200_000
}
fn default_tool_mode() -> ToolMode {
    ToolMode::Native
}
fn default_json_mode() -> JsonMode {
    JsonMode::Schema
}
fn default_llm_timeout() -> u64 {
    600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Embeddings {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub api_key_env: Option<String>,
}

pub fn resolve_key(key: &Option<String>, env: &Option<String>) -> Result<Option<String>> {
    match (key, env) {
        (Some(k), _) => Ok(Some(k.clone())),
        (None, Some(var)) => {
            Ok(Some(std::env::var(var).with_context(|| format!("environment variable {var} is not set"))?))
        }
        _ => Ok(None),
    }
}

impl Config {
    pub fn path() -> PathBuf {
        std::env::var_os("TANDEM_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| dirs::config_dir().unwrap_or_default().join("tandem/config.toml"))
    }

    pub fn load() -> Result<Self> {
        let path = Self::path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn data_dir(&self) -> PathBuf {
        self.data_dir.clone().unwrap_or_else(|| dirs::data_dir().unwrap_or_default().join("tandem"))
    }

    pub fn python_dir(&self) -> PathBuf {
        self.data_dir().join("python")
    }

    pub fn ghidra_dir(&self) -> Result<PathBuf> {
        if let Some(dir) = &self.ghidra.install_dir {
            return Ok(dir.clone());
        }
        if let Some(dir) = std::env::var_os("GHIDRA_INSTALL_DIR") {
            return Ok(dir.into());
        }
        let mut found: Vec<PathBuf> = std::fs::read_dir("/opt")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("ghidra_"))
            .map(|e| e.path())
            .collect();
        found.sort();
        found.pop().context("Ghidra not found; set ghidra.install_dir in the config")
    }

    pub fn ghidra_python(&self) -> PathBuf {
        self.ghidra.python.clone().unwrap_or_else(|| self.data_dir().join("ghidra-venv/bin/python"))
    }

    pub fn binja_user_dir(&self) -> PathBuf {
        self.binja.user_dir.clone().unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".binaryninja"))
    }

    pub fn llm(&self, name: Option<&str>) -> Result<(String, &Llm)> {
        let name = match name.or(self.default_llm.as_deref()) {
            Some(n) => n.to_string(),
            None if self.llm.len() == 1 => self.llm.keys().next().unwrap().clone(),
            None => bail!(
                "no model configured: add an [llm.<name>] section to {} and set default_llm",
                Self::path().display()
            ),
        };
        let llm = self.llm.get(&name).with_context(|| {
            format!("no [llm.{name}] in the config; there is: {:?}", self.llm.keys().collect::<Vec<_>>())
        })?;
        Ok((name, llm))
    }
}
