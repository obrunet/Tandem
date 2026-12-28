mod actions;
mod ai;
mod api;
mod config;
mod driver;
mod engine;
mod features;
mod graph;
mod jobs;
mod llm;
mod rag;
mod server;
mod session;
mod setup;
mod store;
mod xcheck;

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rmcp::{ServiceExt, transport::stdio};
use serde_json::Value;

use crate::{config::Config, driver::Origin, session::App};

/// Binary Ninja and Ghidra together, for language models
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP server on stdin/stdout
    Serve,
    /// Install the Binary Ninja plugin and PyGhidra, and write a default config
    Setup {
        /// Also register with Claude Desktop
        #[arg(long)]
        desktop: bool,
    },
    /// Check the installation and the configured models
    Doctor,
    /// Analyze the most important functions with a configured model and save both databases
    Analyze {
        binary: PathBuf,
        #[arg(long)]
        model: Option<String>,
        /// How many functions
        #[arg(short = 'n', long)]
        functions: Option<usize>,
        #[arg(long)]
        min_confidence: Option<f64>,
    },
    /// Ask a configured model about a binary
    Ask {
        binary: PathBuf,
        question: String,
        #[arg(long)]
        model: Option<String>,
        /// Continue an earlier chat
        #[arg(long)]
        chat: Option<i64>,
        /// Answer without running scripts
        #[arg(long)]
        plain: bool,
        /// Include matching reference documents
        #[arg(long)]
        rag: bool,
    },
    /// Explain one function with a configured model
    Explain {
        binary: PathBuf,
        function: String,
        #[arg(long)]
        model: Option<String>,
        /// Also show the model: llil, mlil, hlil or disasm
        #[arg(long)]
        level: Option<String>,
        #[arg(long)]
        rag: bool,
    },
    /// Run a script, as the MCP tool `execute` does. Reads stdin when no file is given
    Exec { binary: PathBuf, script: Option<PathBuf> },
    /// Reference documents
    Rag {
        #[command(subcommand)]
        command: RagCommand,
    },
}

#[derive(Subcommand)]
enum RagCommand {
    /// Add or refresh text or Markdown files
    Add {
        files: Vec<PathBuf>,
    },
    List,
    Delete {
        name: String,
    },
    Search {
        query: String,
    },
}

fn show(value: &Value) {
    match value["text"].as_str().or(value.as_str()) {
        Some(text) => println!("{text}"),
        None => println!("{}", serde_json::to_string_pretty(value).unwrap()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load()?;
    match &cli.command {
        Command::Setup { desktop } => return setup::setup(&config, *desktop),
        Command::Doctor => return setup::doctor(&config).await,
        _ => {}
    }
    setup::install_runtime(&config)?;
    let app = App::new(config)?;
    let result = tokio::select! {
        r = run(cli.command, &app) => r,
        _ = interrupted() => Err(anyhow::anyhow!("interrupted")),
    };
    // Whatever ended the program, changes already made belong in the databases.
    for bin in app.open_binaries() {
        if let Err(e) = tokio::time::timeout(Duration::from_secs(60), app.close(&bin.id)).await {
            eprintln!("closing {}: {e}", bin.name);
        }
    }
    result
}

async fn interrupted() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        },
        Err(_) => drop(tokio::signal::ctrl_c().await),
    }
}

async fn run(command: Command, app: &Arc<App>) -> Result<()> {
    match command {
        Command::Setup { .. } | Command::Doctor => unreachable!(),
        Command::Serve => {
            server::Tandem::new(app.clone()).serve(stdio()).await?.waiting().await?;
        }
        Command::Analyze { binary, model, functions, min_confidence } => {
            app.config.llm(model.as_deref())?; // before the slow part
            let bin = app.open(&binary).await?;
            bin.warnings.iter().for_each(|w| eprintln!("warning: {w}"));
            let job = server::start_analysis(app, bin, model, functions, min_confidence)?;
            job.wait(Duration::from_secs(7 * 24 * 3600)).await;
            let done = job.describe();
            if let Some(e) = done["error"].as_str() {
                bail!("{e}");
            }
            show(&done["result"]);
        }
        Command::Ask { binary, question, model, chat, plain, rag } => {
            app.config.llm(model.as_deref())?;
            let bin = app.open(&binary).await?;
            let options = ai::Ask { chat, agentic: !plain, rag };
            let answer = ai::ask(app, &bin, model.as_deref(), &question, options).await?;
            show(&answer);
            eprintln!("(continue with --chat {})", answer["chat"]);
        }
        Command::Explain { binary, function, model, level, rag } => {
            app.config.llm(model.as_deref())?;
            let bin = app.open(&binary).await?;
            let addr = bin.resolve(app, &function.into()).await?;
            show(&ai::explain(app, &bin, model.as_deref(), addr, level.as_deref(), rag).await?);
        }
        Command::Exec { binary, script } => {
            let code = match script {
                Some(path) => std::fs::read_to_string(&path).with_context(|| path.display().to_string())?,
                None => std::io::read_to_string(std::io::stdin())?,
            };
            let bin = app.open(&binary).await?;
            bin.warnings.iter().for_each(|w| eprintln!("warning: {w}"));
            let r = driver::execute(app, &bin, &code, None, Origin::Client).await?;
            print!("{}", r["output"].as_str().unwrap_or(""));
            if let Some(e) = r["error"].as_str() {
                bail!("{e}");
            }
        }
        Command::Rag { command } => match command {
            RagCommand::Add { files } => {
                for file in files {
                    let text = std::fs::read_to_string(&file).with_context(|| file.display().to_string())?;
                    let name = file.file_name().context("not a file")?.to_string_lossy().to_string();
                    show(&app.rag.add(&name, &text).await?);
                }
            }
            RagCommand::List => show(&app.rag.list()?),
            RagCommand::Delete { name } => {
                if !app.rag.delete(&name)? {
                    bail!("no document {name:?}");
                }
            }
            RagCommand::Search { query } => show(&app.rag.search(&query, 5, "hybrid").await?),
        },
    }
    Ok(())
}
