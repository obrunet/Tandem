//! Open binaries. Opening one starts both engines, aligns their addresses and indexes the result.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    engine::{Engine, Kind},
    graph,
    jobs::Jobs,
    rag::Rag,
    store::Store,
};

pub struct App {
    pub config: Arc<Config>,
    pub binja: Engine,
    pub ghidra: Engine,
    pub rag: Rag,
    pub jobs: Jobs,
    binaries: RwLock<HashMap<String, Arc<Binary>>>,
    current: Mutex<Option<String>>,
    opening: tokio::sync::Mutex<()>,
}

pub struct Binary {
    pub id: String,
    pub name: String,
    /// Databases, index and workspace of this binary.
    pub dir: PathBuf,
    pub store: Store,
    pub info: Value,
    /// Why an engine is missing, when one is.
    pub warnings: Vec<String>,
    handles: HashMap<Kind, String>,
    /// Batches of changes are applied one at a time, so that their before/after snapshots hold.
    pub changing: tokio::sync::Mutex<()>,
}

/// Decompilers print addresses as 0x401000; everything Tandem returns does too.
pub fn hex(addr: u64) -> String {
    format!("{addr:#x}")
}

pub fn parse_addr(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => s.parse().ok(),
            }
        }
        _ => None,
    }
}

impl Binary {
    pub fn has(&self, kind: Kind) -> bool {
        self.handles.contains_key(&kind)
    }

    pub fn engines(&self) -> Vec<Kind> {
        Kind::ALL.into_iter().filter(|k| self.has(*k)).collect()
    }

    pub fn workspace(&self) -> PathBuf {
        self.dir.join("workspace")
    }

    pub fn databases(&self) -> Value {
        json!({
            "binja": self.has(Kind::Binja).then(|| self.info["binja"]["database"].clone()),
            "ghidra": self.has(Kind::Ghidra).then(|| self.info["ghidra"]["database"].clone()),
        })
    }

    /// A function by address, name in the index, or name in either engine.
    pub async fn resolve(&self, app: &App, f: &Value) -> Result<u64> {
        if let Some(addr) = parse_addr(f) {
            return Ok(addr);
        }
        let name = f.as_str().context("a function is an address or a name")?;
        if let Some(func) = self.store.funcs()?.into_iter().find(|x| x.name == name) {
            return Ok(func.addr);
        }
        for kind in self.engines() {
            if let Ok(found) = app.call(self, kind, "function", json!({"f": name})).await {
                return parse_addr(&found["addr"]).context("bad address");
            }
        }
        bail!("no function {name:?} in either engine")
    }
}

impl App {
    pub fn new(config: Config) -> Result<Arc<Self>> {
        let config = Arc::new(config);
        std::fs::create_dir_all(config.data_dir())?;
        Ok(Arc::new(Self {
            binja: Engine::new(Kind::Binja, config.clone()),
            ghidra: Engine::new(Kind::Ghidra, config.clone()),
            rag: Rag::open(&config)?,
            jobs: Jobs::default(),
            binaries: Default::default(),
            current: Default::default(),
            opening: Default::default(),
            config,
        }))
    }

    pub fn engine(&self, kind: Kind) -> &Engine {
        match kind {
            Kind::Binja => &self.binja,
            Kind::Ghidra => &self.ghidra,
        }
    }

    pub async fn call(&self, bin: &Binary, kind: Kind, method: &str, args: Value) -> Result<Value> {
        let handle = bin.handles.get(&kind).with_context(|| {
            format!("{} is not available for this binary: {}", kind.name(), bin.warnings.join("; "))
        })?;
        self.engine(kind).call(handle, method, args).await
    }

    pub async fn exec(&self, bin: &Binary, kind: Kind, code: &str, seconds: u64) -> Result<Value> {
        let handle = bin.handles.get(&kind).with_context(|| format!("{} is not available", kind.name()))?;
        self.engine(kind).exec(handle, code, seconds).await
    }

    /// The same call on every available engine, at the same time.
    pub async fn call_all(&self, bin: &Binary, method: &str, args: Value) -> BTreeMap<&'static str, Result<Value>> {
        let one = |kind: Kind| {
            let args = args.clone();
            async move {
                match bin.has(kind) {
                    true => Some((kind.name(), self.call(bin, kind, method, args).await)),
                    false => None,
                }
            }
        };
        let (b, g) = tokio::join!(one(Kind::Binja), one(Kind::Ghidra));
        [b, g].into_iter().flatten().collect()
    }

    pub fn binary(&self, id: Option<&str>) -> Result<Arc<Binary>> {
        let current = self.current.lock().unwrap().clone();
        let id = id.map(str::to_owned).or(current).context("no binary is open; open one first")?;
        let open = self.binaries.read().unwrap();
        open.get(&id).cloned().with_context(|| format!("no open binary {id:?}"))
    }

    pub fn open_binaries(&self) -> Vec<Arc<Binary>> {
        self.binaries.read().unwrap().values().cloned().collect()
    }

    pub async fn open(&self, path: &Path) -> Result<Arc<Binary>> {
        let _one_at_a_time = self.opening.lock().await;
        let path = path.canonicalize().with_context(|| format!("{}", path.display()))?;
        if !path.is_file() {
            bail!("{} is not a file", path.display());
        }
        let file_name = path.file_name().unwrap().to_string_lossy().to_string();
        if path.extension().is_some_and(|e| e == "bndb") {
            return self.open_bndb(&path, &file_name).await;
        }
        let sha = format!("{:x}", Sha256::digest(std::fs::read(&path)?));
        let id = sha[..12].to_string();
        let dir = self.project_dir(&file_name, &id)?;
        // A copy, so that the databases can be opened again after the file moved.
        let original = dir.join("original");
        if !original.exists() {
            std::fs::copy(&path, &original)?;
        }
        self.close(&id).await?;
        let name = project_name(&file_name);
        let bndb = dir.join(format!("{name}.bndb"));
        let source = if bndb.exists() { bndb.clone() } else { path.clone() };
        let (binja, ghidra) = tokio::join!(self.start_binja(&source), self.start_ghidra(&path, &dir, &name));
        self.finish(id, name, dir, Some(bndb), binja, ghidra).await
    }

    /// The user's own database: changes are saved into it, and Ghidra gets the bytes it contains.
    async fn open_bndb(&self, path: &Path, file_name: &str) -> Result<Arc<Binary>> {
        let (handle, info) = self.start_binja(path).await?;
        let id = info["sha256"].as_str().context("no hash")?[..12].to_string();
        let dir = self.project_dir(file_name, &id)?;
        self.close(&id).await?;
        let original = dir.join("original");
        self.binja.call(&handle, "write_raw", json!({"path": original})).await?;
        let name = project_name(file_name);
        let ghidra = self.start_ghidra(&original, &dir, &name).await;
        self.finish(id, name, dir, None, Ok((handle, info)), ghidra).await
    }

    fn project_dir(&self, file_name: &str, id: &str) -> Result<PathBuf> {
        let projects = self.config.data_dir().join("projects");
        // The same bytes under another name are the same project.
        if let Ok(entries) = std::fs::read_dir(&projects) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().ends_with(&format!("-{id}")) {
                    std::fs::create_dir_all(entry.path().join("workspace"))?;
                    return Ok(entry.path());
                }
            }
        }
        let dir = projects.join(format!("{}-{id}", project_name(file_name)));
        std::fs::create_dir_all(dir.join("workspace"))?;
        Ok(dir)
    }

    async fn start_binja(&self, source: &Path) -> Result<(String, Value)> {
        if !self.binja.enabled() {
            bail!("binja is disabled in the config");
        }
        let handle = self.binja.open(&source.to_string_lossy(), "", "").await?;
        let info = self.binja.call(&handle, "info", json!({})).await?;
        Ok((handle, info))
    }

    async fn start_ghidra(&self, source: &Path, dir: &Path, name: &str) -> Result<(String, Value)> {
        if !self.ghidra.enabled() {
            bail!("ghidra is disabled in the config");
        }
        // The project keeps the name it was created with, whatever the file is called today.
        let project = dir.join("ghidra");
        let existing = std::fs::read_dir(&project).into_iter().flatten().flatten().find_map(|e| {
            let p = e.path();
            (p.extension()? == "gpr").then(|| p.file_stem().unwrap().to_string_lossy().to_string())
        });
        let name = existing.unwrap_or_else(|| name.to_string());
        let handle = self.ghidra.open(&source.to_string_lossy(), &project.to_string_lossy(), &name).await?;
        let info = self.ghidra.call(&handle, "info", json!({})).await?;
        Ok((handle, info))
    }

    async fn finish(
        &self,
        id: String,
        name: String,
        dir: PathBuf,
        bndb: Option<PathBuf>,
        binja: Result<(String, Value)>,
        ghidra: Result<(String, Value)>,
    ) -> Result<Arc<Binary>> {
        let mut warnings = vec![];
        let mut handles = HashMap::new();
        let mut info = json!({});
        if let (Err(b), Err(g)) = (&binja, &ghidra) {
            bail!("neither engine could open it.\n{b:#}\n{g:#}");
        }
        let binja_info = binja.as_ref().ok().map(|(_, i)| i.clone());
        match binja {
            Ok((handle, i)) => {
                info["binja"] = i;
                handles.insert(Kind::Binja, handle);
            }
            Err(e) => warnings.push(format!("Binary Ninja unavailable: {e:#}")),
        }
        match ghidra {
            Ok((handle, i)) => {
                let delta = alignment(binja_info.as_ref(), &i);
                if delta != 0 {
                    self.ghidra.call(&handle, "rebase", json!({"delta": delta})).await?;
                }
                self.ghidra.call(&handle, "analyze", json!({})).await?;
                info["ghidra"] = self.ghidra.call(&handle, "info", json!({})).await?;
                handles.insert(Kind::Ghidra, handle);
            }
            Err(e) => warnings.push(format!("Ghidra unavailable: {e:#}")),
        }
        let store = Store::open(&dir.join("tandem.db"))?;
        let bin = Arc::new(Binary {
            id: id.clone(),
            name,
            dir,
            store,
            info,
            warnings,
            handles,
            changing: Default::default(),
        });
        graph::index(self, &bin).await?;
        // Creating the databases now means that a crash later loses edits, not the analysis.
        self.save_engines(&bin, bndb.as_deref()).await?;
        let mut bin = Arc::try_unwrap(bin).map_err(|_| anyhow!("binary is in use"))?;
        for kind in bin.engines() {
            bin.info[kind.name()] = self.engine(kind).call(&bin.handles[&kind], "info", json!({})).await?;
        }
        let bin = Arc::new(bin);
        self.binaries.write().unwrap().insert(id.clone(), bin.clone());
        *self.current.lock().unwrap() = Some(id);
        Ok(bin)
    }

    pub async fn close(&self, id: &str) -> Result<()> {
        let Some(bin) = self.binaries.write().unwrap().remove(id) else { return Ok(()) };
        // Fails when the engine died, and then there is nothing left to save or close.
        let _ = self.save(&bin).await;
        for (kind, handle) in &bin.handles {
            let _ = self.engine(*kind).close(handle).await;
        }
        let mut current = self.current.lock().unwrap();
        if current.as_deref() == Some(id) {
            *current = None;
        }
        Ok(())
    }

    async fn save_engines(&self, bin: &Binary, bndb: Option<&Path>) -> Result<Value> {
        let mut saved = json!({});
        let mut failed = vec![];
        for (engine, result) in self.call_all(bin, "save", json!({"path": bndb})).await {
            match result {
                Ok(v) => saved[engine] = v["path"].clone(),
                Err(e) => failed.push(e.to_string()),
            }
        }
        if !failed.is_empty() {
            bail!("saving failed: {} (saved: {saved})", failed.join("; "));
        }
        Ok(saved)
    }

    /// Saves both databases and returns their paths.
    pub async fn save(&self, bin: &Binary) -> Result<Value> {
        self.save_engines(bin, None).await
    }
}

fn project_name(file_name: &str) -> String {
    let stem = file_name.strip_suffix(".bndb").unwrap_or(file_name);
    let clean: String =
        stem.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    let clean = clean.trim_start_matches('.');
    if clean.is_empty() { "binary".into() } else { clean.into() }
}

/// How far to move Ghidra's image so that both engines use the same addresses.
fn alignment(binja: Option<&Value>, ghidra: &Value) -> i64 {
    let sections = |info: &Value| -> HashMap<String, u64> {
        let rows = info["sections"].as_array().cloned().unwrap_or_default();
        rows.iter().filter_map(|s| Some((s[0].as_str()?.to_string(), parse_addr(&s[1])?))).collect()
    };
    let gh = sections(ghidra);
    let Some(binja) = binja else {
        // Match what Binary Ninja would pick for a position-independent ELF, so that addresses
        // stay the same if it becomes available later.
        let pie = ghidra["base"] == "0x100000" && gh.contains_key(".dynamic");
        return if pie { 0x300000 } else { 0 };
    };
    let mut votes: BTreeMap<i64, usize> = BTreeMap::new();
    for (name, start) in sections(binja) {
        if let Some(other) = gh.get(&name) {
            *votes.entry(start.wrapping_sub(*other) as i64).or_default() += 1;
        }
    }
    votes.into_iter().max_by_key(|(_, n)| *n).map(|(delta, _)| delta).unwrap_or_else(|| {
        let base = |i: &Value| parse_addr(&i["base"]).unwrap_or(0);
        base(binja).wrapping_sub(base(ghidra)) as i64
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_follows_the_shared_sections() {
        let b = json!({"base": "0x400000", "sections": [[".text", "0x4010e0", 1], [".data", "0x404050", 1], [".x", "0x1", 1]]});
        let g = json!({"base": "0x100000", "sections": [[".text", "0x1010e0", 1], [".data", "0x104050", 1], [".x", "0x9", 1]]});
        assert_eq!(alignment(Some(&b), &g), 0x300000);
        assert_eq!(alignment(Some(&b), &b), 0);
        let raw = json!({"base": "0x0", "sections": [["ram", "0x0", 1]]});
        assert_eq!(alignment(Some(&b), &raw), 0x400000);
    }

    #[test]
    fn names_are_safe_for_projects() {
        assert_eq!(project_name("crack me (1).exe"), "crack_me__1_.exe");
        assert_eq!(project_name("x.bndb"), "x");
        assert_eq!(project_name(".."), "binary");
    }

    #[test]
    fn addresses() {
        assert_eq!(parse_addr(&json!("0x10")), Some(16));
        assert_eq!(parse_addr(&json!(16)), Some(16));
        assert_eq!(parse_addr(&json!("main")), None);
    }
}
