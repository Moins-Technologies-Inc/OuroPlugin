//! Clap-free CLI library surface for `ouro module` (`list`, `enable`, `disable`, `grant`,
//! `revoke`, `status`), compiled without feature `ui` (CORE-008 Slice 4, ruling R3).
//!
//! ```
//! use ouro_config::{ConfigDirs, app_name};
//! use ouro_plugin::PathEnv;
//! use ouro_plugin::cli::{CliContext, Command, ExitCode, run};
//!
//! let tmp = tempfile::tempdir()?;
//! let ctx = CliContext::new(
//!     app_name!("ouro-doc"),
//!     ConfigDirs::under(tmp.path()),
//!     PathEnv::for_home(tmp.path().to_path_buf()),
//!     &[],
//! );
//! let mut out = Vec::new();
//! let code = run(Command::List, &ctx, &mut out)?;
//! assert_eq!(code, ExitCode::OK);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::{BTreeMap, HashSet};
use std::io::Write;

use ouro_config::{AppName, ConfigDirs, OpenOptions, Registry, Store};
use ouro_runtime::error::Trace;

use crate::caps::{
    CapabilityValidator, NET_GRANT_WARNING, PathEnv, cap_rejection_to_plugin_error,
    parse_capability,
};
use crate::config::PluginConfig;
use crate::error::PluginError;
use crate::grants::{diff_grants, persist_enabled, persist_grants, revoke_grants};
use crate::manifest::{
    API, Capability, DiscoveryReport, Manifest, ModuleId, Source, discover_manifests,
};
use crate::module::Entry;

pub use ouro_config::cli::ExitCode;

/// Subcommands of `ouro module` (CORE-008 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command<'a> {
    /// List all built-in and discovered external modules with status and aliases.
    List,
    /// Enable module `id` (or alias) in `plugin.enabled`.
    Enable {
        /// Module id or legacy alias.
        id: &'a str,
    },
    /// Disable module `id` (or alias) in `plugin.disabled`.
    Disable {
        /// Module id or legacy alias.
        id: &'a str,
    },
    /// Validate and grant `caps` to external module `id` in `plugin.grants.<id>`.
    Grant {
        /// Module id or legacy alias.
        id: &'a str,
        /// Capability tokens to grant.
        caps: &'a [&'a str],
    },
    /// Revoke `caps` (or all grants when `caps` is empty) from `plugin.grants.<id>`.
    Revoke {
        /// Module id or legacy alias.
        id: &'a str,
        /// Capability tokens to revoke (empty = revoke all).
        caps: &'a [&'a str],
    },
    /// Show detailed status, capabilities, and manifest diagnostics for `id` (or all modules).
    Status {
        /// Optional module id or alias filter.
        id: Option<&'a str>,
    },
}

/// Hermetic execution context for [`run`] and the per-command helpers.
#[derive(Clone)]
pub struct CliContext {
    app: AppName,
    dirs: ConfigDirs,
    env: PathEnv,
    builtins: &'static [Entry],
}

impl std::fmt::Debug for CliContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliContext")
            .field("app", &self.app)
            .field("dirs", &self.dirs)
            .field("builtins", &self.builtins.len())
            .finish()
    }
}

impl CliContext {
    /// Capture the process environment (`ConfigDirs::from_env`, `PathEnv::from_env`).
    #[must_use]
    pub fn from_env(builtins: &'static [Entry]) -> Self {
        Self {
            app: ouro_config::app_name!("ouro"),
            dirs: ConfigDirs::from_env(),
            env: PathEnv::from_env(),
            builtins,
        }
    }

    /// Construct a hermetic [`CliContext`] with explicit directories and [`PathEnv`].
    #[must_use]
    pub const fn new(
        app: AppName,
        dirs: ConfigDirs,
        env: PathEnv,
        builtins: &'static [Entry],
    ) -> Self {
        Self {
            app,
            dirs,
            env,
            builtins,
        }
    }
}

fn open_store(ctx: &CliContext) -> Result<Store, PluginError> {
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .map_err(|err| {
            tracing::error!(error = %err, key = "plugin", "failed to build cli config registry");
            PluginError::Config {
                key: "plugin",
                trace: Trace::capture(),
            }
        })?;
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, &registry).map_err(|err| {
        tracing::error!(error = %err, key = "plugin", "failed to open cli config store");
        PluginError::Config {
            key: "plugin",
            trace: Trace::capture(),
        }
    })?;
    Ok(store)
}

fn load_catalog(
    store: &Store,
    ctx: &CliContext,
) -> Result<(PluginConfig, BTreeMap<ModuleId, Manifest>, DiscoveryReport), PluginError> {
    let cfg = store.get::<PluginConfig>().map_err(|err| {
        tracing::error!(error = %err, key = "plugin", "failed to read PluginConfig");
        PluginError::Config {
            key: "plugin",
            trace: Trace::capture(),
        }
    })?;

    let mut catalog = BTreeMap::new();
    let mut builtin_ids = HashSet::new();
    for entry in ctx.builtins {
        builtin_ids.insert(entry.manifest.id.clone());
        catalog.insert(entry.manifest.id.clone(), entry.manifest.clone());
    }
    let report = discover_manifests(&cfg, &ctx.env, &builtin_ids);
    for m in &report.discovered {
        catalog.insert(m.id.clone(), m.clone());
    }
    Ok(((*cfg).clone(), catalog, report))
}

fn resolve_target(
    raw: &str,
    catalog: &BTreeMap<ModuleId, Manifest>,
) -> Result<ModuleId, PluginError> {
    if let Ok(id) = ModuleId::parse(raw)
        && catalog.contains_key(&id)
    {
        return Ok(id);
    }
    for (id, manifest) in catalog {
        if matches!(manifest.source, Source::Builtin)
            && manifest.aliases.iter().any(|a| a.as_ref() == raw)
        {
            return Ok(id.clone());
        }
    }
    for (id, manifest) in catalog {
        if !matches!(manifest.source, Source::Builtin)
            && manifest.aliases.iter().any(|a| a.as_ref() == raw)
        {
            return Ok(id.clone());
        }
    }
    let id = ModuleId::parse(raw)?;
    Err(PluginError::NotFound {
        module: id,
        trace: Trace::capture(),
    })
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), PluginError> {
    writeln!(out, "{line}").map_err(|err| {
        tracing::error!(error = %err, "cli output write failed");
        PluginError::Runtime {
            what: "cli write",
            trace: Trace::capture(),
        }
    })
}

/// Dispatch an `ouro module` [`Command`] and write plain-text output to `out`.
pub fn run(
    cmd: Command<'_>,
    ctx: &CliContext,
    out: &mut dyn Write,
) -> Result<ExitCode, PluginError> {
    match cmd {
        Command::List => list(ctx, out),
        Command::Enable { id } => enable(id, ctx, out),
        Command::Disable { id } => disable(id, ctx, out),
        Command::Grant { id, caps } => grant(id, caps, ctx, out),
        Command::Revoke { id, caps } => revoke(id, caps, ctx, out),
        Command::Status { id } => status(id, ctx, out),
    }
}

/// Execute `ouro module list`.
pub fn list(ctx: &CliContext, out: &mut dyn Write) -> Result<ExitCode, PluginError> {
    let store = open_store(ctx)?;
    let (cfg, catalog, report) = load_catalog(&store, ctx)?;

    for (id, manifest) in &catalog {
        let kind = match manifest.source {
            Source::Builtin => "builtin",
            Source::External { .. } => "external",
        };
        let state = module_state_label(&cfg, manifest);
        let aliases = if manifest.aliases.is_empty() {
            String::new()
        } else {
            let joined = manifest
                .aliases
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join(",");
            format!(" aliases=[{joined}]")
        };
        write_line(
            out,
            &format!(
                "{}\t{}\t{}\t{}{}",
                id.as_str(),
                kind,
                state,
                manifest.name,
                aliases
            ),
        )?;
    }
    for issue in &report.invalid {
        write_line(out, &format!("! {issue}"))?;
    }
    Ok(ExitCode::OK)
}

/// Execute `ouro module enable <id>`.
pub fn enable(id: &str, ctx: &CliContext, out: &mut dyn Write) -> Result<ExitCode, PluginError> {
    let mut store = open_store(ctx)?;
    let (cfg, catalog, _) = load_catalog(&store, ctx)?;
    let target = resolve_target(id, &catalog)?;
    let Some(manifest) = catalog.get(&target) else {
        return Err(PluginError::NotFound {
            module: target,
            trace: Trace::capture(),
        });
    };
    if !manifest.api.is_compatible_with(API) {
        return Err(PluginError::ApiMismatch {
            module: target,
            required: manifest.api,
            host: API,
            trace: Trace::capture(),
        });
    }
    persist_enabled(&mut store, &target, true)?;
    let granted = granted_caps(&cfg, &target);
    let diff = diff_grants(&granted, &manifest.capabilities);
    if matches!(manifest.source, Source::External { .. }) && diff.needs_prompt() {
        let pending = diff
            .added
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        write_line(
            out,
            &format!("enabled {target} (pending grants: {pending})"),
        )?;
    } else {
        write_line(out, &format!("enabled {target}"))?;
    }
    Ok(ExitCode::OK)
}

/// Execute `ouro module disable <id>`.
pub fn disable(id: &str, ctx: &CliContext, out: &mut dyn Write) -> Result<ExitCode, PluginError> {
    let mut store = open_store(ctx)?;
    let (_, catalog, _) = load_catalog(&store, ctx)?;
    let target = resolve_target(id, &catalog)?;
    persist_enabled(&mut store, &target, false)?;
    write_line(out, &format!("disabled {target}"))?;
    Ok(ExitCode::OK)
}

/// Execute `ouro module grant <id> <caps...>`.
pub fn grant(
    id: &str,
    caps: &[&str],
    ctx: &CliContext,
    out: &mut dyn Write,
) -> Result<ExitCode, PluginError> {
    let mut store = open_store(ctx)?;
    let (cfg, catalog, _) = load_catalog(&store, ctx)?;
    let target = resolve_target(id, &catalog)?;
    let validator = CapabilityValidator::new(&cfg, ctx.env.clone());

    let mut merged = granted_caps(&cfg, &target);
    let mut saw_net = false;
    for raw in caps {
        let parsed = parse_capability(raw)
            .map_err(|err| cap_rejection_to_plugin_error(target.clone(), &err))?;
        validator
            .validate_capability(&target, &parsed)
            .map_err(|err| cap_rejection_to_plugin_error(target.clone(), &err))?;
        if parsed == Capability::Net {
            saw_net = true;
        }
        if !merged.contains(&parsed) {
            merged.push(parsed);
        }
    }

    if saw_net {
        write_line(out, &format!("warning: {NET_GRANT_WARNING}"))?;
    }
    persist_grants(&mut store, &target, &merged)?;
    write_line(
        out,
        &format!("granted {} capability(ies) to {target}", merged.len()),
    )?;
    Ok(ExitCode::OK)
}

/// Execute `ouro module revoke <id> [caps...]`.
pub fn revoke(
    id: &str,
    caps: &[&str],
    ctx: &CliContext,
    out: &mut dyn Write,
) -> Result<ExitCode, PluginError> {
    let mut store = open_store(ctx)?;
    let (_, catalog, _) = load_catalog(&store, ctx)?;
    let target = resolve_target(id, &catalog)?;

    if caps.is_empty() {
        revoke_grants(&mut store, &target, None)?;
        write_line(out, &format!("revoked all grants for {target}"))?;
        return Ok(ExitCode::OK);
    }

    let mut parsed = Vec::with_capacity(caps.len());
    for raw in caps {
        let cap = parse_capability(raw)
            .map_err(|err| cap_rejection_to_plugin_error(target.clone(), &err))?;
        parsed.push(cap);
    }
    revoke_grants(&mut store, &target, Some(&parsed))?;
    write_line(
        out,
        &format!("revoked {} capability(ies) from {target}", parsed.len()),
    )?;
    Ok(ExitCode::OK)
}

/// Execute `ouro module status [id]`.
pub fn status(
    id: Option<&str>,
    ctx: &CliContext,
    out: &mut dyn Write,
) -> Result<ExitCode, PluginError> {
    let store = open_store(ctx)?;
    let (cfg, catalog, report) = load_catalog(&store, ctx)?;

    let targets: Vec<ModuleId> = match id {
        Some(raw) => vec![resolve_target(raw, &catalog)?],
        None => catalog.keys().cloned().collect(),
    };

    for tid in targets {
        let Some(manifest) = catalog.get(&tid) else {
            continue;
        };
        let state = module_state_label(&cfg, manifest);
        let granted = granted_caps(&cfg, &tid);
        let diff = diff_grants(&granted, &manifest.capabilities);
        let granted_str = granted
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let pending_str = diff
            .added
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        write_line(
            out,
            &format!(
                "{} api={} state={} granted=[{}] pending=[{}]",
                tid.as_str(),
                manifest.api,
                state,
                granted_str,
                pending_str
            ),
        )?;
    }

    if id.is_none() {
        for issue in &report.invalid {
            write_line(out, &format!("invalid: {issue}"))?;
        }
    }
    Ok(ExitCode::OK)
}

fn granted_caps(cfg: &PluginConfig, id: &ModuleId) -> Vec<Capability> {
    cfg.grants()
        .get(id.as_str())
        .into_iter()
        .flatten()
        .filter_map(|s| parse_capability(s).ok())
        .collect()
}

fn module_state_label(cfg: &PluginConfig, manifest: &Manifest) -> &'static str {
    if !manifest.api.is_compatible_with(API) {
        return "disabled(api-mismatch)";
    }
    let id = manifest.id.as_str();
    let in_disabled = cfg.disabled().iter().any(|s| s == id);
    let in_enabled = cfg.enabled().iter().any(|s| s == id);
    if in_disabled || !in_enabled {
        return "disabled";
    }
    if matches!(manifest.source, Source::External { .. }) {
        let granted = granted_caps(cfg, &manifest.id);
        if diff_grants(&granted, &manifest.capabilities).needs_prompt() {
            return "disabled(missing-grants)";
        }
    }
    "enabled"
}
