//! Spanned external `module.toml` parsing and validation via `ouro_config::toml` (CORE-008 R5).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ouro_config::toml::{TomlFileError, from_document, line_col};
use serde::Deserialize;
use toml_edit::{Document, Item, TableLike};

use super::{
    ApiVersion, Capability, LimitsSpec, Manifest, ModuleId, Placement, SandboxSpec, SettingSchema,
    SettingType, SettingValue, Source, Transport,
};
use crate::caps::{CapabilityValidator, PathEnv, parse_capability};
use crate::config::PluginConfig;

/// Maximum `module.toml` file size in bytes (256 KiB).
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// Supported external `module.toml` schema version.
const SUPPORTED_SCHEMA: u32 = 1;

/// Category of an external manifest parse or validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestIssueKind {
    /// I/O or file-type error reading `module.toml`.
    Io,
    /// TOML syntax or UTF-8 decode error.
    Syntax,
    /// Deserialisation type or missing-field error.
    Decode,
    /// Unsupported `schema` version.
    UnsupportedSchema,
    /// Invalid field value (`id`, `api`, `placements`, `limits`, `settings`, etc.).
    InvalidField,
    /// Non-grantable or invalid capability.
    CapabilityRefused,
    /// Untrusted `session-bus` transport.
    UntrustedSessionBus,
    /// Executable failed tamper check.
    UntrustedExec,
}

/// Spanned diagnostic for a refused external `module.toml` (never rewrites the file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestIssue {
    /// Path to the refused `module.toml`.
    pub path: PathBuf,
    /// 1-based line number, when available.
    pub line: Option<u32>,
    /// 1-based column number, when available.
    pub col: Option<u32>,
    /// Failing field path (e.g. `"schema"`, `"run.exec"`), when known.
    pub field: Option<String>,
    /// Failure category.
    pub kind: ManifestIssueKind,
    /// Human-readable summary (never contains secrets).
    pub message: String,
}

impl fmt::Display for ManifestIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid manifest: ")?;
        if let Some(field) = &self.field {
            write!(f, "{field} ")?;
        }
        write!(f, "({}", self.path.display())?;
        if let (Some(line), Some(col)) = (self.line, self.col) {
            write!(f, ":{line}:{col}")?;
        }
        write!(f, "): {}", self.message)
    }
}

impl std::error::Error for ManifestIssue {}

/// Non-fatal warning recorded while parsing an external `module.toml` (e.g. unknown keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestWarning {
    /// Path to the manifest file.
    pub path: PathBuf,
    /// 1-based line number, when available.
    pub line: Option<u32>,
    /// 1-based column number, when available.
    pub col: Option<u32>,
    /// Unknown or advisory field path.
    pub field: String,
    /// Human-readable warning text.
    pub message: String,
}

/// Result of successfully parsing and validating an external `module.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedManifest {
    /// Path to the parsed `module.toml`.
    pub path: PathBuf,
    /// Validated [`Manifest`].
    pub manifest: Manifest,
    /// Non-fatal warnings (such as unknown keys).
    pub warnings: Vec<ManifestWarning>,
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    schema: u32,
    id: String,
    name: String,
    version: String,
    api: String,
    icon: String,
    #[serde(default)]
    placements: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    capabilities: Vec<String>,
    run: RawRun,
    #[serde(default)]
    sandbox: RawSandbox,
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    settings: BTreeMap<String, RawSetting>,
}

#[derive(Debug, Deserialize)]
struct RawRun {
    #[serde(default = "default_transport")]
    transport: String,
    exec: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    bus_name: Option<String>,
}

fn default_transport() -> String {
    "spawn".to_owned()
}

#[derive(Debug, Default, Deserialize)]
struct RawSandbox {
    enabled: Option<bool>,
    #[serde(default)]
    ro: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawLimits {
    memory_mb: Option<u32>,
    tasks: Option<u32>,
    nice: Option<i8>,
}

#[derive(Debug, Deserialize)]
struct RawSetting {
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    doc: String,
}

fn locate_field(doc: &Document<String>, segments: &[&str]) -> (Option<u32>, Option<u32>) {
    let mut table: &dyn TableLike = doc.as_table();
    let mut span = None;
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if let Some((key, item)) = table.get_key_value(seg) {
            if is_last {
                span = item.span().or_else(|| key.span());
                break;
            }
            match item {
                Item::Table(sub) => table = sub,
                Item::Value(toml_edit::Value::InlineTable(sub)) => table = sub,
                _ => {
                    span = item.span().or_else(|| key.span());
                    break;
                }
            }
        } else {
            break;
        }
    }
    span.map_or((None, None), |s| {
        let (l, c) = line_col(doc.raw(), s.start);
        (Some(l), Some(c))
    })
}

fn issue_at(
    path: &Path,
    doc: &Document<String>,
    segments: &[&str],
    kind: ManifestIssueKind,
    message: impl Into<String>,
) -> ManifestIssue {
    let (line, col) = locate_field(doc, segments);
    let field = if segments.is_empty() {
        None
    } else {
        Some(segments.join("."))
    };
    ManifestIssue {
        path: path.to_path_buf(),
        line,
        col,
        field,
        kind,
        message: message.into(),
    }
}

fn collect_unknown_keys(path: &Path, doc: &Document<String>, warnings: &mut Vec<ManifestWarning>) {
    const TOP_KNOWN: &[&str] = &[
        "schema",
        "id",
        "name",
        "version",
        "api",
        "icon",
        "placements",
        "aliases",
        "capabilities",
        "run",
        "sandbox",
        "limits",
        "settings",
    ];
    const RUN_KNOWN: &[&str] = &["transport", "exec", "args", "bus_name"];
    const SANDBOX_KNOWN: &[&str] = &["enabled", "ro"];
    const LIMITS_KNOWN: &[&str] = &["memory_mb", "tasks", "nice"];
    const SETTING_KNOWN: &[&str] = &["type", "default", "min", "max", "doc"];

    let check_table = |tbl: &dyn TableLike,
                       prefix: &str,
                       known: &[&str],
                       out: &mut Vec<ManifestWarning>| {
        for (k, _) in tbl.iter() {
            if !known.contains(&k) {
                let field = if prefix.is_empty() {
                    k.to_owned()
                } else {
                    format!("{prefix}.{k}")
                };
                let (line, col) = tbl.get_key_value(k).and_then(|(key, _)| key.span()).map_or(
                    (None, None),
                    |s| {
                        let (l, c) = line_col(doc.raw(), s.start);
                        (Some(l), Some(c))
                    },
                );
                tracing::warn!(path = %path.display(), field = %field, "unknown key in module.toml");
                out.push(ManifestWarning {
                    path: path.to_path_buf(),
                    line,
                    col,
                    field,
                    message: "unknown key ignored".to_owned(),
                });
            }
        }
    };

    check_table(doc.as_table(), "", TOP_KNOWN, warnings);
    if let Some(tbl) = doc.get("run").and_then(Item::as_table_like) {
        check_table(tbl, "run", RUN_KNOWN, warnings);
    }
    if let Some(tbl) = doc.get("sandbox").and_then(Item::as_table_like) {
        check_table(tbl, "sandbox", SANDBOX_KNOWN, warnings);
    }
    if let Some(tbl) = doc.get("limits").and_then(Item::as_table_like) {
        check_table(tbl, "limits", LIMITS_KNOWN, warnings);
    }
    if let Some(settings_tbl) = doc.get("settings").and_then(Item::as_table_like) {
        for (key, item) in settings_tbl.iter() {
            if let Some(sub) = item.as_table_like() {
                let prefix = format!("settings.{key}");
                check_table(sub, &prefix, SETTING_KNOWN, warnings);
            }
        }
    }
}

fn parse_api_version(raw: &str) -> Option<ApiVersion> {
    let (maj, min) = raw.split_once('.')?;
    if maj.is_empty() || min.is_empty() || min.contains('.') {
        return None;
    }
    Some(ApiVersion {
        major: maj.parse().ok()?,
        minor: min.parse().ok()?,
    })
}

fn parse_placement(raw: &str) -> Option<Placement> {
    match raw {
        "quick-tile" => Some(Placement::QuickTile),
        "page" => Some(Placement::Page),
        "bar-item" => Some(Placement::BarItem),
        _ => None,
    }
}

fn parse_setting_value_item(item: &Item, expected: SettingType) -> Option<SettingValue> {
    match expected {
        SettingType::Bool => item.as_bool().map(SettingValue::Bool),
        SettingType::Int => item.as_integer().map(SettingValue::Int),
        SettingType::Float => item.as_float().and_then(SettingValue::float),
        SettingType::Str => item.as_str().map(|s| SettingValue::Str(s.to_owned())),
    }
}

fn is_valid_bus_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || !name.contains('.') {
        return false;
    }
    name.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

/// Reason an external module executable failed the tamper check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecRejection {
    /// Executable path is not absolute.
    NotAbsolute,
    /// Executable could not be inspected (`symlink_metadata` failed).
    Unreadable,
    /// Executable is a symlink or not a regular file.
    NotRegularFile,
    /// Executable lacks execute permission bits (`mode & 0o111 == 0`).
    NotExecutable,
    /// Executable is world-writable (`mode & 0o002 != 0`).
    WorldWritable,
    /// Executable is owned by another non-root user.
    UntrustedOwner,
}

impl fmt::Display for ExecRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => f.write_str("module executable path must be absolute"),
            Self::Unreadable
            | Self::NotRegularFile
            | Self::NotExecutable
            | Self::WorldWritable
            | Self::UntrustedOwner => f.write_str("module executable is not trusted"),
        }
    }
}

impl std::error::Error for ExecRejection {}

/// Validate an external module executable path against tampering:
/// must be absolute, an existing regular file (not a symlink), executable, not world-writable,
/// and owned by `root` (uid 0) or `expected_euid`.
///
/// ```
/// use std::path::Path;
/// use ouro_plugin::{ExecRejection, validate_exec_path};
///
/// assert_eq!(
///     validate_exec_path(Path::new("relative/bin"), 1000),
///     Err(ExecRejection::NotAbsolute)
/// );
/// ```
pub fn validate_exec_path(exec: &Path, expected_euid: u32) -> Result<(), ExecRejection> {
    if !exec.is_absolute() {
        return Err(ExecRejection::NotAbsolute);
    }
    let meta = std::fs::symlink_metadata(exec).map_err(|err| {
        tracing::debug!(path = %exec.display(), error = %err, "exec stat failed");
        ExecRejection::Unreadable
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ExecRejection::NotRegularFile);
    }
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 {
        return Err(ExecRejection::NotExecutable);
    }
    if mode & 0o002 != 0 {
        return Err(ExecRejection::WorldWritable);
    }
    let uid = meta.uid();
    if uid != 0 && uid != expected_euid {
        return Err(ExecRejection::UntrustedOwner);
    }
    Ok(())
}

/// Parse and validate an external `module.toml` file using `ouro_config::toml::{parse_file,
/// from_document}` so every failure carries `path:line:col` and field context.
///
/// Never rewrites or mutates the manifest file on error.
pub fn parse_manifest_file(
    path: &Path,
    cfg: &PluginConfig,
    env: &PathEnv,
) -> Result<ParsedManifest, ManifestIssue> {
    let mut buf = Vec::new();
    let doc =
        ouro_config::toml::parse_file(path, MAX_MANIFEST_BYTES, &mut buf).map_err(
            |err| match err {
                TomlFileError::Parse {
                    path,
                    line,
                    col,
                    kind,
                    ..
                } => ManifestIssue {
                    path,
                    line,
                    col,
                    field: None,
                    kind: ManifestIssueKind::Syntax,
                    message: kind.to_string(),
                },
                other => ManifestIssue {
                    path: path.to_path_buf(),
                    line: None,
                    col: None,
                    field: None,
                    kind: ManifestIssueKind::Io,
                    message: other.to_string(),
                },
            },
        )?;

    let mut warnings = Vec::new();
    collect_unknown_keys(path, &doc, &mut warnings);

    let raw: RawManifest = from_document(doc.clone()).map_err(|loc| ManifestIssue {
        path: path.to_path_buf(),
        line: loc.line,
        col: loc.col,
        field: loc.key.map(|k| k.to_string()),
        kind: ManifestIssueKind::Decode,
        message: loc.kind.to_string(),
    })?;

    if raw.schema != SUPPORTED_SCHEMA {
        return Err(issue_at(
            path,
            &doc,
            &["schema"],
            ManifestIssueKind::UnsupportedSchema,
            format!("unsupported schema version {} (expected 1)", raw.schema),
        ));
    }

    let id = ModuleId::parse(raw.id).map_err(|err| {
        issue_at(
            path,
            &doc,
            &["id"],
            ManifestIssueKind::InvalidField,
            err.to_string(),
        )
    })?;

    if raw.name.trim().is_empty() {
        return Err(issue_at(
            path,
            &doc,
            &["name"],
            ManifestIssueKind::InvalidField,
            "name must not be empty",
        ));
    }

    let api = parse_api_version(&raw.api).ok_or_else(|| {
        issue_at(
            path,
            &doc,
            &["api"],
            ManifestIssueKind::InvalidField,
            "api must be formatted as <major>.<minor>",
        )
    })?;

    let mut placements = Vec::with_capacity(raw.placements.len());
    for p in &raw.placements {
        let Some(parsed) = parse_placement(p) else {
            return Err(issue_at(
                path,
                &doc,
                &["placements"],
                ManifestIssueKind::InvalidField,
                format!("unknown placement `{p}`"),
            ));
        };
        if !placements.contains(&parsed) {
            placements.push(parsed);
        }
    }

    let mut aliases = Vec::with_capacity(raw.aliases.len());
    for alias in raw.aliases {
        if alias.trim().is_empty() {
            return Err(issue_at(
                path,
                &doc,
                &["aliases"],
                ManifestIssueKind::InvalidField,
                "alias must not be empty",
            ));
        }
        aliases.push(Cow::Owned(alias));
    }

    let validator = CapabilityValidator::new(cfg, env.clone());
    let mut capabilities = Vec::with_capacity(raw.capabilities.len() + raw.sandbox.ro.len());
    for raw_cap in &raw.capabilities {
        let cap = parse_capability(raw_cap).map_err(|err| {
            issue_at(
                path,
                &doc,
                &["capabilities"],
                ManifestIssueKind::CapabilityRefused,
                err.to_string(),
            )
        })?;
        validator.validate_capability(&id, &cap).map_err(|err| {
            issue_at(
                path,
                &doc,
                &["capabilities"],
                ManifestIssueKind::CapabilityRefused,
                err.to_string(),
            )
        })?;
        if !capabilities.contains(&cap) {
            capabilities.push(cap);
        }
    }

    let mut ro_entries = Vec::with_capacity(raw.sandbox.ro.len());
    for ro_path in raw.sandbox.ro {
        validator
            .validate_fs_ro(&id, &ro_path, false)
            .map_err(|err| {
                issue_at(
                    path,
                    &doc,
                    &["sandbox", "ro"],
                    ManifestIssueKind::CapabilityRefused,
                    err.to_string(),
                )
            })?;
        let cap = Capability::FsRo(Cow::Owned(ro_path.clone()));
        if !capabilities.contains(&cap) {
            capabilities.push(cap);
        }
        ro_entries.push(Cow::Owned(ro_path));
    }

    let is_trusted = cfg.trusted().iter().any(|t| t == id.as_str());
    let transport = match raw.run.transport.as_str() {
        "spawn" => Transport::Spawn,
        "session-bus" => {
            if !is_trusted {
                tracing::warn!(module = %id, "refused untrusted session-bus transport");
                return Err(issue_at(
                    path,
                    &doc,
                    &["run", "transport"],
                    ManifestIssueKind::UntrustedSessionBus,
                    "module must be trusted to use the session bus",
                ));
            }
            Transport::SessionBus
        }
        other => {
            return Err(issue_at(
                path,
                &doc,
                &["run", "transport"],
                ManifestIssueKind::InvalidField,
                format!("unknown transport `{other}`"),
            ));
        }
    };

    let (exec, bus_name) = match transport {
        Transport::Spawn => {
            let Some(exec_str) = raw.run.exec else {
                return Err(issue_at(
                    path,
                    &doc,
                    &["run", "exec"],
                    ManifestIssueKind::InvalidField,
                    "spawn transport requires run.exec",
                ));
            };
            let exec_path = PathBuf::from(&exec_str);
            if let Err(rej) = validate_exec_path(&exec_path, env.euid) {
                tracing::warn!(module = %id, path = %exec_path.display(), reason = ?rej, "insecure exec");
                return Err(issue_at(
                    path,
                    &doc,
                    &["run", "exec"],
                    ManifestIssueKind::UntrustedExec,
                    rej.to_string(),
                ));
            }
            (exec_path, None)
        }
        Transport::SessionBus => {
            let Some(bus) = raw.run.bus_name.filter(|b| is_valid_bus_name(b)) else {
                return Err(issue_at(
                    path,
                    &doc,
                    &["run", "bus_name"],
                    ManifestIssueKind::InvalidField,
                    "session-bus transport requires a valid D-Bus bus_name",
                ));
            };
            (PathBuf::new(), Some(bus))
        }
    };

    let max_mem = cfg.default_memory_mb().saturating_mul(4);
    let max_tasks = cfg.default_tasks().saturating_mul(4);
    let limits = LimitsSpec {
        memory_mb: raw.limits.memory_mb.map(|m| m.clamp(1, max_mem)),
        tasks: raw.limits.tasks.map(|t| t.clamp(1, max_tasks)),
        nice: raw.limits.nice.map(|n| n.clamp(-20, 19)),
    };

    let mut settings = Vec::with_capacity(raw.settings.len());
    let settings_tbl = doc.get("settings").and_then(Item::as_table_like);
    for (key, raw_s) in raw.settings {
        let ty = match raw_s.ty.as_str() {
            "bool" => SettingType::Bool,
            "int" => SettingType::Int,
            "float" => SettingType::Float,
            "str" => SettingType::Str,
            other => {
                return Err(issue_at(
                    path,
                    &doc,
                    &["settings", &key, "type"],
                    ManifestIssueKind::InvalidField,
                    format!("unknown setting type `{other}`"),
                ));
            }
        };
        let sub_tbl = settings_tbl
            .and_then(|t| t.get(&key))
            .and_then(Item::as_table_like);
        let default = match sub_tbl.and_then(|t| t.get("default")) {
            Some(item) => Some(parse_setting_value_item(item, ty).ok_or_else(|| {
                issue_at(
                    path,
                    &doc,
                    &["settings", &key, "default"],
                    ManifestIssueKind::InvalidField,
                    "default value does not match setting type",
                )
            })?),
            None => None,
        };
        let min = match sub_tbl.and_then(|t| t.get("min")) {
            Some(item) => Some(parse_setting_value_item(item, ty).ok_or_else(|| {
                issue_at(
                    path,
                    &doc,
                    &["settings", &key, "min"],
                    ManifestIssueKind::InvalidField,
                    "min value does not match setting type",
                )
            })?),
            None => None,
        };
        let max = match sub_tbl.and_then(|t| t.get("max")) {
            Some(item) => Some(parse_setting_value_item(item, ty).ok_or_else(|| {
                issue_at(
                    path,
                    &doc,
                    &["settings", &key, "max"],
                    ManifestIssueKind::InvalidField,
                    "max value does not match setting type",
                )
            })?),
            None => None,
        };
        if let (Some(lo), Some(hi)) = (&min, &max)
            && lo.is_greater_than(hi)
        {
            return Err(issue_at(
                path,
                &doc,
                &["settings", &key, "min"],
                ManifestIssueKind::InvalidField,
                "min must not exceed max",
            ));
        }
        settings.push(SettingSchema {
            key: Cow::Owned(key),
            ty,
            doc: Cow::Owned(raw_s.doc),
            default,
            min,
            max,
        });
    }

    let sandbox_enabled = if is_trusted {
        raw.sandbox.enabled.unwrap_or(true)
    } else {
        true
    };

    Ok(ParsedManifest {
        path: path.to_path_buf(),
        manifest: Manifest {
            id,
            name: Cow::Owned(raw.name),
            version: Cow::Owned(raw.version),
            api,
            capabilities: Cow::Owned(capabilities),
            placements: Cow::Owned(placements),
            aliases: Cow::Owned(aliases),
            icon: Cow::Owned(raw.icon),
            source: Source::External {
                exec,
                args: raw.run.args,
                transport,
                bus_name,
                sandbox: SandboxSpec {
                    enabled: sandbox_enabled,
                    ro: Cow::Owned(ro_entries),
                },
                limits,
                settings,
            },
        },
        warnings,
    })
}
