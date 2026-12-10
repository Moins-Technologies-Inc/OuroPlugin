//! Grant diffing, `ouro-config` persistence with backups, and typed external `[settings.*]`
//! schema validation against `plugin.external_settings.<id>` (CORE-008 Slice 4).

use std::collections::BTreeMap;
use std::fmt;

use ouro_config::{
    ConflictPolicy, DynamicTable, Edit, EditOp, KeyPath, Store, WritableLayer, WriteMode,
    WriteOutcome,
};
use ouro_runtime::error::Trace;

use crate::config::PluginConfig;
use crate::error::PluginError;
use crate::manifest::{Capability, ModuleId, SettingSchema, SettingType, SettingValue};

/// Result of comparing previously granted capabilities against a module's requested capabilities.
///
/// ```
/// use ouro_plugin::{Capability, diff_grants};
///
/// let diff = diff_grants(
///     &[Capability::HostNotice],
///     &[Capability::HostNotice, Capability::Net],
/// );
/// assert!(diff.needs_prompt());
/// assert_eq!(diff.added, vec![Capability::Net]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrantDiff {
    /// Newly requested capabilities not previously granted (requires new user consent).
    pub added: Vec<Capability>,
    /// Capabilities already granted and still requested.
    pub unchanged: Vec<Capability>,
    /// Previously granted capabilities no longer requested by the manifest.
    pub removed: Vec<Capability>,
}

impl GrantDiff {
    /// Return `true` when the module requests at least one capability not yet granted.
    #[must_use]
    pub fn needs_prompt(&self) -> bool {
        !self.added.is_empty()
    }
}

/// Compute the capability diff between `granted` and `requested`.
///
/// Preserves declaration order and deduplicates repeated entries.
///
/// ```
/// use ouro_plugin::{Capability, diff_grants};
///
/// let diff = diff_grants(&[Capability::FsData], &[Capability::FsData]);
/// assert!(!diff.needs_prompt());
/// ```
#[must_use]
pub fn diff_grants(granted: &[Capability], requested: &[Capability]) -> GrantDiff {
    let mut added = Vec::new();
    let mut unchanged = Vec::new();
    let mut removed = Vec::new();

    for req in requested {
        if granted.contains(req) {
            if !unchanged.contains(req) {
                unchanged.push(req.clone());
            }
        } else if !added.contains(req) {
            added.push(req.clone());
        }
    }

    for prev in granted {
        if !requested.contains(prev) && !removed.contains(prev) {
            removed.push(prev.clone());
        }
    }

    GrantDiff {
        added,
        unchanged,
        removed,
    }
}

/// Format a slice of string tokens as a TOML array literal (`["a", "b"]`).
fn format_toml_string_array(items: &[String]) -> String {
    let mut arr = toml_edit::Array::new();
    for item in items {
        arr.push(item.as_str());
    }
    arr.to_string()
}

/// Persist `caps` under `plugin.grants.<id>` in the user configuration layer via
/// [`Store::apply`], creating an automatic `ouro-config` backup on replacement.
pub fn persist_grants(
    store: &mut Store,
    id: &ModuleId,
    caps: &[Capability],
) -> Result<WriteOutcome, PluginError> {
    let key_str = format!("plugin.grants.{}", id.as_str());
    let key = KeyPath::parse(&key_str).map_err(|err| {
        tracing::error!(module = %id, error = %err, "invalid plugin.grants key path");
        PluginError::Config {
            key: "plugin.grants",
            trace: Trace::capture(),
        }
    })?;

    let mut deduped = Vec::with_capacity(caps.len());
    for cap in caps {
        let s = cap.to_string();
        if !deduped.contains(&s) {
            deduped.push(s);
        }
    }
    let literal = format_toml_string_array(&deduped);
    let edit = Edit {
        key: &key,
        op: EditOp::Set(&literal),
    };
    let outcome = store
        .apply(
            WritableLayer::User,
            &[edit],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .map_err(|err| {
            tracing::error!(module = %id, error = %err, "failed to persist plugin.grants");
            PluginError::Config {
                key: "plugin.grants",
                trace: Trace::capture(),
            }
        })?;
    tracing::info!(module = %id, caps = deduped.len(), "grant changed");
    Ok(outcome)
}

/// Revoke `caps` (or all grants when `caps` is `None`) under `plugin.grants.<id>` via
/// [`Store::apply`], creating an automatic `ouro-config` backup.
pub fn revoke_grants(
    store: &mut Store,
    id: &ModuleId,
    caps: Option<&[Capability]>,
) -> Result<WriteOutcome, PluginError> {
    let key_str = format!("plugin.grants.{}", id.as_str());
    let key = KeyPath::parse(&key_str).map_err(|err| {
        tracing::error!(module = %id, error = %err, "invalid plugin.grants key path");
        PluginError::Config {
            key: "plugin.grants",
            trace: Trace::capture(),
        }
    })?;

    let Some(to_remove) = caps else {
        let edit = Edit {
            key: &key,
            op: EditOp::Unset,
        };
        let outcome = store
            .apply(
                WritableLayer::User,
                &[edit],
                WriteMode::Write,
                ConflictPolicy::Report,
            )
            .map_err(|err| {
                tracing::error!(module = %id, error = %err, "failed to unset plugin.grants");
                PluginError::Config {
                    key: "plugin.grants",
                    trace: Trace::capture(),
                }
            })?;
        tracing::info!(module = %id, caps = 0usize, "grant changed");
        return Ok(outcome);
    };

    let cfg = store.get::<PluginConfig>().map_err(|err| {
        tracing::error!(module = %id, error = %err, "failed to read PluginConfig");
        PluginError::Config {
            key: "plugin.grants",
            trace: Trace::capture(),
        }
    })?;
    let remove_strs: Vec<String> = to_remove.iter().map(ToString::to_string).collect();
    let remaining: Vec<String> = cfg
        .grants()
        .get(id.as_str())
        .into_iter()
        .flatten()
        .filter(|s| !remove_strs.contains(s))
        .cloned()
        .collect();

    if remaining.is_empty() {
        let edit = Edit {
            key: &key,
            op: EditOp::Unset,
        };
        return store
            .apply(
                WritableLayer::User,
                &[edit],
                WriteMode::Write,
                ConflictPolicy::Report,
            )
            .map_err(|err| {
                tracing::error!(module = %id, error = %err, "failed to unset plugin.grants");
                PluginError::Config {
                    key: "plugin.grants",
                    trace: Trace::capture(),
                }
            });
    }

    let literal = format_toml_string_array(&remaining);
    let edit = Edit {
        key: &key,
        op: EditOp::Set(&literal),
    };
    let outcome = store
        .apply(
            WritableLayer::User,
            &[edit],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .map_err(|err| {
            tracing::error!(module = %id, error = %err, "failed to update plugin.grants");
            PluginError::Config {
                key: "plugin.grants",
                trace: Trace::capture(),
            }
        })?;
    tracing::info!(module = %id, caps = remaining.len(), "grant changed");
    Ok(outcome)
}

/// Persist enabling or disabling `id` in `plugin.enabled` and `plugin.disabled` via
/// [`Store::apply`].
pub fn persist_enabled(
    store: &mut Store,
    id: &ModuleId,
    enable: bool,
) -> Result<WriteOutcome, PluginError> {
    let cfg = store.get::<PluginConfig>().map_err(|err| {
        tracing::error!(module = %id, error = %err, "failed to read PluginConfig");
        PluginError::Config {
            key: "plugin.enabled",
            trace: Trace::capture(),
        }
    })?;
    let mut enabled = cfg.enabled().clone();
    let mut disabled = cfg.disabled().clone();
    let id_str = id.as_str();

    if enable {
        disabled.retain(|s| s != id_str);
        if !enabled.iter().any(|s| s == id_str) {
            enabled.push(id_str.to_owned());
        }
    } else {
        enabled.retain(|s| s != id_str);
        if !disabled.iter().any(|s| s == id_str) {
            disabled.push(id_str.to_owned());
        }
    }

    let enabled_key = KeyPath::parse("plugin.enabled").map_err(|err| {
        tracing::error!(module = %id, error = %err, "invalid plugin.enabled key");
        PluginError::Config {
            key: "plugin.enabled",
            trace: Trace::capture(),
        }
    })?;
    let disabled_key = KeyPath::parse("plugin.disabled").map_err(|err| {
        tracing::error!(module = %id, error = %err, "invalid plugin.disabled key");
        PluginError::Config {
            key: "plugin.disabled",
            trace: Trace::capture(),
        }
    })?;
    let enabled_lit = format_toml_string_array(&enabled);
    let disabled_lit = format_toml_string_array(&disabled);

    let edits = [
        Edit {
            key: &enabled_key,
            op: EditOp::Set(&enabled_lit),
        },
        Edit {
            key: &disabled_key,
            op: EditOp::Set(&disabled_lit),
        },
    ];
    store
        .apply(
            WritableLayer::User,
            &edits,
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .map_err(|err| {
            tracing::error!(module = %id, error = %err, "failed to persist enabled/disabled");
            PluginError::Config {
                key: "plugin.enabled",
                trace: Trace::capture(),
            }
        })
}

/// Single validation issue found when checking `plugin.external_settings.<id>` against a
/// manifest's `[settings.*]` schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingIssue {
    /// Setting key name.
    pub key: String,
    /// Human-readable description of the schema violation (never contains user values).
    pub reason: &'static str,
}

impl fmt::Display for SettingIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.key, self.reason)
    }
}

/// Validated external module settings map (defaults applied, types and bounds checked).
///
/// Hand-written [`fmt::Debug`] hides setting values so user configuration never leaks into logs.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ValidatedSettings {
    values: BTreeMap<String, SettingValue>,
}

impl ValidatedSettings {
    /// Look up a validated setting value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&SettingValue> {
        self.values.get(key)
    }

    /// Number of settings in the validated map.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether the validated map is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Iterate over validated `(key, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &SettingValue)> + '_ {
        self.values.iter().map(|(k, v)| (k.as_str(), v))
    }
}

impl fmt::Debug for ValidatedSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ValidatedSettings({} entries)", self.values.len())
    }
}

/// Validate `table` (`plugin.external_settings.<id>`) against `schemas` declared in `module.toml`.
///
/// Rejects unknown keys, type mismatches, non-finite floats, and out-of-range numeric values;
/// fills declared defaults for omitted keys.
///
/// ```
/// use ouro_config::DynamicTable;
/// use ouro_plugin::{SettingSchema, SettingType, SettingValue, validate_external_settings};
///
/// let schemas = [SettingSchema {
///     key: "refresh_s".into(),
///     ty: SettingType::Int,
///     doc: "Refresh seconds".into(),
///     default: Some(SettingValue::Int(30)),
///     min: Some(SettingValue::Int(5)),
///     max: Some(SettingValue::Int(3600)),
/// }];
/// let out = validate_external_settings(&schemas, &DynamicTable::new()).expect("defaults");
/// assert_eq!(out.get("refresh_s"), Some(&SettingValue::Int(30)));
/// ```
pub fn validate_external_settings(
    schemas: &[SettingSchema],
    table: &DynamicTable,
) -> Result<ValidatedSettings, Vec<SettingIssue>> {
    let mut issues = Vec::new();
    let schema_map: BTreeMap<&str, &SettingSchema> =
        schemas.iter().map(|s| (s.key.as_ref(), s)).collect();

    for key in table.keys() {
        if !schema_map.contains_key(key) {
            issues.push(SettingIssue {
                key: key.to_owned(),
                reason: "unknown setting key not declared in manifest",
            });
        }
    }

    let mut values = BTreeMap::new();
    for schema in schemas {
        let key = schema.key.as_ref();
        if !table.contains_key(key) {
            if let Some(default) = &schema.default {
                values.insert(key.to_owned(), default.clone());
            }
            continue;
        }

        let parsed = match schema.ty {
            SettingType::Bool => table.get_bool(key).map(SettingValue::Bool),
            SettingType::Int => table.get_i64(key).map(SettingValue::Int),
            SettingType::Float => table.get_f64(key).and_then(SettingValue::float),
            SettingType::Str => table.get_str(key).map(|s| SettingValue::Str(s.to_owned())),
        };

        let Some(val) = parsed else {
            issues.push(SettingIssue {
                key: key.to_owned(),
                reason: "value does not match declared setting type",
            });
            continue;
        };

        if let Some(min) = &schema.min
            && val.is_less_than(min)
        {
            issues.push(SettingIssue {
                key: key.to_owned(),
                reason: "value is below declared minimum",
            });
            continue;
        }
        if let Some(max) = &schema.max
            && val.is_greater_than(max)
        {
            issues.push(SettingIssue {
                key: key.to_owned(),
                reason: "value exceeds declared maximum",
            });
            continue;
        }

        values.insert(key.to_owned(), val);
    }

    if issues.is_empty() {
        Ok(ValidatedSettings { values })
    } else {
        Err(issues)
    }
}
