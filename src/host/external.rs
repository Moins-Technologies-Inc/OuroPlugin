//! External module discovery, grant validation/persistence, and settings validation on [`Host`]
//! (CORE-008 Slice 4).

use std::collections::{BTreeMap, HashSet};

use ouro_config::{DynamicTable, Store};
use ouro_runtime::error::Trace;

use super::Host;
use crate::caps::{CapabilityValidator, PathEnv, cap_rejection_to_plugin_error, parse_capability};
use crate::error::{PluginError, Reason, Status};
use crate::grants::{
    GrantDiff, ValidatedSettings, diff_grants, persist_grants, revoke_grants,
    validate_external_settings,
};
use crate::manifest::{
    API, Capability, DiscoveryReport, Manifest, ManifestWatcher, ModuleId, Source,
    discover_manifests,
};

pub(crate) struct ExternalSlot {
    pub(crate) manifest: Manifest,
    pub(crate) status: Status,
    pub(crate) granted: Vec<Capability>,
}

impl Host {
    /// Discover external `module.toml` manifests using the current process's [`PathEnv`],
    /// applying built-ins-win and first-search-path-wins precedence.
    pub fn discover(&mut self) -> DiscoveryReport {
        let env = PathEnv::from_env();
        self.discover_with_env(&env)
    }

    /// Discover external `module.toml` manifests using an explicit [`PathEnv`] (hermetic tests).
    pub fn discover_with_env(&mut self, env: &PathEnv) -> DiscoveryReport {
        let builtin_ids: HashSet<ModuleId> = self.modules.keys().cloned().collect();
        let report = discover_manifests(&self.cfg, env, &builtin_ids);

        // Rebuild external slots and external aliases while keeping built-in aliases untouched.
        let builtin_aliases: HashSet<String> = self
            .modules
            .values()
            .flat_map(|reg| {
                std::iter::once(reg.entry.manifest.id.as_str().to_owned()).chain(
                    reg.entry
                        .manifest
                        .aliases
                        .iter()
                        .map(|a| a.as_ref().to_owned()),
                )
            })
            .collect();
        self.aliases.retain(|k, _| builtin_aliases.contains(k));
        self.external.clear();

        for manifest in &report.discovered {
            let id = manifest.id.clone();
            self.aliases
                .entry(id.as_str().to_owned())
                .or_insert_with(|| id.clone());
            for alias in manifest.aliases.iter() {
                if self.aliases.contains_key(alias.as_ref()) {
                    tracing::warn!(
                        module = %id,
                        alias = %alias,
                        "duplicate module alias skipped"
                    );
                } else {
                    self.aliases.insert(alias.as_ref().to_owned(), id.clone());
                }
            }

            let granted: Vec<Capability> = self
                .cfg
                .grants()
                .get(id.as_str())
                .into_iter()
                .flatten()
                .filter_map(|s| parse_capability(s).ok())
                .collect();

            let status = compute_external_status(&self.cfg, manifest, &granted);
            self.external.insert(
                id,
                ExternalSlot {
                    manifest: manifest.clone(),
                    status,
                    granted,
                },
            );
        }

        report
    }

    /// Start a non-polling Linux inotify [`ManifestWatcher`] over this host's configured
    /// search directories using `Exec::watch_fd`.
    pub fn watch_manifests(&self, env: &PathEnv) -> Result<ManifestWatcher, PluginError> {
        let dirs: Vec<_> = self
            .cfg
            .search_path()
            .iter()
            .map(|p| {
                p.to_str()
                    .map_or_else(|| p.clone(), |s| crate::caps::expand_path(s, env))
            })
            .collect();
        ManifestWatcher::new(&self.exec, &dirs)
    }

    /// Look up the [`Manifest`] of a registered built-in or discovered external module.
    #[must_use]
    pub fn manifest(&self, id: &ModuleId) -> Option<&Manifest> {
        if let Some(reg) = self.modules.get(id) {
            return Some(reg.entry.manifest);
        }
        self.external.get(id).map(|slot| &slot.manifest)
    }

    /// Compute the [`GrantDiff`] between currently granted capabilities and those declared in
    /// `id`'s manifest.
    #[must_use]
    pub fn grant_diff(&self, id: &ModuleId) -> Option<GrantDiff> {
        let slot = self.external.get(id)?;
        Some(diff_grants(&slot.granted, &slot.manifest.capabilities))
    }

    /// Validate `caps` for `id` using the current process's [`PathEnv`] and record the grant
    /// (persisting to `store` when attached via [`Host::attach_writable_store`]).
    pub fn grant(&mut self, id: &ModuleId, caps: &[Capability]) -> Result<(), PluginError> {
        let env = PathEnv::from_env();
        self.grant_with_env(id, caps, &env)
    }

    /// Validate `caps` for `id` using an explicit [`PathEnv`] and record the grant.
    pub fn grant_with_env(
        &mut self,
        id: &ModuleId,
        caps: &[Capability],
        env: &PathEnv,
    ) -> Result<(), PluginError> {
        let validator = CapabilityValidator::new(&self.cfg, env.clone());
        for cap in caps {
            validator
                .validate_capability(id, cap)
                .map_err(|err| cap_rejection_to_plugin_error(id.clone(), &err))?;
        }

        if let Some(store) = &mut self.writable_store {
            persist_grants(store, id, caps)?;
        }

        if let Some(slot) = self.external.get_mut(id) {
            slot.granted = caps.to_vec();
            slot.status = compute_external_status(&self.cfg, &slot.manifest, &slot.granted);
        }
        Ok(())
    }

    /// Revoke `caps` (or all grants when `caps` is `None`) for `id`.
    pub fn revoke(
        &mut self,
        id: &ModuleId,
        caps: Option<&[Capability]>,
    ) -> Result<(), PluginError> {
        if let Some(store) = &mut self.writable_store {
            revoke_grants(store, id, caps)?;
        }
        if let Some(slot) = self.external.get_mut(id) {
            match caps {
                None => slot.granted.clear(),
                Some(remove) => slot.granted.retain(|c| !remove.contains(c)),
            }
            slot.status = compute_external_status(&self.cfg, &slot.manifest, &slot.granted);
        }
        Ok(())
    }

    /// Attach a writable [`Store`] so [`Host::grant`] and [`Host::revoke`] persist changes
    /// atomically with `ouro-config` backups.
    pub fn attach_writable_store(&mut self, store: Store) {
        self.writable_store = Some(store);
    }

    /// Validate `table` (`plugin.external_settings.<id>`) against `id`'s manifest `[settings.*]`
    /// schema.
    pub fn validate_external_settings(
        &self,
        id: &ModuleId,
        table: &DynamicTable,
    ) -> Result<ValidatedSettings, PluginError> {
        let slot = self.external.get(id).ok_or_else(|| PluginError::NotFound {
            module: id.clone(),
            trace: Trace::capture(),
        })?;
        let Source::External { settings, .. } = &slot.manifest.source else {
            return Ok(ValidatedSettings::default());
        };
        validate_external_settings(settings, table).map_err(|issues| {
            let detail = issues
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            PluginError::InvalidSettings {
                module: id.clone(),
                detail,
                trace: Trace::capture(),
            }
        })
    }

    /// Enable or disable a discovered external module slot.
    pub(crate) fn set_external_enabled(
        &mut self,
        id: &ModuleId,
        on: bool,
    ) -> Result<(), PluginError> {
        let slot = self
            .external
            .get_mut(id)
            .ok_or_else(|| PluginError::NotFound {
                module: id.clone(),
                trace: Trace::capture(),
            })?;
        if on && !slot.manifest.api.is_compatible_with(API) {
            return Err(PluginError::ApiMismatch {
                module: id.clone(),
                required: slot.manifest.api,
                host: API,
                trace: Trace::capture(),
            });
        }
        if !on {
            slot.status = Status::Disabled(Reason::UserDisabled);
            return Ok(());
        }
        let diff = diff_grants(&slot.granted, &slot.manifest.capabilities);
        if diff.needs_prompt() {
            slot.status = Status::Disabled(Reason::MissingGrants);
            return Err(PluginError::Disabled {
                module: id.clone(),
                reason: Reason::MissingGrants,
            });
        }
        slot.status = Status::Starting;
        Ok(())
    }

    /// Snapshot all discovered external manifests keyed by [`ModuleId`].
    #[must_use]
    pub fn external_manifests(&self) -> BTreeMap<ModuleId, &Manifest> {
        self.external
            .iter()
            .map(|(id, slot)| (id.clone(), &slot.manifest))
            .collect()
    }
}

fn compute_external_status(
    cfg: &crate::config::PluginConfig,
    manifest: &Manifest,
    granted: &[Capability],
) -> Status {
    if !manifest.api.is_compatible_with(API) {
        return Status::Disabled(Reason::ApiMismatch {
            required: manifest.api,
            host: API,
        });
    }
    let id = manifest.id.as_str();
    let in_disabled = cfg.disabled().iter().any(|s| s == id);
    let in_enabled = cfg.enabled().iter().any(|s| s == id);
    if in_disabled || !in_enabled {
        return Status::Disabled(Reason::UserDisabled);
    }
    let diff = diff_grants(granted, &manifest.capabilities);
    if diff.needs_prompt() {
        return Status::Disabled(Reason::MissingGrants);
    }
    Status::Starting
}
