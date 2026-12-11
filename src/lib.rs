//! Module API, declarative view tree, `manifest!`/`modules!` macros, `[plugin]` config,
//! built-in [`Host`] runtime, external `module.toml` discovery, capability validator,
//! grant store, clap-free [`cli`], and bubblewrap/`xdg-dbus-proxy`/`systemd-run` [`sandbox`]
//! launcher for OuroCore (`ouro-plugin`, CORE-008).
//!
//! Built-in modules implement [`Module`] and register via [`manifest!`] + [`modules!`] with
//! compile-time duplicate-id and duplicate-alias validation. Modules never draw directly: they
//! emit a declarative [`ViewTree`] via [`ViewBuilder`] within `plugin.max_nodes` and
//! `plugin.max_view_bytes`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(not(target_os = "linux"))]
compile_error!("ouro-plugin supports Linux only (owner rule Q6)");

mod caps;
pub mod cli;
mod config;
mod error;
mod grants;
mod host;
mod macros;
mod manifest;
mod module;
pub mod sandbox;
mod view;

#[doc(hidden)]
pub use macros::__private;

pub use caps::{
    BUILTIN_DENY_LIST, CapRejection, CapabilityValidator, NET_GRANT_WARNING, PathEnv,
    ValidatedFsRo, expand_path, normalize_lexical, parse_capability, validate_dbus_talk,
};
pub use config::{PluginConfig, SandboxPolicy};
pub use error::{ModuleError, PluginError, Reason, Status, ViewErrorKind};
pub use grants::{
    GrantDiff, SettingIssue, ValidatedSettings, diff_grants, persist_enabled, persist_grants,
    revoke_grants, validate_external_settings,
};
pub use host::{
    Host, HostMetricsSnapshot, HostUpdate, LifecycleAction, LifecycleEvent, LifecycleMachine,
    RestartPolicy, UpdateStream, Updates,
};
pub use manifest::{
    API, ApiVersion, Capability, DiscoveryReport, DuplicateEntry, ExecRejection, LimitsSpec,
    MAX_MODULE_ID_LEN, Manifest, ManifestIssue, ManifestIssueKind, ManifestWarning,
    ManifestWatcher, ModuleId, ParsedManifest, Placement, SandboxSpec, SettingSchema, SettingType,
    SettingValue, Source, Transport, discover_manifests, parse_manifest_file, validate_exec_path,
};
pub use module::{Ctx, Deps, Entry, HostEvent, Module, NoticeLevel};
pub use view::{
    Action, Kind, Node, NodeId, NodeMut, ROOT_PARENT, Value, ViewBuilder, ViewLimits, ViewTree,
};
