//! Module API, declarative view tree, `manifest!`/`modules!` macros, `[plugin]` config,
//! and built-in [`Host`] runtime for OuroCore (`ouro-plugin`, CORE-008).
//!
//! Built-in modules implement [`Module`] and register via [`manifest!`] + [`modules!`] with
//! compile-time duplicate-id and duplicate-alias validation. Modules never draw directly: they
//! emit a declarative [`ViewTree`] via [`ViewBuilder`] within `plugin.max_nodes` and
//! `plugin.max_view_bytes`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(not(target_os = "linux"))]
compile_error!("ouro-plugin supports Linux only (owner rule Q6)");

mod config;
mod error;
mod host;
mod macros;
mod manifest;
mod module;
mod view;

#[doc(hidden)]
pub use macros::__private;

pub use config::{PluginConfig, SandboxPolicy};
pub use error::{ModuleError, PluginError, Reason, Status, ViewErrorKind};
pub use host::{
    Host, HostMetricsSnapshot, HostUpdate, LifecycleAction, LifecycleEvent, LifecycleMachine,
    RestartPolicy, UpdateStream, Updates,
};
pub use manifest::{
    API, ApiVersion, Capability, LimitsSpec, MAX_MODULE_ID_LEN, Manifest, ModuleId, Placement,
    SandboxSpec, SettingSchema, SettingType, Source, Transport,
};
pub use module::{Ctx, Deps, Entry, HostEvent, Module, NoticeLevel};
pub use view::{
    Action, Kind, Node, NodeId, NodeMut, ROOT_PARENT, Value, ViewBuilder, ViewLimits, ViewTree,
};
