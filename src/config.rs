//! Typed `[plugin]` configuration section declared via `ouro_config::section!` (CORE-008, R6).

use std::collections::BTreeMap;
use std::path::PathBuf;

use ouro_config::DynamicTable;
use serde::{Deserialize, Serialize};

ouro_config::__if_schema_else! {
    [
        /// Sandbox policy for external `spawn` modules (`plugin.sandbox`).
        ///
        /// `Off` is honoured only for ids listed in `plugin.trusted`.
        ///
        /// ```
        /// use ouro_plugin::SandboxPolicy;
        ///
        /// assert_eq!(SandboxPolicy::default(), SandboxPolicy::Required);
        /// ```
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            Default,
            Serialize,
            Deserialize,
            ouro_config::__private::schemars::JsonSchema,
        )]
        #[schemars(crate = "ouro_config::__private::schemars")]
        #[serde(rename_all = "snake_case")]
        pub enum SandboxPolicy {
            /// Untrusted `spawn` modules start only inside the bubblewrap sandbox.
            #[default]
            Required,
            /// Allow trusted modules in `plugin.trusted` to run unsandboxed.
            Off,
        }
    ]
    [
        /// Sandbox policy for external `spawn` modules (`plugin.sandbox`).
        ///
        /// `Off` is honoured only for ids listed in `plugin.trusted`.
        ///
        /// ```
        /// use ouro_plugin::SandboxPolicy;
        ///
        /// assert_eq!(SandboxPolicy::default(), SandboxPolicy::Required);
        /// ```
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum SandboxPolicy {
            /// Untrusted `spawn` modules start only inside the bubblewrap sandbox.
            #[default]
            Required,
            /// Allow trusted modules in `plugin.trusted` to run unsandboxed.
            Off,
        }
    ]
}

ouro_config::non_secret_type!(SandboxPolicy);

fn default_enabled() -> Vec<String> {
    vec![
        "power".to_owned(),
        "audio".to_owned(),
        "network".to_owned(),
        "bluetooth".to_owned(),
        "media".to_owned(),
        "user-switch".to_owned(),
        "notifications".to_owned(),
    ]
}

fn default_search_path() -> Vec<PathBuf> {
    vec![
        PathBuf::from("$XDG_CONFIG_HOME/ouro/modules"),
        PathBuf::from("$XDG_DATA_HOME/ouro/modules"),
        PathBuf::from("/usr/share/ouro/modules"),
    ]
}

fn default_restart_backoff_ms() -> Vec<u32> {
    vec![1_000, 2_000, 5_000, 15_000, 60_000]
}

ouro_config::section! {
    /// Plugin host and sandbox configuration (`[plugin]`, CORE-008).
    ///
    /// ```
    /// use ouro_plugin::{PluginConfig, SandboxPolicy};
    ///
    /// let cfg = PluginConfig::default();
    /// assert_eq!(*cfg.sandbox(), SandboxPolicy::Required);
    /// assert_eq!(*cfg.hang_timeouts(), 3);
    /// assert_eq!(*cfg.max_nodes(), 512);
    /// ```
    pub struct PluginConfig in "plugin" (version = 1) {
        /// Enabled module ids (A8 default set); display order is the host's layout key.
        enabled: Vec<String> = default_enabled(), reload = hot;
        /// Explicitly disabled module ids; wins over `enabled`.
        disabled: Vec<String> = Vec::new(), reload = hot;
        /// Master switch for external out-of-process modules.
        external: bool = true, reload = restart;
        /// Search path for external `module.toml` manifests (first wins per id; built-ins always win).
        search_path: Vec<PathBuf> = default_search_path(), reload = restart;
        /// Trusted external module ids permitted to run unsandboxed or use `session-bus`.
        trusted: Vec<String> = Vec::new(), reload = restart;
        /// Sandbox enforcement policy (`required` or `off`, with `off` honoured only for trusted ids).
        sandbox: SandboxPolicy = SandboxPolicy::Required, reload = restart;
        /// Absolute path to the bubblewrap binary (must be root-owned, not g/o-writable).
        bwrap_path: PathBuf = PathBuf::from("/usr/bin/bwrap"), reload = restart;
        /// Absolute path to the `xdg-dbus-proxy` binary (must be root-owned, not g/o-writable).
        dbus_proxy_path: PathBuf = PathBuf::from("/usr/bin/xdg-dbus-proxy"), reload = restart;
        /// Absolute path to the `systemd-run` binary (must be root-owned, not g/o-writable).
        systemd_run_path: PathBuf = PathBuf::from("/usr/bin/systemd-run"), reload = restart;
        /// Additional deny-listed paths for `fs.ro` (extends, never shrinks, the built-in list).
        sandbox_deny_extra: Vec<PathBuf> = Vec::new(), reload = restart;
        /// Additional allowed root paths for `fs.ro` (deny-list still applies).
        sandbox_ro_roots_extra: Vec<PathBuf> = Vec::new(), reload = restart;
        /// Granted capabilities per module id (`plugin.grants.<id>`).
        grants: BTreeMap<String, Vec<String>> = BTreeMap::new(), reload = hot;
        /// External module settings tables (`plugin.external_settings.<id>`), validated against the manifest.
        external_settings: BTreeMap<String, DynamicTable> = BTreeMap::new(), reload = hot, sensitive;
        /// External module `Hello` handshake timeout in milliseconds.
        handshake_timeout_ms: u32 = 2_000, range = 100..=60_000, reload = hot;
        /// External module `View`/`Invoke` call timeout in milliseconds.
        call_timeout_ms: u32 = 1_000, range = 100..=60_000, reload = hot;
        /// Grace period in milliseconds between `SIGTERM` and `SIGKILL` when stopping a hung module.
        kill_grace_ms: u32 = 2_000, range = 100..=60_000, reload = hot;
        /// Consecutive `View`/`Invoke` timeouts before a module counts as hung (Q3).
        hang_timeouts: u8 = 3, range = 1..=20, reload = hot;
        /// Consecutive invalid or oversized `View` replies before a module counts as crashed (Q3, F28).
        invalid_view_limit: u8 = 10, range = 1..=50, reload = hot;
        /// Per-module `Exec::serial` queue capacity for `ModuleHost1` handler jobs (F22, R75-8).
        host_calls_in_flight: u8 = 8, range = 1..=64, reload = restart;
        /// Restart backoff schedule in milliseconds.
        restart_backoff_ms: Vec<u32> = default_restart_backoff_ms(), reload = hot;
        /// Maximum restarts within `restart_window_s` before entering `Disabled(CrashLoop)`.
        max_restarts: u8 = 5, range = 1..=50, reload = hot;
        /// Sliding window in seconds for crash-loop detection.
        restart_window_s: u32 = 600, range = 10..=86_400, reload = hot;
        /// Per-call timing warning threshold for built-in modules in milliseconds.
        builtin_budget_ms: u32 = 50, range = 1..=5_000, reload = hot;
        /// Run each built-in on its own `Exec::serial` queue (`false` = shared diagnosis queue).
        queue_per_module: bool = true, reload = restart;
        /// Bounded `Exec::serial` queue capacity per built-in queue.
        queue_capacity: u32 = 64, range = 8..=4_096, reload = restart;
        /// Maximum number of nodes permitted in a single declarative view tree.
        max_nodes: u32 = 512, range = 16..=4_096, reload = hot;
        /// Maximum encoded byte size permitted for a single declarative view tree.
        max_view_bytes: u32 = 65_536, range = 1_024..=1_048_576, reload = hot;
        /// Default external module memory cap in MiB when the manifest omits `[limits]`.
        default_memory_mb: u32 = 256, range = 32..=16_384, reload = restart;
        /// Default external module task cap when the manifest omits `[limits]`.
        default_tasks: u32 = 64, range = 8..=4_096, reload = restart;
    }
}
