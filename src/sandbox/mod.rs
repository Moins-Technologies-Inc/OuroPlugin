//! Bubblewrap, `xdg-dbus-proxy`, and `systemd-run --user --scope` sandbox launcher built on
//! top of [`ouro_runtime::Exec::spawn_process`] (CORE-008 Slice 5, E14).
//!
//! Zero `unsafe` and zero `pre_exec`: fd-3 placement and trusted unsandboxed parent-death
//! handling are delegated to `ouro-runtime`'s [`ouro_runtime::ProcessSpec`].

mod argv;
mod launch;
mod proxy;
mod trust;

pub use argv::{
    BwrapArgsInput, EffectiveLimits, MODULE_IPC_FD, SANDBOX_DATA_DIR, SANDBOX_DBUS_ADDRESS,
    SANDBOX_DBUS_SOCKET, SANDBOX_MODULE_HOME, build_bwrap_argv, build_dbus_proxy_argv,
    build_systemd_run_argv, compute_effective_limits, sanitize_argv_for_trace, validate_lang,
};
pub use launch::{LaunchRequest, LaunchedModule, PreparedProcess, SandboxLauncher};
pub use proxy::DbusProxy;
pub use trust::{
    HostBinaryRejection, SandboxMode, resolve_sandbox_mode, verify_host_binary,
    verify_host_binary_with_owner,
};
