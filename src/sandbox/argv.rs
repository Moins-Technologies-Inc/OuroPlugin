//! Pure golden argv builders for `bwrap`, `systemd-run --user --scope`, and
//! `xdg-dbus-proxy --filter`, plus trace-safe argv redaction (CORE-008 §1, §6).

use std::ffi::OsString;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};

use crate::caps::{CapRejection, validate_dbus_talk};
use crate::config::PluginConfig;
use crate::manifest::LimitsSpec;

/// Virtual `$HOME` inside the bubblewrap sandbox.
pub const SANDBOX_MODULE_HOME: &str = "/home/module";

/// Virtual mount point for a module's writable `fs.data` directory inside the sandbox.
pub const SANDBOX_DATA_DIR: &str = "/home/module/data";

/// Virtual path for the filtered `xdg-dbus-proxy` socket inside the sandbox.
pub const SANDBOX_DBUS_SOCKET: &str = "/run/ouro-bus";

/// `DBUS_SESSION_BUS_ADDRESS` exported inside the sandbox when `dbus.talk` is granted.
pub const SANDBOX_DBUS_ADDRESS: &str = "unix:path=/run/ouro-bus";

/// Inherited file descriptor number carrying the host-module p2p D-Bus socket.
pub const MODULE_IPC_FD: RawFd = 3;

/// Maximum accepted byte length for host `LANG` passed through to the sandbox.
const MAX_LANG_LEN: usize = 128;

/// Inputs to [`build_bwrap_argv`].
///
/// ```
/// use std::path::PathBuf;
/// use ouro_plugin::sandbox::{BwrapArgsInput, build_bwrap_argv};
///
/// let input = BwrapArgsInput {
///     exec: PathBuf::from("/usr/bin/ouro-casa"),
///     args: vec!["--serve".to_owned()],
///     net: false,
///     fs_data: None,
///     fs_ro: Vec::new(),
///     dbus_proxy_socket: None,
///     lang: Some("C.UTF-8".to_owned()),
/// };
/// let argv = build_bwrap_argv(&input);
/// assert_eq!(argv.first().and_then(|s| s.to_str()), Some("--unshare-all"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapArgsInput {
    /// Absolute path to the module executable.
    pub exec: PathBuf,
    /// Arguments passed to the module executable after `--`.
    pub args: Vec<String>,
    /// Whether `Capability::Net` is granted (`--share-net` + `/etc` net files).
    pub net: bool,
    /// Validated host path for `fs.data`, mounted read-write at `/home/module/data`.
    pub fs_data: Option<PathBuf>,
    /// Re-validated canonical host paths for `fs.ro`, mounted read-only at the same path.
    pub fs_ro: Vec<PathBuf>,
    /// Host path of the `xdg-dbus-proxy` socket, bound at `/run/ouro-bus`.
    pub dbus_proxy_socket: Option<PathBuf>,
    /// Optional host `LANG` value (only exported if [`validate_lang`] accepts it).
    pub lang: Option<String>,
}

/// Effective cgroup v2 resource limits applied by `systemd-run --user --scope`.
///
/// ```
/// use ouro_plugin::{LimitsSpec, PluginConfig};
/// use ouro_plugin::sandbox::{EffectiveLimits, compute_effective_limits};
///
/// let limits = compute_effective_limits(&PluginConfig::default(), &LimitsSpec::default());
/// assert_eq!(limits, EffectiveLimits { memory_mb: 256, tasks: 64 });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// Memory cap in MiB (`MemoryMax=<memory_mb>M`).
    pub memory_mb: u32,
    /// Maximum task/thread count (`TasksMax=<tasks>`).
    pub tasks: u32,
}

/// Validate a host `LANG` string against the strict allow-list `[A-Za-z0-9_.@-]+`.
///
/// ```
/// use ouro_plugin::sandbox::validate_lang;
///
/// assert_eq!(validate_lang("en_US.UTF-8"), Some("en_US.UTF-8"));
/// assert_eq!(validate_lang("en_US; rm -rf /"), None);
/// ```
#[must_use]
pub fn validate_lang(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > MAX_LANG_LEN {
        return None;
    }
    let ok = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'));
    if ok { Some(raw) } else { None }
}

/// Compute effective `systemd-run` resource limits from `cfg` defaults and manifest `spec`,
/// clamping manifest overrides to `<= 4x` the configured defaults (CORE-008 §1).
///
/// ```
/// use ouro_plugin::{LimitsSpec, PluginConfig};
/// use ouro_plugin::sandbox::compute_effective_limits;
///
/// let cfg = PluginConfig::default();
/// let limits = compute_effective_limits(
///     &cfg,
///     &LimitsSpec { memory_mb: Some(9999), tasks: Some(9999), nice: None },
/// );
/// assert_eq!(limits.memory_mb, 1024);
/// assert_eq!(limits.tasks, 256);
/// ```
#[must_use]
pub fn compute_effective_limits(cfg: &PluginConfig, spec: &LimitsSpec) -> EffectiveLimits {
    let default_mem = (*cfg.default_memory_mb()).max(1);
    let default_tasks = (*cfg.default_tasks()).max(1);
    let max_mem = default_mem.saturating_mul(4);
    let max_tasks = default_tasks.saturating_mul(4);
    EffectiveLimits {
        memory_mb: spec.memory_mb.unwrap_or(default_mem).clamp(1, max_mem),
        tasks: spec.tasks.unwrap_or(default_tasks).clamp(1, max_tasks),
    }
}

/// Build the fixed golden `bwrap` argument vector (excluding the `bwrap` program path itself).
///
/// `--unshare-user` is always emitted strictly before `--disable-userns --assert-userns-disabled`
/// (CORE-008 N1, bubblewrap 0.13.1).
///
/// ```
/// use std::path::PathBuf;
/// use ouro_plugin::sandbox::{BwrapArgsInput, build_bwrap_argv};
///
/// let argv = build_bwrap_argv(&BwrapArgsInput {
///     exec: PathBuf::from("/usr/bin/true"),
///     args: Vec::new(),
///     net: false,
///     fs_data: None,
///     fs_ro: Vec::new(),
///     dbus_proxy_socket: None,
///     lang: None,
/// });
/// let u = argv.iter().position(|a| a == "--unshare-user").expect("unshare-user");
/// let d = argv.iter().position(|a| a == "--disable-userns").expect("disable-userns");
/// assert!(u < d);
/// ```
#[must_use]
pub fn build_bwrap_argv(input: &BwrapArgsInput) -> Vec<OsString> {
    let mut out: Vec<OsString> = Vec::with_capacity(64 + input.fs_ro.len() * 3 + input.args.len());
    let mut push = |s: &str| out.push(OsString::from(s));

    push("--unshare-all");
    if input.net {
        push("--share-net");
    }
    push("--unshare-user");
    push("--die-with-parent");
    push("--new-session");
    push("--disable-userns");
    push("--assert-userns-disabled");
    push("--cap-drop");
    push("ALL");

    push("--clearenv");
    push("--setenv");
    push("PATH");
    push("/usr/bin");
    push("--setenv");
    push("HOME");
    push(SANDBOX_MODULE_HOME);
    push("--setenv");
    push("OURO_MODULE_FD");
    push("3");
    if let Some(raw_lang) = input.lang.as_deref()
        && let Some(valid_lang) = validate_lang(raw_lang)
    {
        push("--setenv");
        push("LANG");
        push(valid_lang);
    }
    if input.dbus_proxy_socket.is_some() {
        push("--setenv");
        push("DBUS_SESSION_BUS_ADDRESS");
        push(SANDBOX_DBUS_ADDRESS);
    }

    push("--ro-bind");
    push("/usr");
    push("/usr");
    push("--symlink");
    push("usr/bin");
    push("/bin");
    push("--symlink");
    push("usr/bin");
    push("/sbin");
    push("--symlink");
    push("usr/lib");
    push("/lib");
    push("--symlink");
    push("usr/lib");
    push("/lib64");

    push("--ro-bind-try");
    push("/etc/ld.so.cache");
    push("/etc/ld.so.cache");
    push("--ro-bind-try");
    push("/etc/localtime");
    push("/etc/localtime");

    if input.net {
        for etc in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/ssl",
            "/etc/ca-certificates",
        ] {
            push("--ro-bind-try");
            push(etc);
            push(etc);
        }
    }

    push("--proc");
    push("/proc");
    push("--dev");
    push("/dev");
    push("--tmpfs");
    push("/tmp");
    push("--tmpfs");
    push("/run");
    push("--dir");
    push(SANDBOX_MODULE_HOME);

    if let Some(data_dir) = &input.fs_data {
        out.push(OsString::from("--bind"));
        out.push(data_dir.as_os_str().to_os_string());
        out.push(OsString::from(SANDBOX_DATA_DIR));
    }
    for ro in &input.fs_ro {
        out.push(OsString::from("--ro-bind"));
        out.push(ro.as_os_str().to_os_string());
        out.push(ro.as_os_str().to_os_string());
    }
    if let Some(proxy_sock) = &input.dbus_proxy_socket {
        out.push(OsString::from("--bind"));
        out.push(proxy_sock.as_os_str().to_os_string());
        out.push(OsString::from(SANDBOX_DBUS_SOCKET));
    }

    // If the executable lives outside `/usr`, bind only the single executable file read-only so
    // `bwrap` can exec it without exposing its parent directory.
    if !input.exec.starts_with("/usr/") {
        out.push(OsString::from("--ro-bind"));
        out.push(input.exec.as_os_str().to_os_string());
        out.push(input.exec.as_os_str().to_os_string());
    }

    out.push(OsString::from("--chdir"));
    out.push(OsString::from(SANDBOX_MODULE_HOME));
    out.push(OsString::from("--"));
    out.push(input.exec.as_os_str().to_os_string());
    for arg in &input.args {
        out.push(OsString::from(arg));
    }

    out
}

/// Build the golden `systemd-run --user --scope` argument vector wrapping `inner_program` and
/// `inner_args` (excluding the `systemd-run` binary path itself).
///
/// ```
/// use std::ffi::OsString;
/// use std::path::Path;
/// use ouro_plugin::sandbox::{EffectiveLimits, build_systemd_run_argv};
///
/// let argv = build_systemd_run_argv(
///     EffectiveLimits { memory_mb: 256, tasks: 64 },
///     Path::new("/usr/bin/bwrap"),
///     &[OsString::from("--unshare-all")],
/// );
/// assert_eq!(argv.first().and_then(|s| s.to_str()), Some("--user"));
/// ```
#[must_use]
pub fn build_systemd_run_argv(
    limits: EffectiveLimits,
    inner_program: &Path,
    inner_args: &[OsString],
) -> Vec<OsString> {
    let mut out = Vec::with_capacity(12 + inner_args.len());
    out.push(OsString::from("--user"));
    out.push(OsString::from("--scope"));
    out.push(OsString::from("--quiet"));
    out.push(OsString::from("--collect"));
    out.push(OsString::from("-p"));
    out.push(OsString::from(format!("MemoryMax={}M", limits.memory_mb)));
    out.push(OsString::from("-p"));
    out.push(OsString::from("MemorySwapMax=0"));
    out.push(OsString::from("-p"));
    out.push(OsString::from(format!("TasksMax={}", limits.tasks)));
    out.push(OsString::from("--"));
    out.push(inner_program.as_os_str().to_os_string());
    out.extend(inner_args.iter().cloned());
    out
}

/// Build the golden `xdg-dbus-proxy --filter` argument vector for allow-listed `dbus.talk`
/// names (API 1.0: `org.mpris.MediaPlayer2.*`).
///
/// ```
/// use std::path::Path;
/// use ouro_plugin::sandbox::build_dbus_proxy_argv;
///
/// let argv = build_dbus_proxy_argv(
///     3,
///     "unix:path=/var/tmp/bus",
///     Path::new("/var/tmp/proxy"),
///     &["org.mpris.MediaPlayer2.*"],
/// ).expect("valid mpris talk");
/// assert!(argv.iter().any(|a| a == "--filter"));
/// ```
pub fn build_dbus_proxy_argv(
    sync_fd: RawFd,
    session_address: &str,
    socket_path: &Path,
    dbus_talk_names: &[&str],
) -> Result<Vec<OsString>, CapRejection> {
    for name in dbus_talk_names {
        validate_dbus_talk(name)?;
    }
    let mut out = Vec::with_capacity(4 + dbus_talk_names.len() * 4);
    out.push(OsString::from(format!("--fd={sync_fd}")));
    out.push(OsString::from(session_address));
    out.push(socket_path.as_os_str().to_os_string());
    out.push(OsString::from("--filter"));
    for name in dbus_talk_names {
        out.push(OsString::from(format!("--see={name}")));
        out.push(OsString::from(format!(
            "--call={name}=org.mpris.MediaPlayer2.*@/org/mpris/MediaPlayer2"
        )));
        out.push(OsString::from(format!(
            "--call={name}=org.mpris.MediaPlayer2.Player.*@/org/mpris/MediaPlayer2"
        )));
        out.push(OsString::from(format!(
            "--call={name}=org.freedesktop.DBus.Properties.*@/org/mpris/MediaPlayer2"
        )));
        out.push(OsString::from(format!(
            "--broadcast={name}=org.freedesktop.DBus.Properties.PropertiesChanged@/org/mpris/MediaPlayer2"
        )));
    }
    Ok(out)
}

/// Sanitize a sandbox argument vector for `tracing::trace!`, stripping `--setenv` values so
/// only paths/flags and environment variable names are logged (CORE-008 §6).
///
/// Returns `(sanitized_argv, env_names)`.
///
/// ```
/// use std::ffi::OsString;
/// use ouro_plugin::sandbox::sanitize_argv_for_trace;
///
/// let argv = vec![
///     OsString::from("--setenv"),
///     OsString::from("LANG"),
///     OsString::from("en_US.UTF-8"),
/// ];
/// let (sanitized, names) = sanitize_argv_for_trace(&argv);
/// assert_eq!(names, vec!["LANG".to_owned()]);
/// assert!(!sanitized.iter().any(|s| s == "en_US.UTF-8"));
/// ```
#[must_use]
pub fn sanitize_argv_for_trace(argv: &[OsString]) -> (Vec<String>, Vec<String>) {
    let mut sanitized = Vec::with_capacity(argv.len());
    let mut env_names = Vec::new();
    let mut i = 0;
    while let Some(arg) = argv.get(i) {
        if arg == "--setenv"
            && let Some(name) = argv.get(i + 1)
            && argv.get(i + 2).is_some()
        {
            let name_str = name.to_string_lossy().into_owned();
            env_names.push(name_str.clone());
            sanitized.push("--setenv".to_owned());
            sanitized.push(name_str);
            sanitized.push("<redacted>".to_owned());
            i += 3;
            continue;
        }
        sanitized.push(arg.to_string_lossy().into_owned());
        i += 1;
    }
    (sanitized, env_names)
}
