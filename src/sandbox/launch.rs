//! Spawn-time `fs.ro` re-validation, `ouro_runtime::ProcessSpec` assembly, trace-safe argv
//! logging, and [`SandboxLauncher`] (CORE-008 Slice 5, E14).

use std::ffi::OsString;
use std::os::fd::{OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::Duration;

use ouro_runtime::error::Trace;
use ouro_runtime::{Exec, FdMap, ProcessSpec, Signal};

use super::argv::{
    BwrapArgsInput, MODULE_IPC_FD, build_bwrap_argv, build_systemd_run_argv,
    compute_effective_limits, sanitize_argv_for_trace,
};
use super::proxy::{DbusProxy, kill_and_reap};
use super::trust::{
    SandboxMode, resolve_sandbox_mode, verify_host_binary, verify_host_binary_with_owner,
};
use crate::caps::{CapabilityValidator, PathEnv, validate_dbus_talk};
use crate::config::PluginConfig;
use crate::error::{PluginError, Reason};
use crate::manifest::{Capability, Manifest, Source, Transport, validate_exec_path};

/// Parameters required to launch an external `spawn` module.
#[derive(Debug)]
pub struct LaunchRequest<'a> {
    /// Validated external module manifest.
    pub manifest: &'a Manifest,
    /// Capabilities granted to this module.
    pub granted: &'a [Capability],
    /// Hermetic path and uid environment.
    pub env: &'a PathEnv,
    /// Optional runtime directory for `xdg-dbus-proxy` sockets (defaults to `$XDG_RUNTIME_DIR`).
    pub runtime_dir: Option<&'a Path>,
    /// Optional upstream session D-Bus address (defaults to `$DBUS_SESSION_BUS_ADDRESS`).
    pub session_bus_address: Option<&'a str>,
    /// Optional host `LANG` value (defaults to `$LANG`; validated against `[A-Za-z0-9_.@-]+`).
    pub host_lang: Option<&'a str>,
    /// Child end of the host-module p2p socketpair, mapped to fd 3 in the spawned process.
    pub module_fd: OwnedFd,
}

/// Inspectable pre-spawn process specification produced by [`SandboxLauncher::prepare_process`].
///
/// ```
/// use std::os::fd::OwnedFd;
/// use std::os::unix::net::UnixStream;
/// use std::path::PathBuf;
/// use ouro_plugin::{API, LimitsSpec, Manifest, ModuleId, PathEnv, Placement, PluginConfig, SandboxSpec, Source, Transport};
/// use ouro_plugin::sandbox::{MODULE_IPC_FD, SandboxLauncher};
/// use std::borrow::Cow;
///
/// let manifest = Manifest {
///     id: ModuleId::from_static("demo"),
///     name: Cow::Borrowed("Demo"),
///     version: Cow::Borrowed("0.1.0"),
///     api: API,
///     capabilities: Cow::Borrowed(&[]),
///     placements: Cow::Borrowed(&[Placement::QuickTile]),
///     aliases: Cow::Borrowed(&[]),
///     icon: Cow::Borrowed("application-x-executable"),
///     source: Source::External {
///         exec: PathBuf::from("/usr/bin/true"),
///         args: Vec::new(),
///         transport: Transport::Spawn,
///         bus_name: None,
///         sandbox: SandboxSpec::default(),
///         limits: LimitsSpec::default(),
///         settings: Vec::new(),
///     },
/// };
/// let cfg = PluginConfig::default();
/// let env = PathEnv::for_home(PathBuf::from("/var/tmp/demo-home"));
/// let prepared = SandboxLauncher::new(&cfg)
///     .prepare_process(&manifest, &[], &env, None, None)
///     .expect("prepare");
/// assert_eq!(prepared.target_fd, MODULE_IPC_FD);
/// assert!(prepared.sandboxed);
/// assert_eq!(prepared.parent_death_signal, None);
/// let (a, _b) = UnixStream::pair().expect("pair");
/// let _spec = prepared.into_process_spec(OwnedFd::from(a));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedProcess {
    /// Executable path passed to `ProcessSpec::new`.
    pub program: PathBuf,
    /// Full argument vector passed to `ProcessSpec::args`.
    pub args: Vec<OsString>,
    /// Environment variable names exported to the module (never values).
    pub env_names: Vec<String>,
    /// Whether the module will run inside bubblewrap.
    pub sandboxed: bool,
    /// Parent-death signal requested on `ProcessSpec` (`Some(Signal::KILL)` for trusted
    /// unsandboxed modules; `None` inside `bwrap`, which uses `--die-with-parent`).
    pub parent_death_signal: Option<Signal>,
    /// Child file descriptor number for the p2p socket (`3`).
    pub target_fd: RawFd,
}

impl PreparedProcess {
    /// Convert this prepared launch into an [`ouro_runtime::ProcessSpec`] ready for
    /// [`Exec::spawn_process`].
    #[must_use]
    pub fn into_process_spec(self, module_fd: OwnedFd) -> ProcessSpec {
        let mut spec = ProcessSpec::new(self.program)
            .args(self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .fd(FdMap {
                fd: module_fd,
                target: self.target_fd,
            });
        if !self.sandboxed {
            spec = spec.env("OURO_MODULE_FD", "3");
        }
        if let Some(sig) = self.parent_death_signal {
            spec = spec.parent_death_signal(sig);
        }
        spec
    }
}

/// Running external module child process plus its optional `xdg-dbus-proxy` sidecar.
#[derive(Debug)]
pub struct LaunchedModule {
    child: Child,
    proxy: Option<DbusProxy>,
    sandboxed: bool,
}

impl LaunchedModule {
    /// Borrow the spawned child process handle.
    #[must_use]
    pub const fn child(&self) -> &Child {
        &self.child
    }

    /// Mutably borrow the spawned child process handle.
    #[must_use]
    pub const fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Return the OS process id of the spawned child (`systemd-run`/`bwrap` or unsandboxed module).
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Return whether this module was launched inside the bubblewrap sandbox.
    #[must_use]
    pub const fn is_sandboxed(&self) -> bool {
        self.sandboxed
    }

    /// Return the `xdg-dbus-proxy` process id if a filtered session bus proxy is running.
    #[must_use]
    pub fn proxy_pid(&self) -> Option<u32> {
        self.proxy.as_ref().map(DbusProxy::pid)
    }

    /// Terminate the module process group, reap it, and shut down any `xdg-dbus-proxy`.
    pub fn stop(mut self) {
        kill_and_reap(&mut self.child);
        if let Some(proxy) = self.proxy.take() {
            proxy.stop();
        }
    }
}

/// Launcher enforcing binary trust, `plugin.sandbox` policy, spawn-time `fs.ro` re-validation,
/// `xdg-dbus-proxy` lifecycle, and `ProcessSpec` assembly on [`Exec::spawn_process`].
#[derive(Debug, Clone, Copy)]
pub struct SandboxLauncher<'a> {
    cfg: &'a PluginConfig,
    systemd_run_expected_uid: u32,
}

impl<'a> SandboxLauncher<'a> {
    /// Construct a new production [`SandboxLauncher`] requiring root ownership (`uid == 0`) on
    /// `bwrap`, `xdg-dbus-proxy`, and `systemd-run`.
    #[must_use]
    pub const fn new(cfg: &'a PluginConfig) -> Self {
        Self {
            cfg,
            systemd_run_expected_uid: 0,
        }
    }

    /// Allow a hermetic recording `systemd-run` stub owned by `stub_uid` (for hermetic tests
    /// without touching the live user manager; `bwrap` and `xdg-dbus-proxy` still require root).
    #[must_use]
    pub const fn with_hermetic_systemd_run_stub(mut self, stub_uid: u32) -> Self {
        self.systemd_run_expected_uid = stub_uid;
        self
    }

    /// Validate policy, host binaries, `fs.ro` paths (via `openat2(RESOLVE_NO_SYMLINKS)`), and
    /// `fs.data`, then assemble an inspectable [`PreparedProcess`].
    pub fn prepare_process(
        &self,
        manifest: &Manifest,
        granted: &[Capability],
        env: &PathEnv,
        host_lang: Option<&str>,
        dbus_proxy_socket: Option<&Path>,
    ) -> Result<PreparedProcess, PluginError> {
        let id = &manifest.id;
        let Source::External {
            exec,
            args,
            transport,
            sandbox,
            limits,
            ..
        } = &manifest.source
        else {
            return Err(PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: "cannot launch a built-in module as an external process".to_owned(),
                },
            });
        };

        if *transport != Transport::Spawn {
            return Err(PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: "sandbox launcher only supports spawn transport".to_owned(),
                },
            });
        }

        for cap in manifest.capabilities.iter().chain(granted.iter()) {
            if !cap.is_grantable() {
                return Err(PluginError::InvalidCapability {
                    module: id.clone(),
                    detail: format!("uses a permission not supported in API 1.0: {cap}"),
                    trace: Trace::capture(),
                });
            }
            if let Capability::DbusTalk(name) = cap
                && let Err(err) = validate_dbus_talk(name)
            {
                return Err(PluginError::InvalidCapability {
                    module: id.clone(),
                    detail: err.to_string(),
                    trace: Trace::capture(),
                });
            }
        }

        validate_exec_path(exec, env.euid).map_err(|err| {
            tracing::warn!(module = %id, path = %exec.display(), error = %err, "module exec failed tamper check");
            PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: format!("module executable is not trusted: {err}"),
                },
            }
        })?;

        let mode = resolve_sandbox_mode(self.cfg, id, sandbox.enabled)?;
        if mode == SandboxMode::UnsandboxedTrusted {
            let os_args = args.iter().map(OsString::from).collect();
            return Ok(PreparedProcess {
                program: exec.clone(),
                args: os_args,
                env_names: vec!["OURO_MODULE_FD".to_owned()],
                sandboxed: false,
                parent_death_signal: Some(Signal::KILL),
                target_fd: MODULE_IPC_FD,
            });
        }

        verify_host_binary(self.cfg.bwrap_path()).map_err(|err| {
            tracing::warn!(module = %id, error = %err, "bwrap binary failed trust check");
            PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: format!("sandbox unavailable (bubblewrap): {err}"),
                },
            }
        })?;

        verify_host_binary_with_owner(self.cfg.systemd_run_path(), self.systemd_run_expected_uid)
            .map_err(|err| {
            tracing::warn!(module = %id, error = %err, "systemd-run binary failed trust check");
            PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: format!("sandbox unavailable (systemd-run): {err}"),
                },
            }
        })?;

        let validator = CapabilityValidator::new(self.cfg, env.clone());
        let mut net = false;
        let mut fs_data: Option<PathBuf> = None;
        let mut fs_ro: Vec<PathBuf> = Vec::new();

        for cap in granted {
            match cap {
                Capability::Net => {
                    net = true;
                }
                Capability::FsData => {
                    let dir = validator.prepare_fs_data(id).map_err(|err| {
                        tracing::warn!(module = %id, error = %err, "fs.data verification failed at spawn");
                        PluginError::Disabled {
                            module: id.clone(),
                            reason: Reason::SandboxFailed {
                                detail: err.to_string(),
                            },
                        }
                    })?;
                    fs_data = Some(dir);
                }
                Capability::FsRo(raw) => {
                    // Spawn-time re-validation with `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
                    // and `require_exists = true` (CORE-008 suggestion 2).
                    let validated = validator.validate_fs_ro(id, raw, true).map_err(|err| {
                        tracing::warn!(
                            module = %id,
                            path = raw.as_ref(),
                            error = %err,
                            "fs.ro spawn-time re-validation failed"
                        );
                        PluginError::Disabled {
                            module: id.clone(),
                            reason: Reason::SandboxFailed {
                                detail: format!("cannot share {raw}: {err}"),
                            },
                        }
                    })?;
                    fs_ro.push(validated.canonical);
                }
                _ => {}
            }
        }

        let bwrap_argv = build_bwrap_argv(&BwrapArgsInput {
            exec: exec.clone(),
            args: args.clone(),
            net,
            fs_data,
            fs_ro,
            dbus_proxy_socket: dbus_proxy_socket.map(Path::to_path_buf),
            lang: host_lang.map(str::to_owned),
        });
        let (_, env_names) = sanitize_argv_for_trace(&bwrap_argv);

        let eff_limits = compute_effective_limits(self.cfg, limits);
        let systemd_argv = build_systemd_run_argv(eff_limits, self.cfg.bwrap_path(), &bwrap_argv);

        Ok(PreparedProcess {
            program: self.cfg.systemd_run_path().clone(),
            args: systemd_argv,
            env_names,
            sandboxed: true,
            parent_death_signal: None,
            target_fd: MODULE_IPC_FD,
        })
    }

    /// Start any required `xdg-dbus-proxy`, re-validate `fs.ro`, assemble the [`ProcessSpec`],
    /// trace-log paths and env names only, and spawn on `exec.spawn_process`.
    pub fn launch(
        &self,
        exec: &Exec,
        req: LaunchRequest<'_>,
    ) -> Result<LaunchedModule, PluginError> {
        let id = &req.manifest.id;
        let sandbox_enabled = match &req.manifest.source {
            Source::External { sandbox, .. } => sandbox.enabled,
            Source::Builtin => true,
        };
        let mode = resolve_sandbox_mode(self.cfg, id, sandbox_enabled)?;

        let dbus_talk_names: Vec<&str> = req
            .granted
            .iter()
            .filter_map(|cap| match cap {
                Capability::DbusTalk(name) => Some(name.as_ref()),
                _ => None,
            })
            .collect();

        let handshake_timeout = Duration::from_millis(u64::from(*self.cfg.handshake_timeout_ms()));
        let proxy = if mode == SandboxMode::Sandboxed && !dbus_talk_names.is_empty() {
            let env_runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
            let runtime_dir = req.runtime_dir.or(env_runtime.as_deref()).ok_or_else(|| {
                PluginError::Disabled {
                    module: id.clone(),
                    reason: Reason::SandboxFailed {
                        detail: "XDG_RUNTIME_DIR unavailable for bus filter".to_owned(),
                    },
                }
            })?;
            let env_bus = match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
                Ok(v) if !v.is_empty() => Some(v),
                Ok(_) | Err(std::env::VarError::NotPresent) => None,
                Err(err) => {
                    tracing::debug!(error = %err, "DBUS_SESSION_BUS_ADDRESS is not valid UTF-8");
                    None
                }
            };
            let session_addr = req
                .session_bus_address
                .or(env_bus.as_deref())
                .ok_or_else(|| PluginError::Disabled {
                    module: id.clone(),
                    reason: Reason::SandboxFailed {
                        detail: "DBUS_SESSION_BUS_ADDRESS unavailable for bus filter".to_owned(),
                    },
                })?;
            Some(DbusProxy::start(
                exec,
                self.cfg.dbus_proxy_path(),
                session_addr,
                runtime_dir,
                id,
                &dbus_talk_names,
                handshake_timeout,
            )?)
        } else {
            None
        };

        let env_lang = match std::env::var("LANG") {
            Ok(v) if !v.is_empty() => Some(v),
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(err) => {
                tracing::debug!(error = %err, "LANG is not valid UTF-8");
                None
            }
        };
        let host_lang = req.host_lang.or(env_lang.as_deref());
        let prepared = self.prepare_process(
            req.manifest,
            req.granted,
            req.env,
            host_lang,
            proxy.as_ref().map(DbusProxy::socket_path),
        )?;

        let (sanitized_argv, _) = sanitize_argv_for_trace(&prepared.args);
        tracing::trace!(
            module = %id,
            program = %prepared.program.display(),
            argv = ?sanitized_argv,
            env_names = ?prepared.env_names,
            sandboxed = prepared.sandboxed,
            "launching external module process"
        );

        let sandboxed = prepared.sandboxed;
        let spec = prepared.into_process_spec(req.module_fd);
        let job_name = if sandboxed {
            "ouro-module-sandbox"
        } else {
            "ouro-module-trusted"
        };

        let child = exec
            .spawn_process(job_name, spec)
            .wait_timeout(handshake_timeout)
            .map_err(|err| {
                tracing::warn!(module = %id, error = %err, "module spawn timed out");
                PluginError::Runtime {
                    what: "spawn_process timeout",
                    trace: Trace::capture(),
                }
            })?
            .map_err(|err| {
                tracing::warn!(module = %id, error = %err, "module spawn failed");
                PluginError::Runtime {
                    what: "spawn_process failed",
                    trace: Trace::capture(),
                }
            })?;

        Ok(LaunchedModule {
            child,
            proxy,
            sandboxed,
        })
    }
}
