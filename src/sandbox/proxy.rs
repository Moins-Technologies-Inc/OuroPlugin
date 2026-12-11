//! Per-module `xdg-dbus-proxy --filter` lifecycle management: 0700 socket directory, sync-pipe
//! readiness bounded by `plugin.handshake_timeout_ms`, and clean shutdown on stop (CORE-008 §1).

use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use ouro_runtime::{Exec, FdMap, ProcessSpec, Signal};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, mkdirat, openat2, statat};
use rustix::io::Errno;

use super::argv::{MODULE_IPC_FD, build_dbus_proxy_argv};
use super::trust::verify_host_binary;
use crate::caps::{cap_rejection_to_plugin_error, normalize_lexical};
use crate::error::{PluginError, Reason};
use crate::manifest::ModuleId;

/// Running per-module `xdg-dbus-proxy --filter` process bound to a mode-0700 host directory.
///
/// Closing the internal sync socket (via [`DbusProxy::stop`] or [`Drop`]) signals
/// `xdg-dbus-proxy` to exit cleanly.
#[derive(Debug)]
pub struct DbusProxy {
    child: Child,
    sync_fd: Option<UnixStream>,
    socket_path: PathBuf,
}

impl DbusProxy {
    /// Start a filtered `xdg-dbus-proxy` for `id`, waiting for its readiness write on `--fd=3`
    /// within `handshake_timeout`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use std::time::Duration;
    /// use ouro_plugin::ModuleId;
    /// use ouro_plugin::sandbox::DbusProxy;
    ///
    /// # fn demo(ex: &ouro_runtime::Exec) -> Result<(), ouro_plugin::PluginError> {
    /// let proxy = DbusProxy::start(
    ///     ex,
    ///     Path::new("/usr/bin/xdg-dbus-proxy"),
    ///     "unix:path=/var/tmp/testbus/b",
    ///     Path::new("/var/tmp/demo-run"),
    ///     &ModuleId::from_static("media"),
    ///     &["org.mpris.MediaPlayer2.*"],
    ///     Duration::from_millis(2000),
    /// )?;
    /// assert!(proxy.socket_path().ends_with("bus"));
    /// proxy.stop();
    /// # Ok(())
    /// # }
    /// ```
    pub fn start(
        exec: &Exec,
        proxy_bin: &Path,
        session_address: &str,
        runtime_dir: &Path,
        id: &ModuleId,
        dbus_talk_names: &[&str],
        handshake_timeout: Duration,
    ) -> Result<Self, PluginError> {
        verify_host_binary(proxy_bin).map_err(|err| {
            tracing::warn!(module = %id, error = %err, "xdg-dbus-proxy binary failed trust check");
            PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: format!("sandbox unavailable (xdg-dbus-proxy): {err}"),
                },
            }
        })?;

        let socket_dir = prepare_proxy_dir(runtime_dir, id)?;
        let socket_path = socket_dir.join("bus");
        remove_stale_socket(&socket_path);

        let argv = build_dbus_proxy_argv(
            MODULE_IPC_FD,
            session_address,
            &socket_path,
            dbus_talk_names,
        )
        .map_err(|err| cap_rejection_to_plugin_error(id.clone(), &err))?;

        let (mut parent_sync, child_sync) = UnixStream::pair().map_err(|err| {
            tracing::warn!(module = %id, error = %err, "failed to create dbus-proxy sync pair");
            PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: "bus filter failed to start (sync pair)".to_owned(),
                },
            }
        })?;

        if let Err(err) = parent_sync.set_read_timeout(Some(handshake_timeout)) {
            tracing::warn!(module = %id, error = %err, "failed to set dbus-proxy sync timeout");
            return Err(PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: "bus filter failed to start (sync timeout)".to_owned(),
                },
            });
        }

        let spec = ProcessSpec::new(proxy_bin)
            .args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .fd(FdMap {
                fd: OwnedFd::from(child_sync),
                target: MODULE_IPC_FD,
            })
            .parent_death_signal(Signal::KILL);

        let mut child = exec
            .spawn_process("ouro-dbus-proxy", spec)
            .wait_timeout(handshake_timeout)
            .map_err(|err| {
                tracing::warn!(module = %id, error = %err, "xdg-dbus-proxy spawn timed out");
                PluginError::Disabled {
                    module: id.clone(),
                    reason: Reason::SandboxFailed {
                        detail: "bus filter failed to start (spawn timeout)".to_owned(),
                    },
                }
            })?
            .map_err(|err| {
                tracing::warn!(module = %id, error = %err, "xdg-dbus-proxy spawn failed");
                PluginError::Disabled {
                    module: id.clone(),
                    reason: Reason::SandboxFailed {
                        detail: "bus filter failed to start (spawn error)".to_owned(),
                    },
                }
            })?;

        if let Err(reason) = wait_for_proxy_ready(&mut parent_sync, handshake_timeout) {
            tracing::warn!(module = %id, reason, "xdg-dbus-proxy did not become ready in time");
            drop(parent_sync);
            kill_and_reap(&mut child);
            remove_stale_socket(&socket_path);
            return Err(PluginError::Disabled {
                module: id.clone(),
                reason: Reason::SandboxFailed {
                    detail: format!("bus filter failed to start ({reason})"),
                },
            });
        }

        Ok(Self {
            child,
            sync_fd: Some(parent_sync),
            socket_path,
        })
    }

    /// Host filesystem path of the filtered D-Bus Unix socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Process id of the running `xdg-dbus-proxy` child.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Shut down `xdg-dbus-proxy` cleanly by closing its sync fd, reaping the process, and
    /// removing its socket file.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        // Closing the parent end of `--fd=3` signals `xdg-dbus-proxy` to exit.
        drop(self.sync_fd.take());
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    remove_stale_socket(&self.socket_path);
                    return;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(15)),
                Err(err) => {
                    tracing::debug!(error = %err, "try_wait on xdg-dbus-proxy failed");
                    break;
                }
            }
        }
        kill_and_reap(&mut self.child);
        remove_stale_socket(&self.socket_path);
    }
}

impl Drop for DbusProxy {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn wait_for_proxy_ready(sync: &mut UnixStream, timeout: Duration) -> Result<(), &'static str> {
    let deadline = Instant::now() + timeout;
    let mut byte = [0u8; 1];
    loop {
        match sync.read(&mut byte) {
            Ok(1) => return Ok(()),
            Ok(0) => return Err("proxy exited before ready"),
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                if Instant::now() >= deadline {
                    return Err("readiness timeout");
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                return Err("readiness timeout");
            }
            Err(err) => {
                tracing::debug!(error = %err, "error reading dbus-proxy sync fd");
                return Err("sync pipe error");
            }
        }
    }
}

fn prepare_proxy_dir(runtime_dir: &Path, id: &ModuleId) -> Result<PathBuf, PluginError> {
    let target = runtime_dir.join("ouro").join("modules").join(id.as_str());
    let Some(norm_target) = normalize_lexical(&target) else {
        return Err(PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "proxy runtime directory must be absolute".to_owned(),
            },
        });
    };

    let mut cur_fd = openat2(
        rustix::fs::CWD,
        c"/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|err| {
        tracing::debug!(error = %err, "openat2 failed on / for dbus-proxy dir");
        PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "failed to open root directory for bus filter".to_owned(),
            },
        }
    })?;

    for comp in norm_target.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let seg_c = CString::new(seg.as_bytes()).map_err(|err| {
                    tracing::debug!(error = %err, "proxy dir component contains NUL");
                    PluginError::Disabled {
                        module: id.clone(),
                        reason: Reason::SandboxFailed {
                            detail: "proxy directory path contains NUL".to_owned(),
                        },
                    }
                })?;
                cur_fd = match openat2(
                    cur_fd.as_fd(),
                    &seg_c,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        match mkdirat(cur_fd.as_fd(), &seg_c, Mode::from_bits_truncate(0o700)) {
                            Ok(()) | Err(Errno::EXIST) => {}
                            Err(err) => {
                                tracing::debug!(error = %err, "mkdirat failed for dbus-proxy dir");
                                return Err(PluginError::Disabled {
                                    module: id.clone(),
                                    reason: Reason::SandboxFailed {
                                        detail: "failed to create 0700 bus filter directory"
                                            .to_owned(),
                                    },
                                });
                            }
                        }
                        openat2(
                            cur_fd.as_fd(),
                            &seg_c,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
                        )
                        .map_err(|err| {
                            tracing::debug!(error = %err, "openat2 failed on created proxy dir");
                            PluginError::Disabled {
                                module: id.clone(),
                                reason: Reason::SandboxFailed {
                                    detail: "bus filter directory unsafe or symlinked".to_owned(),
                                },
                            }
                        })?
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "openat2 failed walking proxy dir");
                        return Err(PluginError::Disabled {
                            module: id.clone(),
                            reason: Reason::SandboxFailed {
                                detail: "bus filter directory contains symlink or is unreadable"
                                    .to_owned(),
                            },
                        });
                    }
                };
            }
            _ => {
                return Err(PluginError::Disabled {
                    module: id.clone(),
                    reason: Reason::SandboxFailed {
                        detail: "invalid bus filter directory path".to_owned(),
                    },
                });
            }
        }
    }

    let Some(parent) = norm_target.parent() else {
        return Err(PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "bus filter directory has no parent".to_owned(),
            },
        });
    };
    let parent_c = CString::new(parent.as_os_str().as_bytes()).map_err(|err| {
        tracing::debug!(error = %err, "proxy parent path contains NUL");
        PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "bus filter parent path invalid".to_owned(),
            },
        }
    })?;
    let parent_fd = openat2(
        rustix::fs::CWD,
        &parent_c,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|err| {
        tracing::debug!(error = %err, "openat2 failed on proxy parent");
        PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "bus filter parent directory unsafe".to_owned(),
            },
        }
    })?;
    let leaf_c = CString::new(id.as_str()).map_err(|err| {
        tracing::debug!(error = %err, "module id contains NUL");
        PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "invalid module id".to_owned(),
            },
        }
    })?;
    let st = statat(parent_fd.as_fd(), &leaf_c, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
        tracing::debug!(error = %err, "statat failed on proxy dir");
        PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "failed to stat bus filter directory".to_owned(),
            },
        }
    })?;

    let euid = rustix::process::geteuid().as_raw();
    let perm = st.st_mode & 0o7777;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != euid
        || perm != 0o700
    {
        return Err(PluginError::Disabled {
            module: id.clone(),
            reason: Reason::SandboxFailed {
                detail: "bus filter directory must be a 0700 directory owned by current user"
                    .to_owned(),
            },
        });
    }

    Ok(norm_target)
}

fn remove_stale_socket(path: &Path) {
    if let Err(err) = std::fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        tracing::debug!(path = %path.display(), error = %err, "failed removing stale proxy socket");
    }
}

pub(crate) fn kill_and_reap(child: &mut Child) {
    if let Ok(raw) = i32::try_from(child.id())
        && let Some(pid) = rustix::process::Pid::from_raw(raw)
        && let Err(err) = rustix::process::kill_process_group(pid, Signal::KILL)
    {
        tracing::debug!(pid = child.id(), error = %err, "kill_process_group failed");
    }
    if let Err(err) = child.kill() {
        tracing::debug!(pid = child.id(), error = %err, "child.kill failed");
    }
    if let Err(err) = child.wait() {
        tracing::debug!(pid = child.id(), error = %err, "child.wait failed");
    }
}
