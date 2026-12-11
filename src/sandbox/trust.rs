//! Host sandbox binary trust verification (`bwrap`, `xdg-dbus-proxy`, `systemd-run`) and
//! `plugin.sandbox` policy resolution (CORE-008 §1, §5).

use std::ffi::CString;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, openat2};
use rustix::io::Errno;

use crate::config::{PluginConfig, SandboxPolicy};
use crate::error::{PluginError, Reason};
use crate::manifest::ModuleId;

/// Reason a configured host sandbox binary (`bwrap`, `xdg-dbus-proxy`, `systemd-run`) failed
/// trust verification.
///
/// ```
/// use std::path::Path;
/// use ouro_plugin::sandbox::{HostBinaryRejection, verify_host_binary};
///
/// assert!(matches!(
///     verify_host_binary(Path::new("relative/bwrap")),
///     Err(HostBinaryRejection::NotAbsolute { .. })
/// ));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostBinaryRejection {
    /// Configured binary path is not absolute.
    NotAbsolute {
        /// Configured path.
        path: PathBuf,
    },
    /// Path is a symlink, directory, or non-regular file (or traversed a symlink).
    NotRegular {
        /// Configured path.
        path: PathBuf,
        /// Static description of the observed file type.
        kind: &'static str,
    },
    /// Binary is not owned by the required uid (`root`, uid 0, in production).
    NotRootOwned {
        /// Configured path.
        path: PathBuf,
        /// Observed owner uid.
        uid: u32,
    },
    /// Binary is group-writable or world-writable (`mode & 0o022 != 0`).
    WritableByGroupOrOther {
        /// Configured path.
        path: PathBuf,
        /// Observed permission bits (`mode & 0o7777`).
        mode: u32,
    },
    /// Binary has no execute bit set (`mode & 0o111 == 0`).
    NotExecutable {
        /// Configured path.
        path: PathBuf,
        /// Observed permission bits (`mode & 0o7777`).
        mode: u32,
    },
    /// Binary could not be opened or inspected on the filesystem.
    Io {
        /// Configured path.
        path: PathBuf,
        /// Static operation detail.
        detail: &'static str,
    },
}

impl fmt::Display for HostBinaryRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute { path } => {
                write!(f, "host binary {} must be an absolute path", path.display())
            }
            Self::NotRegular { path, kind } => {
                write!(
                    f,
                    "host binary {} must be a regular file (found {kind})",
                    path.display()
                )
            }
            Self::NotRootOwned { path, uid } => {
                write!(
                    f,
                    "host binary {} must be root-owned (found uid {uid})",
                    path.display()
                )
            }
            Self::WritableByGroupOrOther { path, mode } => {
                write!(
                    f,
                    "host binary {} must not be group/other-writable (mode {mode:04o})",
                    path.display()
                )
            }
            Self::NotExecutable { path, mode } => {
                write!(
                    f,
                    "host binary {} is not executable (mode {mode:04o})",
                    path.display()
                )
            }
            Self::Io { path, detail } => {
                write!(f, "host binary {} unavailable: {detail}", path.display())
            }
        }
    }
}

impl std::error::Error for HostBinaryRejection {}

/// Resolved execution mode for an external `spawn` module.
///
/// ```
/// use ouro_plugin::sandbox::SandboxMode;
///
/// assert_ne!(SandboxMode::Sandboxed, SandboxMode::UnsandboxedTrusted);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// Module runs inside bubblewrap + `systemd-run --user --scope`.
    Sandboxed,
    /// Module is in `plugin.trusted`, `plugin.sandbox = off`, and opted out of sandboxing.
    UnsandboxedTrusted,
}

/// Verify that a host sandbox binary (`plugin.bwrap_path`, `plugin.dbus_proxy_path`,
/// `plugin.systemd_run_path`) is absolute, regular (with zero symlink components via
/// `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`), root-owned (`uid == 0`),
/// not group/other-writable (`mode & 0o022 == 0`), and executable (`mode & 0o111 != 0`).
///
/// ```
/// use std::path::Path;
/// use ouro_plugin::sandbox::verify_host_binary;
///
/// assert!(verify_host_binary(Path::new("/usr/bin/bwrap")).is_ok());
/// ```
pub fn verify_host_binary(path: &Path) -> Result<(), HostBinaryRejection> {
    verify_host_binary_with_owner(path, 0)
}

/// Verify a host binary with an explicit expected owner uid.
///
/// Production code always calls [`verify_host_binary`] (`expected_uid = 0`); this variant
/// exists for hermetic tests that point `plugin.systemd_run_path` at a user-owned recording
/// stub.
///
/// ```
/// use std::path::Path;
/// use ouro_plugin::sandbox::verify_host_binary_with_owner;
///
/// assert!(verify_host_binary_with_owner(Path::new("/usr/bin/bwrap"), 0).is_ok());
/// ```
pub fn verify_host_binary_with_owner(
    path: &Path,
    expected_uid: u32,
) -> Result<(), HostBinaryRejection> {
    if !path.is_absolute() {
        return Err(HostBinaryRejection::NotAbsolute {
            path: path.to_path_buf(),
        });
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|err| {
        tracing::debug!(error = %err, "host binary path contains NUL byte");
        HostBinaryRejection::Io {
            path: path.to_path_buf(),
            detail: "path contains NUL byte",
        }
    })?;

    let fd = openat2(
        rustix::fs::CWD,
        &c_path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|err| match err {
        Errno::LOOP => HostBinaryRejection::NotRegular {
            path: path.to_path_buf(),
            kind: "symlink",
        },
        Errno::NOENT => HostBinaryRejection::Io {
            path: path.to_path_buf(),
            detail: "binary not found",
        },
        Errno::NOTDIR => HostBinaryRejection::NotRegular {
            path: path.to_path_buf(),
            kind: "non-directory parent component",
        },
        other => {
            tracing::debug!(path = %path.display(), error = %other, "openat2 failed on host binary");
            HostBinaryRejection::Io {
                path: path.to_path_buf(),
                detail: "failed to open host binary",
            }
        }
    })?;

    let st = fstat(&fd).map_err(|err| {
        tracing::debug!(path = %path.display(), error = %err, "fstat failed on host binary");
        HostBinaryRejection::Io {
            path: path.to_path_buf(),
            detail: "failed to stat host binary",
        }
    })?;

    let ftype = FileType::from_raw_mode(st.st_mode);
    if ftype != FileType::RegularFile {
        let kind = match ftype {
            FileType::Symlink => "symlink",
            FileType::Directory => "directory",
            FileType::Fifo => "fifo",
            FileType::Socket => "socket",
            FileType::CharacterDevice => "char device",
            FileType::BlockDevice => "block device",
            _ => "non-regular file",
        };
        return Err(HostBinaryRejection::NotRegular {
            path: path.to_path_buf(),
            kind,
        });
    }

    if st.st_uid != expected_uid {
        return Err(HostBinaryRejection::NotRootOwned {
            path: path.to_path_buf(),
            uid: st.st_uid,
        });
    }

    let perm = st.st_mode & 0o7777;
    if perm & 0o022 != 0 {
        return Err(HostBinaryRejection::WritableByGroupOrOther {
            path: path.to_path_buf(),
            mode: perm,
        });
    }
    if perm & 0o111 == 0 {
        return Err(HostBinaryRejection::NotExecutable {
            path: path.to_path_buf(),
            mode: perm,
        });
    }

    Ok(())
}

/// Resolve whether `id` runs sandboxed or unsandboxed under `cfg.sandbox()`.
///
/// `SandboxPolicy::Off` is honoured ONLY for ids listed in `plugin.trusted` and is refused
/// for untrusted ids. Trusted ids may still opt into the sandbox with `[sandbox] enabled = true`.
///
/// ```
/// use ouro_plugin::{ModuleId, PluginConfig};
/// use ouro_plugin::sandbox::{SandboxMode, resolve_sandbox_mode};
///
/// let cfg = PluginConfig::default();
/// let id = ModuleId::from_static("casa");
/// assert_eq!(
///     resolve_sandbox_mode(&cfg, &id, false).expect("required policy"),
///     SandboxMode::Sandboxed
/// );
/// ```
pub fn resolve_sandbox_mode(
    cfg: &PluginConfig,
    id: &ModuleId,
    manifest_sandbox_enabled: bool,
) -> Result<SandboxMode, PluginError> {
    let is_trusted = cfg.trusted().iter().any(|t| t == id.as_str());
    match *cfg.sandbox() {
        SandboxPolicy::Required => Ok(SandboxMode::Sandboxed),
        SandboxPolicy::Off => {
            if !is_trusted {
                tracing::warn!(
                    module = %id,
                    "refused plugin.sandbox=off for untrusted module id"
                );
                return Err(PluginError::Disabled {
                    module: id.clone(),
                    reason: Reason::SandboxFailed {
                        detail: "plugin.sandbox=off is only permitted for trusted module ids"
                            .to_owned(),
                    },
                });
            }
            if manifest_sandbox_enabled {
                Ok(SandboxMode::Sandboxed)
            } else {
                Ok(SandboxMode::UnsandboxedTrusted)
            }
        }
    }
}
