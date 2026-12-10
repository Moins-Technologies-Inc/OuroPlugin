//! Capability parsing, allow-list-first and deny-list validation, `fs.data` safety checks,
//! and `dbus.talk` 1.0 allow-list enforcement (CORE-008 Slice 4).

mod fs_ro;

use std::ffi::{CString, OsStr};
use std::fmt;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, PathBuf};

use ouro_runtime::error::Trace;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, mkdirat, openat2, statat};
use rustix::io::Errno;

use crate::config::PluginConfig;
use crate::manifest::{Capability, ModuleId};

pub use fs_ro::{BUILTIN_DENY_LIST, ValidatedFsRo, expand_path, normalize_lexical};

/// Mandatory plain-English warning displayed when granting [`Capability::Net`] (CORE-008 §1).
pub const NET_GRANT_WARNING: &str = "network access, including local services of other programs \
     (X11/Xwayland abstract sockets, @/tmp/.X11-unix/X*, while Xwayland runs)";

/// Process path and uid environment used for hermetic capability and manifest validation.
///
/// ```
/// use std::path::PathBuf;
/// use ouro_plugin::PathEnv;
///
/// let env = PathEnv::for_home(PathBuf::from("/tmp/fake-home"));
/// assert_eq!(env.xdg_config_home, PathBuf::from("/tmp/fake-home/.config"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEnv {
    /// User home directory (`$HOME`).
    pub home: PathBuf,
    /// XDG config directory (`$XDG_CONFIG_HOME`, default `$HOME/.config`).
    pub xdg_config_home: PathBuf,
    /// XDG data directory (`$XDG_DATA_HOME`, default `$HOME/.local/share`).
    pub xdg_data_home: PathBuf,
    /// Expected effective user id (`geteuid()`).
    pub euid: u32,
}

impl PathEnv {
    /// Capture the current process's `$HOME`, `$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, and `euid`.
    #[must_use]
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("/nonexistent"), PathBuf::from);
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map_or_else(|| home.join(".config"), PathBuf::from);
        let xdg_data_home = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map_or_else(|| home.join(".local/share"), PathBuf::from);
        let euid = rustix::process::geteuid().as_raw();
        Self {
            home,
            xdg_config_home,
            xdg_data_home,
            euid,
        }
    }

    /// Construct a hermetic [`PathEnv`] rooted at `home` using the current process's `euid`.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use ouro_plugin::PathEnv;
    ///
    /// let env = PathEnv::for_home(PathBuf::from("/tmp/demo"));
    /// assert_eq!(env.xdg_data_home, PathBuf::from("/tmp/demo/.local/share"));
    /// ```
    #[must_use]
    pub fn for_home(home: PathBuf) -> Self {
        let xdg_config_home = home.join(".config");
        let xdg_data_home = home.join(".local/share");
        let euid = rustix::process::geteuid().as_raw();
        Self {
            home,
            xdg_config_home,
            xdg_data_home,
            euid,
        }
    }
}

/// Reason a capability string or path was refused by the API 1.0 validator.
///
/// ```
/// use ouro_plugin::{CapRejection, parse_capability};
///
/// assert!(matches!(
///     parse_capability("dbus.session"),
///     Err(CapRejection::NonGrantable { .. })
/// ));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapRejection {
    /// Capability is explicitly non-grantable in API 1.0 (`dbus.session`, `dbus.system`,
    /// `fs.rw:*`, `ui.secret-input`).
    NonGrantable {
        /// Raw capability token.
        cap: String,
    },
    /// Unknown or malformed capability string.
    Unknown {
        /// Raw capability token.
        cap: String,
    },
    /// `fs.ro` path is empty, relative, non-UTF-8, or contains a NUL byte.
    FsRoInvalidPath {
        /// Static description of the violated rule.
        detail: &'static str,
    },
    /// `fs.ro` path is too broad (`$HOME`, `~/.config`, `~/.local`, `~/.local/share`, `~/.cache`, `/`).
    FsRoBroadPath {
        /// Normalized path that was refused.
        path: PathBuf,
    },
    /// `fs.ro` path lies outside every allowed root.
    FsRoOutsideAllowedRoots {
        /// Normalized path that was refused.
        path: PathBuf,
    },
    /// `fs.ro` path equals, contains, or lies inside a deny-listed protected location.
    FsRoDenied {
        /// Normalized path that was refused.
        path: PathBuf,
        /// Matching deny-list rule.
        rule: String,
    },
    /// `fs.ro` path traversed or resolved to a symlink (`openat2(RESOLVE_NO_SYMLINKS)`).
    FsRoSymlink {
        /// Path that contained a symlink component.
        path: PathBuf,
    },
    /// `fs.ro` path could not be opened or verified on the filesystem.
    FsRoIo {
        /// Path being verified.
        path: PathBuf,
        /// Static operation detail.
        detail: &'static str,
    },
    /// `fs.data` directory is a symlink, wrong owner, wrong file type, or has loose permissions.
    FsDataUnsafe {
        /// Target data directory path.
        path: PathBuf,
        /// Static description of the violated safety invariant.
        detail: &'static str,
    },
    /// `dbus.talk:<name>` target is not on the API 1.0 allow-list (`org.mpris.MediaPlayer2.*`).
    DbusTalkNotAllowed {
        /// Requested D-Bus well-known name pattern.
        name: String,
    },
}

impl fmt::Display for CapRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonGrantable { cap } => {
                write!(f, "uses a permission not supported in API 1.0: {cap}")
            }
            Self::Unknown { cap } => write!(f, "unknown capability: {cap}"),
            Self::FsRoInvalidPath { detail } => write!(f, "invalid fs.ro path: {detail}"),
            Self::FsRoBroadPath { path } => {
                write!(f, "cannot share {}: protected location", path.display())
            }
            Self::FsRoOutsideAllowedRoots { path } => {
                write!(f, "cannot share {}: outside allowed roots", path.display())
            }
            Self::FsRoDenied { path, .. } => {
                write!(f, "cannot share {}: protected location", path.display())
            }
            Self::FsRoSymlink { path } => {
                write!(
                    f,
                    "cannot share {}: symlinked location refused",
                    path.display()
                )
            }
            Self::FsRoIo { path, detail } => {
                write!(f, "cannot share {}: {detail}", path.display())
            }
            Self::FsDataUnsafe { path, detail } => {
                write!(
                    f,
                    "module data folder is not safe ({}): {detail}",
                    path.display()
                )
            }
            Self::DbusTalkNotAllowed { name } => {
                write!(f, "cannot grant bus access to {name}")
            }
        }
    }
}

impl std::error::Error for CapRejection {}

/// Parse a manifest or CLI capability string into a [`Capability`], refusing non-grantable
/// API 1.0 capabilities (`dbus.session`, `dbus.system`, `fs.rw:*`, `ui.secret-input`).
///
/// ```
/// use ouro_plugin::{Capability, parse_capability};
///
/// assert_eq!(parse_capability("net"), Ok(Capability::Net));
/// assert!(parse_capability("dbus.system").is_err());
/// ```
pub fn parse_capability(raw: &str) -> Result<Capability, CapRejection> {
    match raw {
        "host.open-page" => Ok(Capability::HostOpenPage),
        "host.notice" => Ok(Capability::HostNotice),
        "host.attention" => Ok(Capability::HostAttention),
        "host.privileged-request" => Ok(Capability::HostPrivilegedRequest),
        "ui.quick-tile" => Ok(Capability::UiQuickTile),
        "ui.page" => Ok(Capability::UiPage),
        "net" => Ok(Capability::Net),
        "fs.data" => Ok(Capability::FsData),
        "dbus.session" | "dbus.system" | "ui.secret-input" | "fs.rw" => {
            Err(CapRejection::NonGrantable {
                cap: raw.to_owned(),
            })
        }
        other => {
            if other.starts_with("fs.rw:") {
                return Err(CapRejection::NonGrantable {
                    cap: other.to_owned(),
                });
            }
            if let Some(path) = other.strip_prefix("fs.ro:") {
                if path.is_empty() {
                    return Err(CapRejection::FsRoInvalidPath {
                        detail: "fs.ro path must not be empty",
                    });
                }
                return Ok(Capability::FsRo(path.to_owned().into()));
            }
            if let Some(name) = other.strip_prefix("dbus.talk:") {
                if name.is_empty() {
                    return Err(CapRejection::DbusTalkNotAllowed {
                        name: String::new(),
                    });
                }
                return Ok(Capability::DbusTalk(name.to_owned().into()));
            }
            Err(CapRejection::Unknown {
                cap: other.to_owned(),
            })
        }
    }
}

/// Validate a `dbus.talk:<name>` target against the API 1.0 allow-list
/// (`org.mpris.MediaPlayer2.*`).
///
/// ```
/// use ouro_plugin::validate_dbus_talk;
///
/// assert!(validate_dbus_talk("org.mpris.MediaPlayer2.*").is_ok());
/// assert!(validate_dbus_talk("org.freedesktop.systemd1.Manager").is_err());
/// ```
pub fn validate_dbus_talk(name: &str) -> Result<(), CapRejection> {
    const PREFIX: &str = "org.mpris.MediaPlayer2.";
    const MAX_DBUS_NAME_LEN: usize = 255;
    if name.len() > MAX_DBUS_NAME_LEN {
        return Err(CapRejection::DbusTalkNotAllowed {
            name: name.to_owned(),
        });
    }
    let Some(suffix) = name.strip_prefix(PREFIX) else {
        return Err(CapRejection::DbusTalkNotAllowed {
            name: name.to_owned(),
        });
    };
    if suffix == "*" {
        return Ok(());
    }
    if suffix.is_empty() {
        return Err(CapRejection::DbusTalkNotAllowed {
            name: name.to_owned(),
        });
    }
    for segment in suffix.split('.') {
        let Some(&first) = segment.as_bytes().first() else {
            return Err(CapRejection::DbusTalkNotAllowed {
                name: name.to_owned(),
            });
        };
        if first.is_ascii_digit() {
            return Err(CapRejection::DbusTalkNotAllowed {
                name: name.to_owned(),
            });
        }
        let valid_chars = segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if !valid_chars {
            return Err(CapRejection::DbusTalkNotAllowed {
                name: name.to_owned(),
            });
        }
    }
    Ok(())
}

/// Validator enforcing API 1.0 capability rules against a [`PluginConfig`] and [`PathEnv`].
///
/// ```
/// use std::path::PathBuf;
/// use ouro_plugin::{Capability, CapabilityValidator, ModuleId, PathEnv, PluginConfig};
///
/// let cfg = PluginConfig::default();
/// let env = PathEnv::for_home(PathBuf::from("/tmp/fake-home"));
/// let v = CapabilityValidator::new(&cfg, env);
/// let id = ModuleId::from_static("casa");
/// assert!(v.validate_capability(&id, &Capability::HostNotice).is_ok());
/// assert!(v.validate_capability(&id, &Capability::UiSecretInput).is_err());
/// ```
#[derive(Debug, Clone)]
pub struct CapabilityValidator<'a> {
    cfg: &'a PluginConfig,
    env: PathEnv,
}

impl<'a> CapabilityValidator<'a> {
    /// Construct a new validator bound to `cfg` and `env`.
    #[must_use]
    pub const fn new(cfg: &'a PluginConfig, env: PathEnv) -> Self {
        Self { cfg, env }
    }

    /// Borrow the validator's [`PathEnv`].
    #[must_use]
    pub const fn env(&self) -> &PathEnv {
        &self.env
    }

    /// Validate a single [`Capability`] for `id` at grant time.
    pub fn validate_capability(&self, id: &ModuleId, cap: &Capability) -> Result<(), CapRejection> {
        match cap {
            Capability::UiSecretInput => Err(CapRejection::NonGrantable {
                cap: cap.to_string(),
            }),
            Capability::HostOpenPage
            | Capability::HostNotice
            | Capability::HostAttention
            | Capability::HostPrivilegedRequest
            | Capability::UiQuickTile
            | Capability::UiPage
            | Capability::Net
            | Capability::FsData => Ok(()),
            Capability::FsRo(raw) => self.validate_fs_ro(id, raw, false).map(|_| ()),
            Capability::DbusTalk(name) => validate_dbus_talk(name),
        }
    }

    /// Validate an `fs.ro:<path>` string for `id`.
    ///
    /// When `require_exists` is `true` (spawn-time re-validation), a missing target is also
    /// refused.
    pub fn validate_fs_ro(
        &self,
        id: &ModuleId,
        raw_path: &str,
        require_exists: bool,
    ) -> Result<ValidatedFsRo, CapRejection> {
        fs_ro::validate_fs_ro(self.cfg, &self.env, id, raw_path, require_exists)
    }

    /// Validate an `fs.ro` path supplied as an [`OsStr`], rejecting non-UTF-8 bytes.
    pub fn validate_fs_ro_os(
        &self,
        id: &ModuleId,
        raw_path: &OsStr,
        require_exists: bool,
    ) -> Result<ValidatedFsRo, CapRejection> {
        let Some(utf8) = raw_path.to_str() else {
            return Err(CapRejection::FsRoInvalidPath {
                detail: "path must be valid UTF-8",
            });
        };
        self.validate_fs_ro(id, utf8, require_exists)
    }

    /// Create (if absent, mode `0700`) and verify the module's private `fs.data` directory
    /// (`$XDG_DATA_HOME/ouro/module-data/<id>`) using `fstatat(AT_SYMLINK_NOFOLLOW)`, owner
    /// check (`st_uid == euid`), and strict `0700` permissions.
    pub fn prepare_fs_data(&self, id: &ModuleId) -> Result<PathBuf, CapRejection> {
        let parent_path = self.env.xdg_data_home.join("ouro").join("module-data");
        let target_path = parent_path.join(id.as_str());

        let Some(norm_parent) = fs_ro::normalize_lexical(&parent_path) else {
            return Err(CapRejection::FsDataUnsafe {
                path: target_path,
                detail: "module-data parent path must be absolute",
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
            tracing::debug!(error = %err, "openat2 failed on root directory");
            CapRejection::FsDataUnsafe {
                path: target_path.clone(),
                detail: "failed to open root directory",
            }
        })?;

        for comp in norm_parent.components() {
            match comp {
                Component::RootDir => {}
                Component::Normal(seg) => {
                    let seg_c = CString::new(seg.as_bytes()).map_err(|err| {
                        tracing::debug!(error = %err, "module-data parent component contains NUL");
                        CapRejection::FsDataUnsafe {
                            path: target_path.clone(),
                            detail: "parent path contains NUL byte",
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
                                    tracing::debug!(
                                        path = %parent_path.display(),
                                        error = %err,
                                        "mkdirat failed while creating module-data parent"
                                    );
                                    return Err(CapRejection::FsDataUnsafe {
                                        path: target_path,
                                        detail: "failed to create module-data parent directory",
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
                                tracing::debug!(
                                    path = %parent_path.display(),
                                    error = %err,
                                    "openat2 failed on created module-data parent"
                                );
                                CapRejection::FsDataUnsafe {
                                    path: target_path.clone(),
                                    detail: if err == Errno::LOOP {
                                        "module-data parent contains a symlink"
                                    } else {
                                        "failed to open module-data parent directory"
                                    },
                                }
                            })?
                        }
                        Err(err) => {
                            tracing::debug!(
                                path = %parent_path.display(),
                                error = %err,
                                "openat2 failed on module-data parent"
                            );
                            return Err(CapRejection::FsDataUnsafe {
                                path: target_path,
                                detail: if err == Errno::LOOP {
                                    "module-data parent contains a symlink"
                                } else if err == Errno::NOTDIR {
                                    "module-data parent is not a directory"
                                } else {
                                    "failed to open module-data parent directory"
                                },
                            });
                        }
                    };
                }
                _ => {
                    return Err(CapRejection::FsDataUnsafe {
                        path: target_path,
                        detail: "module-data parent path is invalid",
                    });
                }
            }
        }
        let parent_fd = cur_fd;

        let name_c = CString::new(id.as_str()).map_err(|err| {
            tracing::debug!(error = %err, "module id contains NUL");
            CapRejection::FsDataUnsafe {
                path: target_path.clone(),
                detail: "module id contains NUL byte",
            }
        })?;

        match mkdirat(parent_fd.as_fd(), &name_c, Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err) => {
                tracing::debug!(path = %target_path.display(), error = %err, "mkdirat failed");
                return Err(CapRejection::FsDataUnsafe {
                    path: target_path,
                    detail: "failed to create module data directory",
                });
            }
        }

        let st = statat(parent_fd.as_fd(), &name_c, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
            tracing::debug!(path = %target_path.display(), error = %err, "statat failed");
            CapRejection::FsDataUnsafe {
                path: target_path.clone(),
                detail: "failed to stat module data directory",
            }
        })?;

        let ftype = FileType::from_raw_mode(st.st_mode);
        if ftype == FileType::Symlink {
            return Err(CapRejection::FsDataUnsafe {
                path: target_path,
                detail: "module data directory must not be a symlink",
            });
        }
        if ftype != FileType::Directory {
            return Err(CapRejection::FsDataUnsafe {
                path: target_path,
                detail: "module data path is not a directory",
            });
        }
        if st.st_uid != self.env.euid {
            return Err(CapRejection::FsDataUnsafe {
                path: target_path,
                detail: "module data directory is not owned by the current user",
            });
        }
        let perm = st.st_mode & 0o7777;
        if perm != 0o700 {
            return Err(CapRejection::FsDataUnsafe {
                path: target_path,
                detail: "module data directory permissions must be 0700",
            });
        }

        Ok(target_path)
    }
}

pub(crate) fn cap_rejection_to_plugin_error(
    module: ModuleId,
    err: &CapRejection,
) -> crate::error::PluginError {
    tracing::warn!(module = %module, error = %err, "refused capability");
    crate::error::PluginError::InvalidCapability {
        module,
        detail: err.to_string(),
        trace: Trace::capture(),
    }
}
