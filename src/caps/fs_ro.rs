//! Allow-list-first, bidirectional deny-list, and `openat2(RESOLVE_NO_SYMLINKS)` path
//! validation for `fs.ro:<path>` (CORE-008 §1).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use rustix::io::Errno;

use super::{CapRejection, PathEnv};
use crate::config::PluginConfig;
use crate::manifest::ModuleId;

/// Built-in deny-list of protected `$HOME`-relative paths that may NEVER be shared via `fs.ro`
/// (CORE-008 §1, never shrinkable).
pub const BUILTIN_DENY_LIST: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".pki",
    ".local/share/keyrings",
    ".password-store",
    ".config/Bitwarden",
    ".config/Bitwarden CLI",
    ".mozilla",
    ".config/vivaldi",
    ".config/chromium",
    ".config/google-chrome",
    ".config/BraveSoftware",
    ".var",
    ".config/ouro",
    ".local/share/ouro",
    ".config/systemd",
    ".config/autostart",
    ".config/environment.d",
    ".local/share/applications",
    ".config/hypr",
    ".config/fish",
    ".local/share/fish",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".netrc",
    ".aws",
    ".kube",
    ".docker",
    ".config/gh",
    ".cargo/credentials.toml",
    ".hermes",
    ".config/hermes",
    ".cloudflared",
    ".config/rclone",
    ".config/onedrive",
    ".local/share/onedrive",
    ".config/Code",
    ".vscode",
    ".vscode-oss",
    ".config/spotify-player",
    ".cache/spotify-player",
    ".thunderbird",
    ".config/Mullvad VPN",
    ".config/mailcraft",
    ".local/share/mailcraft",
    "dev",
];

/// Validated `fs.ro:<path>` target ready for grant storage or sandbox binding.
///
/// ```
/// use std::path::PathBuf;
/// use ouro_plugin::ValidatedFsRo;
///
/// let v = ValidatedFsRo {
///     requested: "~/Documents/demo".to_owned(),
///     canonical: PathBuf::from("/var/tmp/demo-home/Documents/demo"),
/// };
/// assert_eq!(v.requested, "~/Documents/demo");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFsRo {
    /// Original capability path string from the manifest or CLI.
    pub requested: String,
    /// Lexically normalized, symlink-free absolute path.
    pub canonical: PathBuf,
}

/// Expand leading `~`, `$HOME`, `$XDG_CONFIG_HOME`, or `$XDG_DATA_HOME` using `env`.
///
/// ```
/// use std::path::PathBuf;
/// use ouro_plugin::{PathEnv, expand_path};
///
/// let env = PathEnv::for_home(PathBuf::from("/tmp/u"));
/// assert_eq!(expand_path("~/Documents", &env), PathBuf::from("/tmp/u/Documents"));
/// assert_eq!(
///     expand_path("$XDG_CONFIG_HOME/casa", &env),
///     PathBuf::from("/tmp/u/.config/casa")
/// );
/// ```
#[must_use]
pub fn expand_path(raw: &str, env: &PathEnv) -> PathBuf {
    if raw == "~" {
        return env.home.clone();
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && !rest.starts_with('/')
    {
        return env.home.join(rest);
    }
    if raw == "$HOME" {
        return env.home.clone();
    }
    if let Some(rest) = raw.strip_prefix("$HOME/")
        && !rest.starts_with('/')
    {
        return env.home.join(rest);
    }
    if raw == "$XDG_CONFIG_HOME" {
        return env.xdg_config_home.clone();
    }
    if let Some(rest) = raw.strip_prefix("$XDG_CONFIG_HOME/")
        && !rest.starts_with('/')
    {
        return env.xdg_config_home.join(rest);
    }
    if raw == "$XDG_DATA_HOME" {
        return env.xdg_data_home.clone();
    }
    if let Some(rest) = raw.strip_prefix("$XDG_DATA_HOME/")
        && !rest.starts_with('/')
    {
        return env.xdg_data_home.join(rest);
    }
    PathBuf::from(raw)
}

/// Lexically normalize an absolute [`Path`], resolving `.`, `..`, and trailing slashes without
/// touching the filesystem. Returns `None` if `path` is not absolute.
///
/// ```
/// use std::path::{Path, PathBuf};
/// use ouro_plugin::normalize_lexical;
///
/// assert_eq!(
///     normalize_lexical(Path::new("/var/tmp/demo-home/.config/ouro/..")),
///     Some(PathBuf::from("/var/tmp/demo-home/.config"))
/// );
/// assert_eq!(normalize_lexical(Path::new("relative/path")), None);
/// ```
#[must_use]
pub fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
            Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        out.push(Path::new("/"));
    }
    Some(out)
}

fn forbidden_broad_paths(env: &PathEnv) -> Vec<PathBuf> {
    let mut broad = vec![
        PathBuf::from("/"),
        env.home.clone(),
        env.home.join(".config"),
        env.home.join(".local"),
        env.home.join(".local/share"),
        env.home.join(".cache"),
        env.xdg_config_home.clone(),
        env.xdg_data_home.clone(),
    ];
    broad
        .drain(..)
        .filter_map(|p| normalize_lexical(&p))
        .collect()
}

fn allowed_roots(cfg: &PluginConfig, env: &PathEnv, id: &ModuleId) -> Vec<PathBuf> {
    let mut roots = vec![
        env.xdg_config_home.join(id.as_str()),
        env.xdg_config_home.join(format!("ouro-{}", id.as_str())),
        env.xdg_data_home.join(id.as_str()),
        env.home.join("Documents"),
        env.home.join("Pictures"),
        env.home.join("Music"),
        env.home.join("Videos"),
        PathBuf::from("/usr/share"),
    ];
    for extra in cfg.sandbox_ro_roots_extra() {
        if let Some(s) = extra.to_str() {
            roots.push(expand_path(s, env));
        } else {
            roots.push(extra.clone());
        }
    }
    roots
        .drain(..)
        .filter_map(|p| normalize_lexical(&p))
        .collect()
}

fn deny_list_entries(cfg: &PluginConfig, env: &PathEnv) -> Vec<(PathBuf, String)> {
    let mut denied = Vec::with_capacity(BUILTIN_DENY_LIST.len() + cfg.sandbox_deny_extra().len());
    for rel in BUILTIN_DENY_LIST {
        if let Some(norm) = normalize_lexical(&env.home.join(rel)) {
            denied.push((norm, format!("~/{rel}")));
        }
        if let Some(sub) = rel.strip_prefix(".config/")
            && let Some(norm) = normalize_lexical(&env.xdg_config_home.join(sub))
        {
            denied.push((norm, format!("$XDG_CONFIG_HOME/{sub}")));
        }
        if let Some(sub) = rel.strip_prefix(".local/share/")
            && let Some(norm) = normalize_lexical(&env.xdg_data_home.join(sub))
        {
            denied.push((norm, format!("$XDG_DATA_HOME/{sub}")));
        }
    }
    for extra in cfg.sandbox_deny_extra() {
        let expanded = extra
            .to_str()
            .map_or_else(|| extra.clone(), |s| expand_path(s, env));
        if let Some(norm) = normalize_lexical(&expanded) {
            denied.push((norm, extra.display().to_string()));
        }
    }
    denied
}

fn matches_history_pattern(path: &Path, home: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home) else {
        return false;
    };
    let mut comps = rel.components();
    let Some(Component::Normal(first)) = comps.next() else {
        return false;
    };
    if let Some(name) = first.to_str()
        && name.starts_with('.')
        && name.ends_with("_history")
    {
        return true;
    }
    false
}

/// Verify via `openat2(O_PATH | O_CLOEXEC, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` that
/// no component of `canonical` (or, if `require_exists == false` and the leaf does not yet exist,
/// no existing ancestor) is a symlink.
fn verify_no_symlinks(canonical: &Path, require_exists: bool) -> Result<(), CapRejection> {
    let open_no_symlinks = |p: &Path| -> Result<(), Errno> {
        let c = CString::new(p.as_os_str().as_bytes()).map_err(|err| {
            tracing::debug!(error = %err, "fs.ro path contains NUL byte");
            Errno::INVAL
        })?;
        openat2(
            rustix::fs::CWD,
            &c,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map(|_fd| ())
    };

    match open_no_symlinks(canonical) {
        Ok(()) => Ok(()),
        Err(Errno::LOOP) => Err(CapRejection::FsRoSymlink {
            path: canonical.to_path_buf(),
        }),
        Err(Errno::NOENT) if !require_exists => {
            // Walk up to the nearest existing ancestor and verify zero symlinks along it.
            let mut cur = canonical.parent();
            while let Some(ancestor) = cur {
                match open_no_symlinks(ancestor) {
                    Ok(()) => return Ok(()),
                    Err(Errno::LOOP) => {
                        return Err(CapRejection::FsRoSymlink {
                            path: canonical.to_path_buf(),
                        });
                    }
                    Err(Errno::NOENT) => {
                        cur = ancestor.parent();
                    }
                    Err(_) => {
                        return Err(CapRejection::FsRoIo {
                            path: canonical.to_path_buf(),
                            detail: "failed to verify ancestor path",
                        });
                    }
                }
            }
            Ok(())
        }
        Err(Errno::NOENT) => Err(CapRejection::FsRoIo {
            path: canonical.to_path_buf(),
            detail: "path does not exist",
        }),
        Err(_) => Err(CapRejection::FsRoIo {
            path: canonical.to_path_buf(),
            detail: "failed to verify path without symlinks",
        }),
    }
}

pub(crate) fn validate_fs_ro(
    cfg: &PluginConfig,
    env: &PathEnv,
    id: &ModuleId,
    raw_path: &str,
    require_exists: bool,
) -> Result<ValidatedFsRo, CapRejection> {
    if raw_path.is_empty() {
        return Err(CapRejection::FsRoInvalidPath {
            detail: "path must not be empty",
        });
    }
    if raw_path.as_bytes().contains(&0) {
        return Err(CapRejection::FsRoInvalidPath {
            detail: "path must not contain NUL bytes",
        });
    }

    let expanded = expand_path(raw_path, env);
    let Some(canonical) = normalize_lexical(&expanded) else {
        return Err(CapRejection::FsRoInvalidPath {
            detail: "path must be absolute after ~/$XDG_* expansion",
        });
    };

    // 1. Always refuse overly broad roots regardless of `sandbox_ro_roots_extra`.
    let broad = forbidden_broad_paths(env);
    if broad.iter().any(|b| b == &canonical) {
        return Err(CapRejection::FsRoBroadPath { path: canonical });
    }

    // 2. Allow-list FIRST: path must lie under an allowed root (component-wise `starts_with`).
    let roots = allowed_roots(cfg, env, id);
    if !roots.iter().any(|root| canonical.starts_with(root)) {
        return Err(CapRejection::FsRoOutsideAllowedRoots { path: canonical });
    }

    // 3. Bidirectional canonical prefix match against built-in deny-list + `sandbox_deny_extra`.
    if let Some(norm_home) = normalize_lexical(&env.home)
        && matches_history_pattern(&canonical, &norm_home)
    {
        return Err(CapRejection::FsRoDenied {
            path: canonical,
            rule: "~/.*_history".to_owned(),
        });
    }
    for (denied, rule) in deny_list_entries(cfg, env) {
        if canonical.starts_with(&denied) || denied.starts_with(&canonical) {
            return Err(CapRejection::FsRoDenied {
                path: canonical,
                rule,
            });
        }
    }

    // 4. Kernel-enforced `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` walk.
    verify_no_symlinks(&canonical, require_exists)?;

    Ok(ValidatedFsRo {
        requested: raw_path.to_owned(),
        canonical,
    })
}
