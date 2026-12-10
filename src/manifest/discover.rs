//! External `module.toml` directory scanning, precedence resolution, and non-polling Linux
//! inotify watching via `ouro_runtime::Exec::watch_fd` (CORE-008 Slice 4).

use std::collections::HashSet;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ouro_runtime::error::Trace;
use ouro_runtime::{Exec, Interest};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::io::Errno;

use super::parse::{ManifestIssue, ManifestWarning, parse_manifest_file};
use super::{Manifest, ModuleId};
use crate::caps::{PathEnv, expand_path};
use crate::config::PluginConfig;
use crate::error::PluginError;

/// Record of a duplicate module id or alias skipped during discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateEntry {
    /// Conflicting module identifier.
    pub id: ModuleId,
    /// Path to the shadowed `module.toml`.
    pub path: PathBuf,
    /// Why this manifest lost precedence (`"built-in wins"` or `"earlier search path wins"`).
    pub reason: &'static str,
}

/// Summary returned by [`crate::Host::discover`] and [`discover_manifests`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveryReport {
    /// Number of compiled-in built-in modules registered on the host.
    pub builtins: usize,
    /// Validated external manifests accepted in search-path order.
    pub discovered: Vec<Manifest>,
    /// External manifests skipped because a built-in or earlier search path won.
    pub duplicates: Vec<DuplicateEntry>,
    /// External manifests refused due to syntax, schema, capability, or `exec` errors.
    pub invalid: Vec<ManifestIssue>,
    /// Non-fatal warnings (such as unknown keys) from accepted manifests.
    pub warnings: Vec<ManifestWarning>,
}

/// Scan `cfg.search_path()` for `*/module.toml` in order, enforcing built-ins-win and
/// first-search-path-wins precedence.
///
/// Broken manifests are recorded in [`DiscoveryReport::invalid`] and never rewritten.
#[must_use]
pub fn discover_manifests(
    cfg: &PluginConfig,
    env: &PathEnv,
    builtin_ids: &HashSet<ModuleId>,
) -> DiscoveryReport {
    let mut report = DiscoveryReport {
        builtins: builtin_ids.len(),
        ..DiscoveryReport::default()
    };

    if !*cfg.external() {
        return report;
    }

    let mut seen_ids: HashSet<ModuleId> = builtin_ids.clone();

    for raw_dir in cfg.search_path() {
        let dir = raw_dir
            .to_str()
            .map_or_else(|| raw_dir.clone(), |s| expand_path(s, env));
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };

        let mut subdirs: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();

        for subdir in subdirs {
            let manifest_path = subdir.join("module.toml");
            if !manifest_path.exists() {
                continue;
            }

            match parse_manifest_file(&manifest_path, cfg, env) {
                Ok(parsed) => {
                    let id = parsed.manifest.id.clone();
                    if builtin_ids.contains(&id) {
                        tracing::warn!(
                            module = %id,
                            path = %manifest_path.display(),
                            "duplicate module id (built-in wins)"
                        );
                        report.duplicates.push(DuplicateEntry {
                            id,
                            path: manifest_path,
                            reason: "built-in wins",
                        });
                        continue;
                    }
                    if !seen_ids.insert(id.clone()) {
                        tracing::warn!(
                            module = %id,
                            path = %manifest_path.display(),
                            "duplicate module id (earlier search path wins)"
                        );
                        report.duplicates.push(DuplicateEntry {
                            id,
                            path: manifest_path,
                            reason: "earlier search path wins",
                        });
                        continue;
                    }
                    report.warnings.extend(parsed.warnings);
                    report.discovered.push(parsed.manifest);
                }
                Err(issue) => {
                    tracing::warn!(
                        path = %issue.path.display(),
                        field = issue.field.as_deref().unwrap_or(""),
                        error = %issue,
                        "refused invalid module.toml"
                    );
                    report.invalid.push(issue);
                }
            }
        }
    }

    tracing::info!(
        builtin = report.builtins,
        external = report.discovered.len(),
        invalid = report.invalid.len(),
        "discovery summary"
    );

    report
}

/// Non-polling Linux inotify watcher over external module search directories, registered on
/// `ouro_runtime::Exec::watch_fd` (CORE-008 §4).
pub struct ManifestWatcher {
    watched_dirs: Vec<PathBuf>,
    dirty: Arc<AtomicBool>,
    _job: ouro_runtime::Job<()>,
}

impl ManifestWatcher {
    /// Start watching every existing directory in `dirs` (plus their immediate subdirectories)
    /// using a non-blocking `CLOEXEC` inotify descriptor registered via [`Exec::watch_fd`].
    pub fn new(ex: &Exec, dirs: &[PathBuf]) -> Result<Self, PluginError> {
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).map_err(|err| {
            tracing::error!(error = %err, "inotify_init1 failed");
            PluginError::Runtime {
                what: "inotify_init1",
                trace: Trace::capture(),
            }
        })?;

        let flags = WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::MOVED_FROM
            | WatchFlags::MOVED_TO
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::ATTRIB;

        let mut watched_dirs = Vec::new();
        for dir in dirs {
            if dir.is_dir() && inotify::add_watch(fd.as_fd(), dir, flags).is_ok() {
                watched_dirs.push(dir.clone());
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.filter_map(Result::ok) {
                        let sub = entry.path();
                        if sub.is_dir() && inotify::add_watch(fd.as_fd(), &sub, flags).is_ok() {
                            watched_dirs.push(sub);
                        }
                    }
                }
            }
        }

        let watch = ex
            .watch_fd("plugin.manifests", fd, Interest::READABLE)
            .map_err(|err| {
                tracing::error!(error = %err, "Exec::watch_fd failed");
                PluginError::Runtime {
                    what: "watch_fd",
                    trace: Trace::capture(),
                }
            })?;

        let dirty = Arc::new(AtomicBool::new(false));
        let dirty_task = Arc::clone(&dirty);

        let job = ex.async_spawn("plugin.manifest_watch", async move {
            while watch.ready().await.is_ok() {
                let drained = drain_inotify_fd(watch.get_ref());
                if drained {
                    dirty_task.store(true, Ordering::Release);
                }
            }
        });

        Ok(Self {
            watched_dirs,
            dirty,
            _job: job,
        })
    }

    /// Number of directories currently registered with inotify.
    #[must_use]
    pub fn watched_count(&self) -> usize {
        self.watched_dirs.len()
    }

    /// Return `true` if at least one inotify event has arrived since the last check, clearing
    /// the dirty flag.
    #[must_use]
    pub fn take_changed(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Block the calling thread until an inotify event arrives or `timeout` elapses (for tests
    /// and synchronous callers).
    #[must_use]
    pub fn wait_event_timeout(&mut self, timeout: Duration) -> bool {
        if self.take_changed() {
            return true;
        }
        let deadline = Instant::now() + timeout;
        let step = Duration::from_millis(10);
        while Instant::now() < deadline {
            if self.take_changed() {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(step));
        }
        self.take_changed()
    }
}

fn drain_inotify_fd(fd: &OwnedFd) -> bool {
    let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
    let mut reader = inotify::Reader::new(fd.as_fd(), &mut buf);
    let mut any = false;
    loop {
        match reader.next() {
            Ok(_ev) => any = true,
            Err(Errno::AGAIN) => return any,
            Err(Errno::INTR) => continue,
            Err(_) => return any,
        }
    }
}
