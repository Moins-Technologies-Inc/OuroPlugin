//! Built-in and external [`Host`] runtime, pure lifecycle state machine, update stream,
//! discovery integration, and counters (CORE-008 Slices 2 & 4).

mod counters;
mod external;
mod queue;
mod runner;
mod state;
mod updates;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
use ouro_ipc::Bus;
use ouro_runtime::error::Trace;
use ouro_runtime::{Exec, SendError, Serial};

use crate::config::PluginConfig;
use crate::error::{PluginError, Reason, Status};
use crate::manifest::{API, ModuleId};
use crate::module::{Entry, HostEvent};
use crate::view::{Action, NodeId, ViewLimits};

pub use counters::HostMetricsSnapshot;
pub use state::{LifecycleAction, LifecycleEvent, LifecycleMachine, RestartPolicy};
pub use updates::{HostUpdate, UpdateStream, Updates};

use counters::HostCounters;
use external::ExternalSlot;
use queue::{OwnedAction, QueueMsg};
use runner::{ModuleSlot, QueueState, RunnerEnv, SharedSlot};
use updates::UpdatePublisher;

/// Static serial-queue label for a built-in module (`"mod.<id>"` for known built-ins, or the
/// static id string without leaking memory).
fn serial_queue_name(id: &ModuleId) -> &'static str {
    match id.as_str() {
        "power" => "mod.power",
        "audio" => "mod.audio",
        "network" => "mod.network",
        "bluetooth" => "mod.bluetooth",
        "media" => "mod.media",
        "user-switch" => "mod.user-switch",
        "notifications" => "mod.notifications",
        "display" => "mod.display",
        "gpu" => "mod.gpu",
        _ => id.as_static_str().unwrap_or("mod.builtin"),
    }
}

fn open_default_store() -> Result<Arc<Store>, PluginError> {
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .map_err(|err| {
            tracing::error!(error = %err, key = "plugin", "failed to build default config registry");
            PluginError::Config {
                key: "plugin",
                trace: Trace::capture(),
            }
        })?;
    let dirs = ConfigDirs {
        config_dir: None,
        share_dir: PathBuf::from("/nonexistent-ouro-plugin-share"),
        etc_dir: PathBuf::from("/nonexistent-ouro-plugin-etc"),
        runtime_dir: None,
        hostname: None,
        env: Vec::new(),
        overrides: Vec::new(),
    };
    let opts = OpenOptions::user(ouro_config::app_name!("ouro-plugin"), dirs);
    let (store, _warnings) = Store::open(&opts, &registry).map_err(|err| {
        tracing::error!(error = %err, key = "plugin", "failed to open default config store");
        PluginError::Config {
            key: "plugin",
            trace: Trace::capture(),
        }
    })?;
    Ok(Arc::new(store))
}

pub(crate) struct RegisteredModule {
    pub(crate) entry: &'static Entry,
    shared: Arc<SharedSlot>,
    queue: Arc<Serial<QueueMsg>>,
}

/// Built-in and external module host managing per-module bounded `Exec::serial` queues, crash
/// isolation, restart backoff, `--section` alias resolution, external `module.toml` discovery,
/// capability grants, and view-tree update publication (CORE-008).
///
/// ```
/// use ouro_ipc::{Bus, BusKind, IpcConfig};
/// use ouro_plugin::{Entry, Host, PluginConfig};
/// use ouro_runtime::{AppInfo, AppKind, exec, init};
///
/// let rt = init(AppInfo {
///     name: "host-doc",
///     version: "0.1.0",
///     kind: AppKind::Test,
/// })
/// .expect("runtime init");
/// let ex = exec().expect("exec");
/// let bus = Bus::lazy(
///     &ex,
///     BusKind::Address("unix:path=/nonexistent-doc.sock".to_owned()),
///     &IpcConfig::default(),
/// );
/// let mut host = Host::new(&ex, &bus, &PluginConfig::default(), &[]).expect("host");
/// assert_eq!(host.resolve_alias("unknown"), None);
/// host.shutdown();
/// let _ = rt.shutdown();
/// ```
pub struct Host {
    pub(crate) modules: BTreeMap<ModuleId, RegisteredModule>,
    pub(crate) external: BTreeMap<ModuleId, ExternalSlot>,
    pub(crate) aliases: HashMap<String, ModuleId>,
    pub(crate) cfg: PluginConfig,
    pub(crate) exec: Exec,
    pub(crate) writable_store: Option<Store>,
    updates: Updates,
    publisher: UpdatePublisher,
    counters: Arc<HostCounters>,
    visible: AtomicBool,
    shut_down: bool,
}

impl Host {
    /// Construct a new [`Host`] with a default in-memory configuration [`Store`].
    pub fn new(
        ex: &Exec,
        bus: &Bus,
        cfg: &PluginConfig,
        builtins: &'static [Entry],
    ) -> Result<Self, PluginError> {
        let store = open_default_store()?;
        Self::with_store(ex, bus, store, cfg, builtins)
    }

    /// Construct a new [`Host`] sharing an already-opened [`Store`].
    pub fn with_store(
        ex: &Exec,
        bus: &Bus,
        store: Arc<Store>,
        cfg: &PluginConfig,
        builtins: &'static [Entry],
    ) -> Result<Self, PluginError> {
        let (updates, publisher) = Updates::new();
        let counters = Arc::new(HostCounters::default());
        let policy = RestartPolicy::from_config(cfg);
        let queue_capacity_usize = usize::try_from(*cfg.queue_capacity()).unwrap_or(64).max(1);
        let queue_capacity = NonZeroUsize::new(queue_capacity_usize).unwrap_or(NonZeroUsize::MIN);
        let env = RunnerEnv {
            exec: ex.clone(),
            bus: bus.clone(),
            store,
            publisher: publisher.clone(),
            counters: Arc::clone(&counters),
            view_limits: ViewLimits::for_builtin(*cfg.max_nodes(), *cfg.max_view_bytes()),
            builtin_budget_ms: *cfg.builtin_budget_ms(),
            dispatch: tracing::dispatcher::get_default(Clone::clone),
        };

        let mut aliases = HashMap::new();
        let mut initial_slots: Vec<(&'static Entry, Arc<SharedSlot>, ModuleSlot, bool)> =
            Vec::with_capacity(builtins.len());

        for entry in builtins {
            let id = entry.manifest.id.clone();
            aliases.insert(id.as_str().to_owned(), id.clone());
            for alias in entry.manifest.aliases.iter() {
                aliases
                    .entry(alias.as_ref().to_owned())
                    .or_insert_with(|| id.clone());
            }

            let api_mismatch = if entry.manifest.api.is_compatible_with(API) {
                None
            } else {
                Some(Reason::ApiMismatch {
                    required: entry.manifest.api,
                    host: API,
                })
            };

            let in_enabled = cfg.enabled().iter().any(|s| s == id.as_str());
            let in_disabled = cfg.disabled().iter().any(|s| s == id.as_str());
            // `disabled` always wins over `enabled`.
            let should_start = api_mismatch.is_none() && in_enabled && !in_disabled;

            let initial_status = if let Some(reason) = api_mismatch.clone() {
                Status::Disabled(reason)
            } else if should_start {
                Status::Starting
            } else {
                Status::Disabled(Reason::UserDisabled)
            };

            let shared = Arc::new(SharedSlot::new(
                id.clone(),
                initial_status,
                queue_capacity_usize,
            ));
            let slot = ModuleSlot::new(
                entry,
                Arc::clone(&shared),
                policy.clone(),
                should_start,
                api_mismatch,
            );
            initial_slots.push((entry, shared, slot, should_start));
        }

        let mut modules = BTreeMap::new();
        let mut to_start: Vec<(ModuleId, Arc<Serial<QueueMsg>>)> = Vec::new();

        if *cfg.queue_per_module() {
            for (entry, shared, slot, should_start) in initial_slots {
                let id = entry.manifest.id.clone();
                let mut map = BTreeMap::new();
                map.insert(id.clone(), slot);
                let state = QueueState {
                    env: env.clone(),
                    slots: map,
                };
                let queue = Arc::new(ex.serial(
                    serial_queue_name(&id),
                    queue_capacity,
                    state,
                    QueueState::on_batch,
                ));
                shared.bind_queue(&queue);
                if should_start {
                    to_start.push((id.clone(), Arc::clone(&queue)));
                }
                modules.insert(
                    id,
                    RegisteredModule {
                        entry,
                        shared,
                        queue,
                    },
                );
            }
        } else {
            let mut map = BTreeMap::new();
            let mut shared_entries = Vec::with_capacity(initial_slots.len());
            for (entry, shared, slot, should_start) in initial_slots {
                let id = entry.manifest.id.clone();
                map.insert(id.clone(), slot);
                shared_entries.push((id, entry, shared, should_start));
            }
            let state = QueueState { env, slots: map };
            let shared_queue =
                Arc::new(ex.serial("modules", queue_capacity, state, QueueState::on_batch));
            for (id, entry, shared, should_start) in shared_entries {
                shared.bind_queue(&shared_queue);
                if should_start {
                    to_start.push((id.clone(), Arc::clone(&shared_queue)));
                }
                modules.insert(
                    id,
                    RegisteredModule {
                        entry,
                        shared,
                        queue: Arc::clone(&shared_queue),
                    },
                );
            }
        }

        for (id, queue) in to_start {
            if let Err(err) = queue.try_send(QueueMsg::Start { module: id.clone() }) {
                tracing::warn!(module = %id, error = %err, "failed to enqueue initial built-in start");
            }
        }

        tracing::info!(
            builtin = modules.len(),
            external = 0usize,
            invalid = 0usize,
            "discovery summary"
        );

        Ok(Self {
            modules,
            external: BTreeMap::new(),
            aliases,
            cfg: cfg.clone(),
            exec: ex.clone(),
            writable_store: None,
            updates,
            publisher,
            counters,
            visible: AtomicBool::new(true),
            shut_down: false,
        })
    }

    /// Enable or disable a registered built-in or discovered external module.
    pub fn set_enabled(&mut self, id: &ModuleId, on: bool) -> Result<(), PluginError> {
        let Some(reg) = self.modules.get(id) else {
            if self.external.contains_key(id) {
                return self.set_external_enabled(id, on);
            }
            return Err(PluginError::NotFound {
                module: id.clone(),
                trace: Trace::capture(),
            });
        };

        if on && !reg.entry.manifest.api.is_compatible_with(API) {
            return Err(PluginError::ApiMismatch {
                module: id.clone(),
                required: reg.entry.manifest.api,
                host: API,
                trace: Trace::capture(),
            });
        }

        let msg = if on {
            QueueMsg::Enable { module: id.clone() }
        } else {
            QueueMsg::Disable {
                module: id.clone(),
                reason: Reason::UserDisabled,
            }
        };

        match reg.queue.try_send(msg) {
            Ok(()) => Ok(()),
            Err(SendError::Full(_)) => {
                self.counters.inc_queue_full();
                Err(PluginError::Busy { module: id.clone() })
            }
            Err(SendError::Gone(_)) => Err(PluginError::Runtime {
                what: "serial queue gone",
                trace: Trace::capture(),
            }),
        }
    }

    /// Dispatch a user [`Action`] to `id` on `node`.
    ///
    /// Returns [`PluginError::Busy`] when the module's bounded serial queue is full, or
    /// [`PluginError::Disabled`] when the module is currently disabled.
    pub fn invoke(
        &self,
        id: &ModuleId,
        node: NodeId,
        action: Action<'_>,
    ) -> Result<(), PluginError> {
        let reg = self.modules.get(id).ok_or_else(|| PluginError::NotFound {
            module: id.clone(),
            trace: Trace::capture(),
        })?;

        if let Status::Disabled(reason) = reg.shared.status_snapshot() {
            return Err(PluginError::Disabled {
                module: id.clone(),
                reason,
            });
        }

        let msg = QueueMsg::Invoke {
            module: id.clone(),
            node,
            action: OwnedAction::from_borrowed(action),
        };

        match reg.queue.try_send(msg) {
            Ok(()) => Ok(()),
            Err(SendError::Full(_)) => {
                self.counters.inc_queue_full();
                reg.shared.warn_queue_full_rate_limited(
                    reg.shared.dropped_events.load(Ordering::Acquire),
                );
                Err(PluginError::Busy { module: id.clone() })
            }
            Err(SendError::Gone(_)) => Err(PluginError::Runtime {
                what: "serial queue gone",
                trace: Trace::capture(),
            }),
        }
    }

    /// Dispatch a [`HostEvent`] to a specific registered module.
    ///
    /// If the module's bounded queue is full, increments `plugin.queue_full` and marks
    /// `resync_pending` so the module receives one [`HostEvent::Resync`] before subsequent events.
    pub fn dispatch_event(&self, id: &ModuleId, event: HostEvent) -> Result<(), PluginError> {
        let reg = self.modules.get(id).ok_or_else(|| PluginError::NotFound {
            module: id.clone(),
            trace: Trace::capture(),
        })?;

        match reg.queue.try_send(QueueMsg::Event {
            module: id.clone(),
            event,
        }) {
            Ok(()) => Ok(()),
            Err(SendError::Full(_)) => {
                self.counters.inc_queue_full();
                reg.shared.mark_event_dropped();
                Err(PluginError::Busy { module: id.clone() })
            }
            Err(SendError::Gone(_)) => Err(PluginError::Runtime {
                what: "serial queue gone",
                trace: Trace::capture(),
            }),
        }
    }

    /// Propagate host visibility (`true` = visible, `false` = hidden) to all registered built-ins
    /// so modules can pause watchers and achieve zero wakeups while hidden.
    pub fn set_visible(&self, visible: bool) {
        self.visible.store(visible, Ordering::Release);
        for (id, reg) in &self.modules {
            if matches!(reg.shared.status_snapshot(), Status::Disabled(_)) {
                continue;
            }
            if let Err(SendError::Full(_)) = reg.queue.try_send(QueueMsg::Event {
                module: id.clone(),
                event: HostEvent::Visibility(visible),
            }) {
                self.counters.inc_queue_full();
                reg.shared.mark_event_dropped();
            }
        }
    }

    /// Notify the host that a D-Bus well-known `name` changed owner (`NameOwnerChanged`).
    ///
    /// Any module currently in [`Status::Degraded`] retries `start()`; running modules receive a
    /// [`HostEvent::BusSignal`] notification.
    pub fn notify_name_owner_changed(&self, _name: &str) {
        for (id, reg) in &self.modules {
            match reg.shared.status_snapshot() {
                Status::Degraded(_) => {
                    if let Err(err) = reg
                        .queue
                        .try_send(QueueMsg::BackendAvailable { module: id.clone() })
                    {
                        tracing::warn!(module = %id, error = %err, "failed to enqueue degraded retry");
                    }
                }
                Status::Running => {
                    let ev = HostEvent::BusSignal {
                        interface: Cow::Borrowed("org.freedesktop.DBus"),
                        member: Cow::Borrowed("NameOwnerChanged"),
                    };
                    if let Err(SendError::Full(_)) = reg.queue.try_send(QueueMsg::Event {
                        module: id.clone(),
                        event: ev,
                    }) {
                        self.counters.inc_queue_full();
                        reg.shared.mark_event_dropped();
                    }
                }
                Status::Starting | Status::Crashed { .. } | Status::Disabled(_) => {}
            }
        }
    }

    /// Borrow the host's [`Updates`] publication channel (`futures_core::Stream` of
    /// `(ModuleId, Arc<ViewTree>, Status)`).
    #[must_use]
    pub const fn updates(&self) -> &Updates {
        &self.updates
    }

    /// Snapshot the current [`Status`] of every registered built-in and external module.
    pub fn status(&self) -> impl Iterator<Item = (ModuleId, Status)> + '_ {
        self.modules
            .iter()
            .map(|(id, reg)| (id.clone(), reg.shared.status_snapshot()))
            .chain(
                self.external
                    .iter()
                    .map(|(id, slot)| (id.clone(), slot.status.clone())),
            )
    }

    /// Look up the current [`Status`] of a single registered built-in or external module.
    #[must_use]
    pub fn status_of(&self, id: &ModuleId) -> Option<Status> {
        if let Some(reg) = self.modules.get(id) {
            return Some(reg.shared.status_snapshot());
        }
        self.external.get(id).map(|slot| slot.status.clone())
    }

    /// Resolve a canonical module id or legacy `--section` alias to its [`ModuleId`].
    #[must_use]
    pub fn resolve_alias(&self, name: &str) -> Option<&ModuleId> {
        self.aliases.get(name)
    }

    /// Return a snapshot of host runtime counters (`plugin.restarts`, `plugin.coalesced_invokes`,
    /// `plugin.queue_full`, and over-budget call counts).
    #[must_use]
    pub fn metrics(&self) -> HostMetricsSnapshot {
        self.counters.snapshot()
    }

    /// Stop all running built-in modules, drop serial queues, and close update streams.
    pub fn shutdown(&mut self) {
        if self.shut_down {
            return;
        }
        self.shut_down = true;
        for (id, reg) in &self.modules {
            if let Err(err) = reg.queue.try_send(QueueMsg::Disable {
                module: id.clone(),
                reason: Reason::UserDisabled,
            }) {
                tracing::debug!(module = %id, error = %err, "queue already closed during host shutdown");
            }
        }
        self.modules.clear();
        self.external.clear();
        self.publisher.close();
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.shutdown();
    }
}
