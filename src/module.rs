//! Built-in [`Module`] trait, host context [`Ctx`], [`Deps`], [`Entry`], and [`HostEvent`]
//! (CORE-008 Slice 1).

use std::borrow::Cow;

use ouro_config::Store;
use ouro_ipc::Bus;
use ouro_runtime::Exec;

use crate::error::ModuleError;
use crate::manifest::Manifest;
use crate::view::{Action, NodeId, ViewBuilder};

/// Severity of a user-visible host notice emitted via [`Ctx::notice`].
///
/// ```
/// use ouro_plugin::NoticeLevel;
///
/// assert_ne!(NoticeLevel::Info, NoticeLevel::Error);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeLevel {
    /// Informational notice.
    Info,
    /// Non-fatal warning.
    Warning,
    /// Error notice.
    Error,
}

/// Host-delivered lifecycle and backend events passed to [`Module::event`].
///
/// ```
/// use ouro_plugin::HostEvent;
///
/// assert_eq!(HostEvent::Resync, HostEvent::Resync);
/// assert_eq!(HostEvent::Visibility(false), HostEvent::Visibility(false));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    /// Module's serial queue overflowed; module should re-read its backend state.
    Resync,
    /// Host visibility changed (`true` = visible, `false` = hidden so watchers may pause).
    Visibility(bool),
    /// Module configuration was reloaded.
    ConfigChanged,
    /// D-Bus signal or backend change forwarded by the host.
    BusSignal {
        /// D-Bus interface name.
        interface: Cow<'static, str>,
        /// D-Bus signal member name.
        member: Cow<'static, str>,
    },
}

/// Shared host dependencies passed to [`Entry::make`] when constructing a built-in module.
pub struct Deps<'a> {
    exec: &'a Exec,
    bus: &'a Bus,
    config: &'a Store,
}

impl<'a> Deps<'a> {
    /// Create a [`Deps`] bundle borrowing the host's executor, D-Bus facade, and config store.
    #[must_use]
    pub const fn new(exec: &'a Exec, bus: &'a Bus, config: &'a Store) -> Self {
        Self { exec, bus, config }
    }

    /// Borrow the shared process-wide [`Exec`].
    #[must_use]
    pub const fn exec(&self) -> &'a Exec {
        self.exec
    }

    /// Borrow the shared [`Bus`] facade.
    #[must_use]
    pub const fn bus(&self) -> &'a Bus {
        self.bus
    }

    /// Borrow the configuration [`Store`].
    #[must_use]
    pub const fn config(&self) -> &'a Store {
        self.config
    }
}

/// Per-call host context passed to [`Module::start`], [`Module::invoke`], and [`Module::event`].
///
/// Exposes the shared [`Exec`], [`Bus`], and [`Store`], plus host callbacks for requesting a
/// redraw or posting a user-visible notice.
pub struct Ctx<'h> {
    exec: &'h Exec,
    bus: &'h Bus,
    config: &'h Store,
    on_redraw: &'h mut dyn FnMut(),
    on_notice: &'h mut dyn FnMut(NoticeLevel, &str),
}

impl<'h> Ctx<'h> {
    /// Construct a host context with explicit redraw and notice callbacks.
    pub fn new(
        exec: &'h Exec,
        bus: &'h Bus,
        config: &'h Store,
        on_redraw: &'h mut dyn FnMut(),
        on_notice: &'h mut dyn FnMut(NoticeLevel, &str),
    ) -> Self {
        Self {
            exec,
            bus,
            config,
            on_redraw,
            on_notice,
        }
    }

    /// Borrow the process-wide [`Exec`] (CPU work goes to `Exec::cpu` / `Exec::cpu_map`).
    #[must_use]
    pub const fn exec(&self) -> &'h Exec {
        self.exec
    }

    /// Borrow the shared [`Bus`] facade.
    #[must_use]
    pub const fn bus(&self) -> &'h Bus {
        self.bus
    }

    /// Borrow the configuration [`Store`].
    #[must_use]
    pub const fn config(&self) -> &'h Store {
        self.config
    }

    /// Request that the host re-run [`Module::view`] and publish an updated view tree.
    pub fn request_redraw(&mut self) {
        (self.on_redraw)();
    }

    /// Emit a user-visible notice through the host UI.
    pub fn notice(&mut self, level: NoticeLevel, text: &str) {
        (self.on_notice)(level, text);
    }
}

/// The only trait in `ouro-plugin`, implemented by every built-in module.
pub trait Module: Send {
    /// Return this module's static manifest.
    fn manifest(&self) -> &Manifest;

    /// Start the module; may subscribe to backend events via [`Ctx::bus`].
    fn start(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ModuleError>;

    /// Populate the declarative view tree. Must not perform I/O or block.
    fn view(&self, out: &mut ViewBuilder<'_>);

    /// Handle a user interaction on `node`.
    fn invoke(
        &mut self,
        node: NodeId,
        action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError>;

    /// Handle a host lifecycle or backend event.
    fn event(&mut self, ev: &HostEvent, ctx: &mut Ctx<'_>) -> Result<(), ModuleError>;

    /// Stop the module and release any subscriptions or handles.
    fn stop(&mut self);
}

/// Static registration entry for a built-in module, produced by [`crate::modules!`].
pub struct Entry {
    /// Static manifest of the built-in module.
    pub manifest: &'static Manifest,
    /// Constructor creating a fresh module instance.
    pub make: fn(&Deps<'_>) -> Result<Box<dyn Module>, ModuleError>,
}
