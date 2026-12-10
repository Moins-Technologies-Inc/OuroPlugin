//! Typed, secret-free errors, module status, and failure reasons for `ouro-plugin`
//! (CORE-008, Q2, E227).

use std::time::Instant;

use ouro_runtime::error::Trace;
use thiserror::Error;

use crate::manifest::{ApiVersion, Capability, ModuleId};
use crate::view::NodeId;

/// Specific reason a declarative view tree failed validation.
///
/// ```
/// use ouro_plugin::ViewErrorKind;
///
/// assert_ne!(ViewErrorKind::TooManyNodes, ViewErrorKind::TooLarge);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewErrorKind {
    /// Node count exceeded `plugin.max_nodes`.
    TooManyNodes,
    /// Encoded tree size exceeded `plugin.max_view_bytes`.
    TooLarge,
    /// Two nodes shared the same [`NodeId`].
    DuplicateNodeId,
    /// A node referenced a parent that did not appear earlier in the tree.
    ParentNotBeforeChild,
    /// An external module emitted `TextInput { secret: true }` (forbidden in API 1.0, A7).
    SecretInputNotAllowed,
}

impl std::fmt::Display for ViewErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyNodes => f.write_str("too many view nodes"),
            Self::TooLarge => f.write_str("view tree exceeds byte limit"),
            Self::DuplicateNodeId => f.write_str("duplicate node id"),
            Self::ParentNotBeforeChild => f.write_str("parent node must appear before child"),
            Self::SecretInputNotAllowed => {
                f.write_str("secret text input is only permitted for built-in modules in API 1.0")
            }
        }
    }
}

/// Reason a module is degraded or disabled.
///
/// ```
/// use ouro_plugin::Reason;
///
/// assert_eq!(Reason::UserDisabled, Reason::UserDisabled);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// Explicitly disabled by the user or configuration.
    UserDisabled,
    /// Module API version is incompatible with the host.
    ApiMismatch {
        /// API version required by the module.
        required: ApiVersion,
        /// API version supported by the host.
        host: ApiVersion,
    },
    /// Module exceeded `plugin.max_restarts` within `plugin.restart_window_s`.
    CrashLoop,
    /// Module requires capabilities that have not been granted.
    MissingGrants,
    /// Sandbox setup or re-validation failed.
    SandboxFailed {
        /// Human-readable category or path detail (never secret).
        detail: String,
    },
    /// Underlying backend service is currently unavailable.
    BackendUnavailable {
        /// Human-readable status summary.
        detail: String,
    },
    /// External manifest failed parsing or validation.
    InvalidManifest {
        /// Human-readable manifest diagnostic.
        detail: String,
    },
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UserDisabled => f.write_str("disabled by user"),
            Self::ApiMismatch { required, host } => {
                write!(f, "API version {required} is incompatible with host {host}")
            }
            Self::CrashLoop => f.write_str("stopped after repeated crashes"),
            Self::MissingGrants => f.write_str("waiting for capability grant"),
            Self::SandboxFailed { detail } => write!(f, "sandbox failed: {detail}"),
            Self::BackendUnavailable { detail } => write!(f, "backend unavailable: {detail}"),
            Self::InvalidManifest { detail } => write!(f, "invalid manifest: {detail}"),
        }
    }
}

/// Lifecycle state of a module managed by the host.
///
/// ```
/// use ouro_plugin::Status;
///
/// assert_eq!(Status::Starting, Status::Starting);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Module is starting or handshaking.
    Starting,
    /// Module is running normally.
    Running,
    /// Module is running in a degraded state (e.g. backend unavailable).
    Degraded(Reason),
    /// Module crashed and is waiting to restart.
    Crashed {
        /// Number of restarts recorded in the current window.
        restarts: u8,
        /// Next scheduled restart instant, if any.
        next_retry: Option<Instant>,
    },
    /// Module is disabled and will not be started automatically.
    Disabled(Reason),
}

/// Host-level error returned by `ouro-plugin` operations.
///
/// Expected outcomes (`Busy`, `Disabled`) are declared in `discipline.toml` and carry no
/// [`Trace`]. All failure variants carry [`Trace`].
///
/// ```
/// use ouro_plugin::{ModuleId, PluginError};
///
/// let err = PluginError::Busy {
///     module: ModuleId::from_static("network"),
/// };
/// assert_eq!(err.to_string(), "module `network` is busy");
/// ```
#[derive(Debug, Error)]
pub enum PluginError {
    /// Target module's bounded queue is full (expected outcome).
    #[error("module `{module}` is busy")]
    Busy {
        /// Identifier of the busy module.
        module: ModuleId,
    },
    /// Target module is disabled (expected outcome).
    #[error("module `{module}` is disabled: {reason}")]
    Disabled {
        /// Identifier of the disabled module.
        module: ModuleId,
        /// Reason the module is disabled.
        reason: Reason,
    },
    /// Supplied module identifier violated `[a-z0-9-]{1,32}`.
    #[error("invalid module id: {reason}")]
    InvalidModuleId {
        /// Static description of the violated rule.
        reason: &'static str,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Declarative view tree failed validation or exceeded limits.
    #[error("invalid view tree: {reason}")]
    InvalidView {
        /// Module that produced the view tree, if known.
        module: Option<ModuleId>,
        /// Validation failure kind.
        reason: ViewErrorKind,
        /// Creation-site trace.
        trace: Trace,
    },
    /// No module with the requested identifier is registered.
    #[error("module `{module}` not found")]
    NotFound {
        /// Missing module identifier.
        module: ModuleId,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Module attempted an operation without a granted capability.
    #[error("module `{module}` lacks capability `{capability}`")]
    CapabilityDenied {
        /// Module identifier.
        module: ModuleId,
        /// Required capability.
        capability: Capability,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Requested capability or path failed API 1.0 capability validation.
    #[error("module `{module}` capability refused: {detail}")]
    InvalidCapability {
        /// Module identifier.
        module: ModuleId,
        /// Human-readable refusal detail (never contains secrets).
        detail: String,
        /// Creation-site trace.
        trace: Trace,
    },
    /// External module settings failed validation against the manifest `[settings.*]` schema.
    #[error("module `{module}` settings invalid: {detail}")]
    InvalidSettings {
        /// Module identifier.
        module: ModuleId,
        /// Human-readable schema error summary (never contains user values).
        detail: String,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Module API version is incompatible with the host.
    #[error("module `{module}` requires API {required}, host supports {host}")]
    ApiMismatch {
        /// Module identifier.
        module: ModuleId,
        /// Module's declared API version.
        required: ApiVersion,
        /// Host's supported API version.
        host: ApiVersion,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Underlying module returned an error.
    #[error("module `{module}` failed: {reason}")]
    ModuleFailed {
        /// Module identifier.
        module: ModuleId,
        /// Static failure category.
        reason: &'static str,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Configuration read or write failed.
    #[error("plugin configuration error ({key})")]
    Config {
        /// Configuration key or section name.
        key: &'static str,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Underlying `ouro-runtime` executor error.
    #[error("plugin runtime error ({what})")]
    Runtime {
        /// Static operation label.
        what: &'static str,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Underlying `ouro-ipc` transport error.
    #[error("plugin IPC error ({what})")]
    Ipc {
        /// Static operation label.
        what: &'static str,
        /// Creation-site trace.
        trace: Trace,
    },
}

/// Error returned by a built-in [`crate::Module`] implementation.
///
/// Every variant is a failure and carries [`Trace`].
///
/// ```
/// use ouro_plugin::{ModuleError, NodeId};
///
/// let err = ModuleError::invalid_action(NodeId(4));
/// assert_eq!(err.to_string(), "invalid action for node 4");
/// ```
#[derive(Debug, Error)]
pub enum ModuleError {
    /// Required backend service is currently unavailable.
    #[error("backend unavailable: {message}")]
    BackendUnavailable {
        /// Plain-text status message (never secret).
        message: String,
        /// Creation-site trace.
        trace: Trace,
    },
    /// Received an action for an unknown or incompatible node.
    #[error("invalid action for node {}", node.0)]
    InvalidAction {
        /// Target node id.
        node: NodeId,
        /// Creation-site trace.
        trace: Trace,
    },
    /// General module operation failure.
    #[error("module error: {message}")]
    Failed {
        /// Plain-text error summary (never secret).
        message: String,
        /// Creation-site trace.
        trace: Trace,
    },
}

impl ModuleError {
    /// Construct a [`ModuleError::BackendUnavailable`] capturing a creation-site trace.
    ///
    /// ```
    /// use ouro_plugin::ModuleError;
    ///
    /// let err = ModuleError::backend_unavailable("Bluetooth service not running");
    /// assert!(matches!(err, ModuleError::BackendUnavailable { .. }));
    /// ```
    #[must_use]
    pub fn backend_unavailable(message: impl Into<String>) -> Self {
        Self::BackendUnavailable {
            message: message.into(),
            trace: Trace::capture(),
        }
    }

    /// Construct a [`ModuleError::InvalidAction`] capturing a creation-site trace.
    ///
    /// ```
    /// use ouro_plugin::{ModuleError, NodeId};
    ///
    /// let err = ModuleError::invalid_action(NodeId(1));
    /// assert!(matches!(err, ModuleError::InvalidAction { node: NodeId(1), .. }));
    /// ```
    #[must_use]
    pub fn invalid_action(node: NodeId) -> Self {
        Self::InvalidAction {
            node,
            trace: Trace::capture(),
        }
    }

    /// Construct a [`ModuleError::Failed`] capturing a creation-site trace.
    ///
    /// ```
    /// use ouro_plugin::ModuleError;
    ///
    /// let err = ModuleError::failed("unexpected state");
    /// assert!(matches!(err, ModuleError::Failed { .. }));
    /// ```
    #[must_use]
    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed {
            message: message.into(),
            trace: Trace::capture(),
        }
    }
}
