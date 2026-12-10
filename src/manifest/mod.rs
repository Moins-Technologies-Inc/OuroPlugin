//! Module identity, API versioning, capabilities, placements, source, external `module.toml`
//! parsing, and discovery (CORE-008 Slices 1 & 4).

mod discover;
mod parse;

use std::borrow::Cow;
use std::fmt;
use std::path::PathBuf;

use ouro_runtime::error::Trace;

use crate::caps::NET_GRANT_WARNING;
use crate::error::PluginError;

pub use discover::{DiscoveryReport, DuplicateEntry, ManifestWatcher, discover_manifests};
pub use parse::{
    ExecRejection, ManifestIssue, ManifestIssueKind, ManifestWarning, ParsedManifest,
    parse_manifest_file, validate_exec_path,
};

/// Maximum byte length of a [`ModuleId`] (`[a-z0-9-]{1,32}`).
pub const MAX_MODULE_ID_LEN: usize = 32;

/// Validated module identifier matching `[a-z0-9-]{1,32}`.
///
/// ```
/// use ouro_plugin::ModuleId;
///
/// let id = ModuleId::parse("user-switch").expect("valid id");
/// assert_eq!(id.as_str(), "user-switch");
/// assert!(ModuleId::parse("Invalid_ID").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleId(Cow<'static, str>);

impl ModuleId {
    /// Check in `const` context whether `s` matches `[a-z0-9-]{1,32}`.
    ///
    /// ```
    /// use ouro_plugin::ModuleId;
    ///
    /// assert!(ModuleId::is_valid_str("network"));
    /// assert!(!ModuleId::is_valid_str(""));
    /// assert!(!ModuleId::is_valid_str("Upper"));
    /// ```
    #[must_use]
    pub const fn is_valid_str(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_MODULE_ID_LEN {
            return false;
        }
        let mut rest = bytes;
        while let [b, tail @ ..] = rest {
            let ok = b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';
            if !ok {
                return false;
            }
            rest = tail;
        }
        true
    }

    /// Construct a [`ModuleId`] from a static string literal, validating at compile time.
    ///
    /// # Compile-time validation
    ///
    /// Invalid literals fail const evaluation:
    ///
    /// ```compile_fail
    /// use ouro_plugin::ModuleId;
    ///
    /// const BAD: ModuleId = ModuleId::from_static("Not_Valid");
    /// ```
    ///
    /// ```
    /// use ouro_plugin::ModuleId;
    ///
    /// const NET: ModuleId = ModuleId::from_static("network");
    /// assert_eq!(NET.as_str(), "network");
    /// ```
    #[must_use]
    pub const fn from_static(s: &'static str) -> Self {
        assert!(
            Self::is_valid_str(s),
            "ouro-plugin: module id must match [a-z0-9-]{{1,32}}"
        );
        Self(Cow::Borrowed(s))
    }

    /// Parse and validate a runtime string into a [`ModuleId`].
    ///
    /// ```
    /// use ouro_plugin::ModuleId;
    ///
    /// let id = ModuleId::parse("audio").expect("valid");
    /// assert_eq!(id.as_str(), "audio");
    /// ```
    pub fn parse(s: impl Into<String>) -> Result<Self, PluginError> {
        let owned = s.into();
        if owned.is_empty() {
            return Err(PluginError::InvalidModuleId {
                reason: "module id must not be empty",
                trace: Trace::capture(),
            });
        }
        if owned.len() > MAX_MODULE_ID_LEN {
            return Err(PluginError::InvalidModuleId {
                reason: "module id exceeds 32 bytes",
                trace: Trace::capture(),
            });
        }
        if !Self::is_valid_str(&owned) {
            return Err(PluginError::InvalidModuleId {
                reason: "module id may contain only [a-z0-9-]",
                trace: Trace::capture(),
            });
        }
        Ok(Self(Cow::Owned(owned)))
    }

    /// Borrow the identifier as a string slice.
    ///
    /// ```
    /// use ouro_plugin::ModuleId;
    ///
    /// assert_eq!(ModuleId::from_static("power").as_str(), "power");
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    /// Borrow the underlying static string slice in `const` context (for built-in manifests).
    pub(crate) const fn as_static_str(&self) -> Option<&'static str> {
        match self.0 {
            Cow::Borrowed(s) => Some(s),
            Cow::Owned(_) => None,
        }
    }
}

impl AsRef<str> for ModuleId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ModuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Module protocol API version (`major.minor`).
///
/// ```
/// use ouro_plugin::{API, ApiVersion};
///
/// assert_eq!(API.to_string(), "1.0");
/// assert!(API.is_compatible_with(ApiVersion { major: 1, minor: 0 }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiVersion {
    /// Breaking major version.
    pub major: u16,
    /// Backwards-compatible minor version.
    pub minor: u16,
}

/// Current module API version supported by this crate (`1.0`).
pub const API: ApiVersion = ApiVersion { major: 1, minor: 0 };

impl ApiVersion {
    /// Return `true` if a module targeting `self` can run on a host supporting `host`.
    ///
    /// Major versions must match exactly and the module's minor version must not exceed the
    /// host's minor version.
    ///
    /// ```
    /// use ouro_plugin::{API, ApiVersion};
    ///
    /// assert!(ApiVersion { major: 1, minor: 0 }.is_compatible_with(API));
    /// assert!(!ApiVersion { major: 1, minor: 1 }.is_compatible_with(API));
    /// assert!(!ApiVersion { major: 2, minor: 0 }.is_compatible_with(API));
    /// ```
    #[must_use]
    pub const fn is_compatible_with(self, host: Self) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Surface placement where a module may appear in a host.
///
/// ```
/// use ouro_plugin::Placement;
///
/// assert_ne!(Placement::QuickTile, Placement::Page);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Placement {
    /// Compact quick-control tile.
    QuickTile,
    /// Full settings page.
    Page,
    /// Status-bar item (reserved for future bar host).
    BarItem,
}

/// Host or sandbox capability declared in a module manifest.
///
/// ```
/// use ouro_plugin::Capability;
///
/// assert!(Capability::HostNotice.is_grantable());
/// assert!(!Capability::UiSecretInput.is_grantable());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Capability {
    /// Open a host page (`host.open-page`).
    HostOpenPage,
    /// Emit a user-visible host notice (`host.notice`).
    HostNotice,
    /// Request host attention badge (`host.attention`).
    HostAttention,
    /// Ask the host to start a CORE-009 privileged confirmation flow (`host.privileged-request`).
    HostPrivilegedRequest,
    /// Render a quick tile (`ui.quick-tile`).
    UiQuickTile,
    /// Render a settings page (`ui.page`).
    UiPage,
    /// Render a secret `TextInput` (`ui.secret-input`; built-in only, not grantable in API 1.0, A7).
    UiSecretInput,
    /// Share the host network namespace (`net`).
    Net,
    /// Read-write access to the module's private data directory (`fs.data`).
    FsData,
    /// Read-only bind mount of a validated path (`fs.ro:<path>`).
    FsRo(Cow<'static, str>),
    /// Filtered session D-Bus access through `xdg-dbus-proxy` (`dbus.talk:<name>`).
    DbusTalk(Cow<'static, str>),
}

impl Capability {
    /// Return whether this capability may be granted to an external module in API 1.0.
    ///
    /// `ui.secret-input` is built-in-only in API 1.0 (A7).
    ///
    /// ```
    /// use ouro_plugin::Capability;
    ///
    /// assert!(!Capability::UiSecretInput.is_grantable());
    /// assert!(Capability::Net.is_grantable());
    /// ```
    #[must_use]
    pub const fn is_grantable(&self) -> bool {
        !matches!(self, Self::UiSecretInput)
    }

    /// Return the plain-English description displayed in grant dialogs and `ouro module grant`.
    ///
    /// ```
    /// use ouro_plugin::{Capability, NET_GRANT_WARNING};
    ///
    /// assert_eq!(Capability::Net.grant_description(), NET_GRANT_WARNING);
    /// ```
    #[must_use]
    pub fn grant_description(&self) -> Cow<'static, str> {
        match self {
            Self::HostOpenPage => Cow::Borrowed("open a host settings page"),
            Self::HostNotice => Cow::Borrowed("show notifications in the host"),
            Self::HostAttention => Cow::Borrowed("request attention badge in the host"),
            Self::HostPrivilegedRequest => {
                Cow::Borrowed("ask the host to start a confirmed privileged action")
            }
            Self::UiQuickTile => Cow::Borrowed("render a quick-control tile"),
            Self::UiPage => Cow::Borrowed("render a settings page"),
            Self::UiSecretInput => Cow::Borrowed("not supported in API 1.0"),
            Self::Net => Cow::Borrowed(NET_GRANT_WARNING),
            Self::FsData => Cow::Borrowed("read and write its own private data folder"),
            Self::FsRo(path) => Cow::Owned(format!("read-only access to {path}")),
            Self::DbusTalk(name) => Cow::Owned(format!("filtered session bus access to {name}")),
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostOpenPage => f.write_str("host.open-page"),
            Self::HostNotice => f.write_str("host.notice"),
            Self::HostAttention => f.write_str("host.attention"),
            Self::HostPrivilegedRequest => f.write_str("host.privileged-request"),
            Self::UiQuickTile => f.write_str("ui.quick-tile"),
            Self::UiPage => f.write_str("ui.page"),
            Self::UiSecretInput => f.write_str("ui.secret-input"),
            Self::Net => f.write_str("net"),
            Self::FsData => f.write_str("fs.data"),
            Self::FsRo(path) => write!(f, "fs.ro:{path}"),
            Self::DbusTalk(name) => write!(f, "dbus.talk:{name}"),
        }
    }
}

/// Transport used to reach an external module.
///
/// ```
/// use ouro_plugin::Transport;
///
/// assert_ne!(Transport::Spawn, Transport::SessionBus);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Spawned child process speaking p2p D-Bus over inherited fd 3.
    Spawn,
    /// Already-running trusted process on the user session D-Bus (`plugin.trusted` only).
    SessionBus,
}

/// Sandbox configuration declared in an external `module.toml`.
///
/// ```
/// use ouro_plugin::SandboxSpec;
///
/// let spec = SandboxSpec::default();
/// assert!(spec.enabled);
/// assert!(spec.ro.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    /// Whether the module requests sandboxing (mandatory for untrusted `spawn` modules).
    pub enabled: bool,
    /// Declared read-only host paths (`[sandbox] ro = [...]`).
    pub ro: Cow<'static, [Cow<'static, str>]>,
}

impl Default for SandboxSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            ro: Cow::Borrowed(&[]),
        }
    }
}

/// Resource limits declared in an external `module.toml` (`[limits]`).
///
/// ```
/// use ouro_plugin::LimitsSpec;
///
/// let limits = LimitsSpec::default();
/// assert!(limits.memory_mb.is_none());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LimitsSpec {
    /// Optional memory cap in MiB (`MemoryMax`).
    pub memory_mb: Option<u32>,
    /// Optional task/thread cap (`TasksMax`).
    pub tasks: Option<u32>,
    /// Optional nice value.
    pub nice: Option<i8>,
}

/// Value type of a typed external module setting (`[settings.<key>]`).
///
/// ```
/// use ouro_plugin::SettingType;
///
/// assert_ne!(SettingType::Int, SettingType::Str);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingType {
    /// Boolean value.
    Bool,
    /// Signed 64-bit integer.
    Int,
    /// 64-bit floating-point number.
    Float,
    /// UTF-8 string.
    Str,
}

/// Typed value for a declared external module setting default, bound, or validated value.
///
/// ```
/// use ouro_plugin::SettingValue;
///
/// assert_eq!(SettingValue::Int(30), SettingValue::Int(30));
/// assert!(SettingValue::float(f64::NAN).is_none());
/// ```
#[derive(Debug, Clone)]
pub enum SettingValue {
    /// Boolean setting value.
    Bool(bool),
    /// Signed 64-bit integer setting value.
    Int(i64),
    /// Finite 64-bit floating-point setting value.
    Float(f64),
    /// UTF-8 string setting value.
    Str(String),
}

impl SettingValue {
    /// Construct a [`SettingValue::Float`] if `value` is finite (`-0.0` normalized to `0.0`).
    #[must_use]
    pub fn float(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let normalized = if value == 0.0 { 0.0 } else { value };
        Some(Self::Float(normalized))
    }

    /// Return the [`SettingType`] corresponding to this value.
    #[must_use]
    pub const fn ty(&self) -> SettingType {
        match self {
            Self::Bool(_) => SettingType::Bool,
            Self::Int(_) => SettingType::Int,
            Self::Float(_) => SettingType::Float,
            Self::Str(_) => SettingType::Str,
        }
    }

    pub(crate) fn is_less_than(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a < b,
            (Self::Float(a), Self::Float(b)) => a < b,
            _ => false,
        }
    }

    pub(crate) fn is_greater_than(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a > b,
            (Self::Float(a), Self::Float(b)) => a > b,
            _ => false,
        }
    }
}

impl PartialEq for SettingValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
            (Self::Str(a), Self::Str(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for SettingValue {}

/// Metadata for a single typed setting declared in an external `module.toml`.
///
/// ```
/// use std::borrow::Cow;
/// use ouro_plugin::{SettingSchema, SettingType, SettingValue};
///
/// let s = SettingSchema {
///     key: Cow::Borrowed("refresh_s"),
///     ty: SettingType::Int,
///     doc: Cow::Borrowed("Seconds between refreshes"),
///     default: Some(SettingValue::Int(30)),
///     min: Some(SettingValue::Int(5)),
///     max: Some(SettingValue::Int(3600)),
/// };
/// assert_eq!(s.key, "refresh_s");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingSchema {
    /// Setting key name.
    pub key: Cow<'static, str>,
    /// Declared value type.
    pub ty: SettingType,
    /// Human-readable description.
    pub doc: Cow<'static, str>,
    /// Optional default value.
    pub default: Option<SettingValue>,
    /// Optional inclusive minimum bound (for `Int`/`Float`).
    pub min: Option<SettingValue>,
    /// Optional inclusive maximum bound (for `Int`/`Float`).
    pub max: Option<SettingValue>,
}

/// Where a module comes from: compiled-in built-in or external process.
///
/// ```
/// use ouro_plugin::Source;
///
/// assert!(matches!(Source::Builtin, Source::Builtin));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Compiled into the host binary and registered with [`crate::modules!`].
    Builtin,
    /// Discovered from an external `module.toml` manifest.
    External {
        /// Absolute path to the module executable.
        exec: PathBuf,
        /// Command-line arguments passed to `exec`.
        args: Vec<String>,
        /// IPC transport mode.
        transport: Transport,
        /// Well-known session bus name (for [`Transport::SessionBus`]).
        bus_name: Option<String>,
        /// Sandbox specification.
        sandbox: SandboxSpec,
        /// Requested resource limits (clamped to `<= 4x` defaults).
        limits: LimitsSpec,
        /// Declared external settings schema.
        settings: Vec<SettingSchema>,
    },
}

/// Static or discovered metadata describing a module.
///
/// Built-in modules construct a `static` [`Manifest`] via [`crate::manifest!`].
///
/// ```
/// use ouro_plugin::{API, Manifest, manifest};
///
/// const M: Manifest = manifest! {
///     id: "power",
///     name: "Power",
///     caps: [UiQuickTile],
///     place: [QuickTile],
///     aliases: ["battery"],
///     icon: "battery-good",
/// };
/// assert_eq!(M.id.as_str(), "power");
/// assert_eq!(M.api, API);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Unique module identifier (`[a-z0-9-]{1,32}`).
    pub id: ModuleId,
    /// Human-readable display name.
    pub name: Cow<'static, str>,
    /// Display-only version string.
    pub version: Cow<'static, str>,
    /// Target module API version.
    pub api: ApiVersion,
    /// Required host and sandbox capabilities.
    pub capabilities: Cow<'static, [Capability]>,
    /// Supported host placements.
    pub placements: Cow<'static, [Placement]>,
    /// Legacy `--section` / CLI aliases resolving to this module.
    pub aliases: Cow<'static, [Cow<'static, str>]>,
    /// Icon name from the theme icon set.
    pub icon: Cow<'static, str>,
    /// Built-in or external module source metadata.
    pub source: Source,
}
