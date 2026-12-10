//! Compile-time [`manifest!`] and [`modules!`] macros and const validators (CORE-008 Slice 1).

/// Internal const validation helpers invoked by [`crate::manifest!`] and [`crate::modules!`].
///
/// Not part of the semver contract.
#[doc(hidden)]
pub mod __private {
    use std::borrow::Cow;

    use crate::manifest::{API, ApiVersion, Manifest, ModuleId};
    use crate::module::Entry;

    /// Validate a built-in manifest's id, name, aliases, and API version in `const` context.
    pub const fn validate_manifest(
        id: &str,
        name: &str,
        api: ApiVersion,
        aliases: &[Cow<'static, str>],
    ) {
        assert!(
            ModuleId::is_valid_str(id),
            "ouro-plugin: manifest! id must match [a-z0-9-]{{1,32}}"
        );
        assert!(
            !is_blank(name),
            "ouro-plugin: manifest! name must not be empty"
        );
        assert!(
            api.is_compatible_with(API),
            "ouro-plugin: manifest! API version is incompatible with host API 1.0"
        );

        let mut outer = aliases;
        while let [alias_cow, tail @ ..] = outer {
            let alias = match alias_cow {
                Cow::Borrowed(s) => s,
                Cow::Owned(_) => {
                    assert!(
                        matches!(alias_cow, Cow::Borrowed(_)),
                        "ouro-plugin: built-in manifest aliases must be static"
                    );
                    ""
                }
            };
            assert!(
                ModuleId::is_valid_str(alias),
                "ouro-plugin: manifest! alias must match [a-z0-9-]{{1,32}}"
            );
            assert!(
                !bytes_eq(id.as_bytes(), alias.as_bytes()),
                "ouro-plugin: manifest! alias must not duplicate module id"
            );
            let mut inner = tail;
            while let [other_cow, inner_tail @ ..] = inner {
                let other = match other_cow {
                    Cow::Borrowed(s) => s,
                    Cow::Owned(_) => {
                        assert!(
                            matches!(other_cow, Cow::Borrowed(_)),
                            "ouro-plugin: built-in manifest aliases must be static"
                        );
                        ""
                    }
                };
                assert!(
                    !bytes_eq(alias.as_bytes(), other.as_bytes()),
                    "ouro-plugin: manifest! contains duplicate alias"
                );
                inner = inner_tail;
            }
            outer = tail;
        }
    }

    const fn static_id(m: &Manifest) -> &'static str {
        let opt = m.id.as_static_str();
        assert!(
            opt.is_some(),
            "ouro-plugin: built-in module id must be static"
        );
        match opt {
            Some(s) => s,
            None => "",
        }
    }

    const fn static_name(m: &Manifest) -> &'static str {
        assert!(
            matches!(m.name, Cow::Borrowed(_)),
            "ouro-plugin: built-in manifest name must be static"
        );
        match m.name {
            Cow::Borrowed(s) => s,
            Cow::Owned(_) => "",
        }
    }

    const fn static_aliases(m: &Manifest) -> &'static [Cow<'static, str>] {
        assert!(
            matches!(m.aliases, Cow::Borrowed(_)),
            "ouro-plugin: built-in manifest aliases must be static"
        );
        match m.aliases {
            Cow::Borrowed(s) => s,
            Cow::Owned(_) => &[],
        }
    }

    /// Validate a `modules!` table in `const` context: no duplicate ids, no duplicate aliases,
    /// and no alias colliding with another module's id.
    pub const fn check_builtins(entries: &[Entry]) {
        let mut outer = entries;
        while let [entry, tail @ ..] = outer {
            let m: &Manifest = entry.manifest;
            let id = static_id(m);
            let m_aliases = static_aliases(m);
            validate_manifest(id, static_name(m), m.api, m_aliases);

            let mut inner = tail;
            while let [other_entry, inner_tail @ ..] = inner {
                let om: &Manifest = other_entry.manifest;
                let other_id = static_id(om);
                let om_aliases = static_aliases(om);
                assert!(
                    !bytes_eq(id.as_bytes(), other_id.as_bytes()),
                    "ouro-plugin: duplicate module id in modules!"
                );

                // Check `m.aliases` against `other_id` and `om.aliases`.
                let mut a_iter = m_aliases;
                while let [a, a_tail @ ..] = a_iter {
                    assert!(
                        matches!(a, Cow::Borrowed(_)),
                        "ouro-plugin: built-in manifest aliases must be static"
                    );
                    let a_str = match a {
                        Cow::Borrowed(s) => s,
                        Cow::Owned(_) => "",
                    };
                    assert!(
                        !bytes_eq(a_str.as_bytes(), other_id.as_bytes()),
                        "ouro-plugin: alias collides with another module id in modules!"
                    );
                    let mut b_iter = om_aliases;
                    while let [b, b_tail @ ..] = b_iter {
                        assert!(
                            matches!(b, Cow::Borrowed(_)),
                            "ouro-plugin: built-in manifest aliases must be static"
                        );
                        let b_str = match b {
                            Cow::Borrowed(s) => s,
                            Cow::Owned(_) => "",
                        };
                        assert!(
                            !bytes_eq(a_str.as_bytes(), b_str.as_bytes()),
                            "ouro-plugin: duplicate alias across modules in modules!"
                        );
                        b_iter = b_tail;
                    }
                    a_iter = a_tail;
                }

                // Check `om.aliases` against `id`.
                let mut b_iter = om_aliases;
                while let [b, b_tail @ ..] = b_iter {
                    assert!(
                        matches!(b, Cow::Borrowed(_)),
                        "ouro-plugin: built-in manifest aliases must be static"
                    );
                    let b_str = match b {
                        Cow::Borrowed(s) => s,
                        Cow::Owned(_) => "",
                    };
                    assert!(
                        !bytes_eq(b_str.as_bytes(), id.as_bytes()),
                        "ouro-plugin: alias collides with another module id in modules!"
                    );
                    b_iter = b_tail;
                }

                inner = inner_tail;
            }
            outer = tail;
        }
    }

    const fn is_blank(text: &str) -> bool {
        let mut rest = text.as_bytes();
        while let [b, tail @ ..] = rest {
            if !b.is_ascii_whitespace() {
                return false;
            }
            rest = tail;
        }
        true
    }

    const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut ra = a;
        let mut rb = b;
        while let ([ba, ta @ ..], [bb, tb @ ..]) = (ra, rb) {
            if *ba != *bb {
                return false;
            }
            ra = ta;
            rb = tb;
        }
        true
    }
}

/// Construct a compile-time validated [`crate::Manifest`] for a built-in module.
///
/// Validates `id` (`[a-z0-9-]{1,32}`), non-empty `name`, unique valid `aliases`, and API version
/// in `const` context.
///
/// ```
/// use ouro_plugin::{API, Manifest, manifest};
///
/// const NET: Manifest = manifest! {
///     id: "network",
///     name: "Network",
///     caps: [UiQuickTile, UiPage],
///     place: [QuickTile, Page],
///     aliases: ["wifi"],
///     icon: "network-wireless",
/// };
/// assert_eq!(NET.id.as_str(), "network");
/// assert_eq!(NET.api, API);
/// ```
///
/// Invalid id fails to compile:
///
/// ```compile_fail
/// use ouro_plugin::{Manifest, manifest};
///
/// const BAD: Manifest = manifest! {
///     id: "Bad_Id",
///     name: "Bad",
///     caps: [],
///     place: [],
///     aliases: [],
///     icon: "dialog-error",
/// };
/// ```
///
/// Duplicate alias within a single manifest fails to compile:
///
/// ```compile_fail
/// use ouro_plugin::{Manifest, manifest};
///
/// const BAD: Manifest = manifest! {
///     id: "network",
///     name: "Network",
///     caps: [],
///     place: [],
///     aliases: ["wifi", "wifi"],
///     icon: "network-wireless",
/// };
/// ```
#[macro_export]
macro_rules! manifest {
    (
        id: $id:literal,
        name: $name:literal,
        caps: [$($cap:ident),* $(,)?],
        place: [$($place:ident),* $(,)?],
        aliases: [$($alias:literal),* $(,)?],
        icon: $icon:literal $(,)?
    ) => {{
        const __ALIASES: &[::std::borrow::Cow<'static, str>] = &[
            $(::std::borrow::Cow::Borrowed($alias)),*
        ];
        const _: () = $crate::__private::validate_manifest($id, $name, $crate::API, __ALIASES);
        $crate::Manifest {
            id: $crate::ModuleId::from_static($id),
            name: ::std::borrow::Cow::Borrowed($name),
            version: ::std::borrow::Cow::Borrowed(::core::env!("CARGO_PKG_VERSION")),
            api: $crate::API,
            capabilities: ::std::borrow::Cow::Borrowed(&[
                $($crate::Capability::$cap),*
            ]),
            placements: ::std::borrow::Cow::Borrowed(&[
                $($crate::Placement::$place),*
            ]),
            aliases: ::std::borrow::Cow::Borrowed(__ALIASES),
            icon: ::std::borrow::Cow::Borrowed($icon),
            source: $crate::Source::Builtin,
        }
    }};
}

/// Declare `pub static BUILTINS: &[Entry]` for a host binary with compile-time duplicate-id and
/// duplicate-alias checks.
///
/// Each listed type must provide `pub const MANIFEST: &'static Manifest` and
/// `pub fn make(&Deps<'_>) -> Result<Box<dyn Module>, ModuleError>`.
///
/// ```
/// use ouro_plugin::{
///     Action, Ctx, Deps, HostEvent, Manifest, Module, ModuleError, NodeId, ViewBuilder, manifest,
///     modules,
/// };
///
/// struct Power;
/// impl Power {
///     pub const MANIFEST: &'static Manifest = &manifest! {
///         id: "power",
///         name: "Power",
///         caps: [UiQuickTile],
///         place: [QuickTile],
///         aliases: ["battery"],
///         icon: "battery-good",
///     };
///     pub fn make(_: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
///         Ok(Box::new(Self))
///     }
/// }
/// impl Module for Power {
///     fn manifest(&self) -> &Manifest { Self::MANIFEST }
///     fn start(&mut self, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn view(&self, _: &mut ViewBuilder<'_>) {}
///     fn invoke(&mut self, _: NodeId, _: Action<'_>, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn event(&mut self, _: &HostEvent, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn stop(&mut self) {}
/// }
///
/// modules![Power];
/// assert_eq!(BUILTINS.len(), 1);
/// assert_eq!(BUILTINS[0].manifest.id.as_str(), "power");
/// ```
///
/// Duplicate module ids fail to compile:
///
/// ```compile_fail
/// use ouro_plugin::{
///     Action, Ctx, Deps, HostEvent, Manifest, Module, ModuleError, NodeId, ViewBuilder, manifest,
///     modules,
/// };
///
/// struct A;
/// impl A {
///     pub const MANIFEST: &'static Manifest = &manifest! {
///         id: "dup", name: "A", caps: [], place: [], aliases: [], icon: "a",
///     };
///     pub fn make(_: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> { Ok(Box::new(Self)) }
/// }
/// impl Module for A {
///     fn manifest(&self) -> &Manifest { Self::MANIFEST }
///     fn start(&mut self, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn view(&self, _: &mut ViewBuilder<'_>) {}
///     fn invoke(&mut self, _: NodeId, _: Action<'_>, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn event(&mut self, _: &HostEvent, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn stop(&mut self) {}
/// }
///
/// struct B;
/// impl B {
///     pub const MANIFEST: &'static Manifest = &manifest! {
///         id: "dup", name: "B", caps: [], place: [], aliases: [], icon: "b",
///     };
///     pub fn make(_: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> { Ok(Box::new(Self)) }
/// }
/// impl Module for B {
///     fn manifest(&self) -> &Manifest { Self::MANIFEST }
///     fn start(&mut self, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn view(&self, _: &mut ViewBuilder<'_>) {}
///     fn invoke(&mut self, _: NodeId, _: Action<'_>, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn event(&mut self, _: &HostEvent, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn stop(&mut self) {}
/// }
///
/// modules![A, B];
/// ```
///
/// Duplicate aliases across modules fail to compile:
///
/// ```compile_fail
/// use ouro_plugin::{
///     Action, Ctx, Deps, HostEvent, Manifest, Module, ModuleError, NodeId, ViewBuilder, manifest,
///     modules,
/// };
///
/// struct A;
/// impl A {
///     pub const MANIFEST: &'static Manifest = &manifest! {
///         id: "net-a", name: "A", caps: [], place: [], aliases: ["wifi"], icon: "a",
///     };
///     pub fn make(_: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> { Ok(Box::new(Self)) }
/// }
/// impl Module for A {
///     fn manifest(&self) -> &Manifest { Self::MANIFEST }
///     fn start(&mut self, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn view(&self, _: &mut ViewBuilder<'_>) {}
///     fn invoke(&mut self, _: NodeId, _: Action<'_>, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn event(&mut self, _: &HostEvent, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn stop(&mut self) {}
/// }
///
/// struct B;
/// impl B {
///     pub const MANIFEST: &'static Manifest = &manifest! {
///         id: "net-b", name: "B", caps: [], place: [], aliases: ["wifi"], icon: "b",
///     };
///     pub fn make(_: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> { Ok(Box::new(Self)) }
/// }
/// impl Module for B {
///     fn manifest(&self) -> &Manifest { Self::MANIFEST }
///     fn start(&mut self, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn view(&self, _: &mut ViewBuilder<'_>) {}
///     fn invoke(&mut self, _: NodeId, _: Action<'_>, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn event(&mut self, _: &HostEvent, _: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
///     fn stop(&mut self) {}
/// }
///
/// modules![A, B];
/// ```
#[macro_export]
macro_rules! modules {
    ($($(#[$meta:meta])* $ty:path),* $(,)?) => {
        const __OURO_PLUGIN_BUILTINS: &[$crate::Entry] = &[
            $(
                $(#[$meta])*
                $crate::Entry {
                    manifest: <$ty>::MANIFEST,
                    make: <$ty>::make,
                },
            )*
        ];
        const _: () = $crate::__private::check_builtins(__OURO_PLUGIN_BUILTINS);
        /// Compiled-in built-in module registry validated at compile time.
        pub static BUILTINS: &[$crate::Entry] = __OURO_PLUGIN_BUILTINS;
    };
}
