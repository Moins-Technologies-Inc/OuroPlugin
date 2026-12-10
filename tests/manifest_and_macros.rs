//! Target tests for `ModuleId`, `ApiVersion`, `Capability`, `manifest!`, and `modules!`.

use ouro_plugin::{
    API, Action, ApiVersion, Capability, Ctx, Deps, HostEvent, Kind, Manifest, Module, ModuleError,
    ModuleId, NodeId, Placement, Source, ViewBuilder, manifest, modules,
};

#[test]
fn module_id_validation_rules() {
    assert!(ModuleId::is_valid_str("a"));
    assert!(ModuleId::is_valid_str("user-switch"));
    assert!(ModuleId::is_valid_str("01234567890123456789012345678901")); // 32 chars

    assert!(!ModuleId::is_valid_str(""));
    assert!(!ModuleId::is_valid_str("012345678901234567890123456789012")); // 33 chars
    assert!(!ModuleId::is_valid_str("Network"));
    assert!(!ModuleId::is_valid_str("user_switch"));
    assert!(!ModuleId::is_valid_str("net work"));
    assert!(!ModuleId::is_valid_str("net/work"));

    let id = ModuleId::parse("network").expect("valid id");
    assert_eq!(id.as_str(), "network");
    assert!(ModuleId::parse("INVALID").is_err());
    assert!(ModuleId::parse("").is_err());
}

#[test]
fn api_version_compatibility() {
    assert_eq!(API, ApiVersion { major: 1, minor: 0 });
    assert!(ApiVersion { major: 1, minor: 0 }.is_compatible_with(API));
    assert!(!ApiVersion { major: 1, minor: 1 }.is_compatible_with(API));
    assert!(!ApiVersion { major: 2, minor: 0 }.is_compatible_with(API));
    assert!(
        ApiVersion { major: 1, minor: 0 }.is_compatible_with(ApiVersion { major: 1, minor: 2 })
    );
}

#[test]
fn capability_grantability() {
    assert!(!Capability::UiSecretInput.is_grantable());
    assert!(Capability::HostOpenPage.is_grantable());
    assert!(Capability::HostNotice.is_grantable());
    assert!(Capability::HostAttention.is_grantable());
    assert!(Capability::HostPrivilegedRequest.is_grantable());
    assert!(Capability::UiQuickTile.is_grantable());
    assert!(Capability::UiPage.is_grantable());
    assert!(Capability::Net.is_grantable());
    assert!(Capability::FsData.is_grantable());
}

struct DummyNetwork;

impl DummyNetwork {
    pub const MANIFEST: &'static Manifest = &manifest! {
        id: "network",
        name: "Network",
        caps: [UiQuickTile, UiPage, HostNotice],
        place: [QuickTile, Page],
        aliases: ["wifi"],
        icon: "network-wireless",
    };

    pub fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for DummyNetwork {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }

    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }

    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Section).str_prop("title", "Network");
    }

    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        _ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        Ok(())
    }

    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }

    fn stop(&mut self) {}
}

struct DummyAudio;

impl DummyAudio {
    pub const MANIFEST: &'static Manifest = &manifest! {
        id: "audio",
        name: "Audio",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: ["sound"],
        icon: "audio-volume-high",
    };

    pub fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for DummyAudio {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }

    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }

    fn view(&self, _out: &mut ViewBuilder<'_>) {}

    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        _ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        Ok(())
    }

    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }

    fn stop(&mut self) {}
}

modules![
    DummyNetwork,
    #[cfg(target_os = "linux")]
    DummyAudio,
];

#[test]
fn manifest_and_modules_macros_produce_builtins_table() {
    assert_eq!(BUILTINS.len(), 2);
    let net = &BUILTINS[0].manifest;
    assert_eq!(net.id.as_str(), "network");
    assert_eq!(net.name.as_ref(), "Network");
    assert_eq!(net.api, API);
    assert_eq!(
        net.placements.as_ref(),
        &[Placement::QuickTile, Placement::Page]
    );
    assert_eq!(net.aliases.len(), 1);
    assert_eq!(net.aliases[0].as_ref(), "wifi");
    assert_eq!(net.icon.as_ref(), "network-wireless");
    assert!(matches!(net.source, Source::Builtin));

    let audio = &BUILTINS[1].manifest;
    assert_eq!(audio.id.as_str(), "audio");
    assert_eq!(audio.aliases[0].as_ref(), "sound");
}
