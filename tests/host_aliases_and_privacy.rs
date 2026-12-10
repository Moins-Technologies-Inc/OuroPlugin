//! Integration tests for `--section` aliases, `enabled`/`disabled` precedence, `Degraded`
//! retry on `NameOwnerChanged`, privacy (`CaptureLayer`), and shared diagnosis queue
//! (CORE-008 Slice 2).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use futures_core::Stream;
use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
use ouro_ipc::{Bus, BusKind, IpcConfig};
use ouro_plugin::{
    Action, Ctx, Deps, Host, HostEvent, Kind, Manifest, Module, ModuleError, ModuleId, NodeId,
    PluginConfig, PluginError, Reason, Status, ViewBuilder, ViewTree, manifest, modules,
};
use ouro_test::log::{CaptureLayer, assert_no_secret_fields};

fn test_exec() -> ouro_runtime::Exec {
    ouro_test::exec().clone()
}

fn cfg_with(overrides: &[(&str, &str)]) -> PluginConfig {
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .expect("registry");
    let dirs = ConfigDirs {
        config_dir: None,
        share_dir: std::path::PathBuf::from("/nonexistent"),
        etc_dir: std::path::PathBuf::from("/nonexistent"),
        runtime_dir: None,
        hostname: None,
        env: Vec::new(),
        overrides: overrides
            .iter()
            .map(|(k, v)| (KeyPath::field("plugin", k), (*v).to_owned()))
            .collect(),
    };
    let opts = OpenOptions::user(ouro_config::app_name!("plugin-test"), dirs);
    let (store, _warnings) = Store::open(&opts, &registry).expect("store");
    (*store.get::<PluginConfig>().expect("plugin cfg")).clone()
}

fn lazy_bus(ex: &ouro_runtime::Exec) -> Bus {
    Bus::lazy(
        ex,
        BusKind::Address("unix:path=/nonexistent-ouro-plugin-alias.sock".to_owned()),
        &IpcConfig::default(),
    )
}

fn wait_for_update(
    host: &Host,
    timeout: Duration,
    mut pred: impl FnMut(&ModuleId, &ViewTree, &Status) -> bool,
) -> Option<(ModuleId, Arc<ViewTree>, Status)> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some((id, tree, status)) = host.updates().try_recv() {
            if pred(&id, &tree, &status) {
                return Some((id, tree, status));
            }
            continue;
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// 1. All 7 legacy `--section` aliases + enabled/disabled precedence
// ---------------------------------------------------------------------------

macro_rules! stub_builtin {
    ($ty:ident, $id:literal, $name:literal, [$($alias:literal),*]) => {
        struct $ty;
        impl $ty {
            const MANIFEST: &'static Manifest = &manifest! {
                id: $id,
                name: $name,
                caps: [UiQuickTile],
                place: [QuickTile],
                aliases: [$($alias),*],
                icon: "preferences-system",
            };
            fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
                Ok(Box::new(Self))
            }
        }
        impl Module for $ty {
            fn manifest(&self) -> &Manifest { Self::MANIFEST }
            fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
            fn view(&self, out: &mut ViewBuilder<'_>) {
                out.node(None, Kind::Section).str_prop("title", $name);
            }
            fn invoke(&mut self, _n: NodeId, _a: Action<'_>, _c: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
            fn event(&mut self, _e: &HostEvent, _c: &mut Ctx<'_>) -> Result<(), ModuleError> { Ok(()) }
            fn stop(&mut self) {}
        }
    };
}

stub_builtin!(NetStub, "network", "Network", ["wifi"]);
stub_builtin!(BtStub, "bluetooth", "Bluetooth", []);
stub_builtin!(AudioStub, "audio", "Audio", []);
stub_builtin!(DisplayStub, "display", "Display", []);
stub_builtin!(PowerStub, "power", "Power", ["battery"]);
stub_builtin!(MediaStub, "media", "Media", []);
stub_builtin!(NotifStub, "notifications", "Notifications", []);

mod legacy_reg {
    use super::*;
    modules!(
        NetStub,
        BtStub,
        AudioStub,
        DisplayStub,
        PowerStub,
        MediaStub,
        NotifStub,
    );
}

#[test]
fn resolve_alias_handles_all_seven_legacy_section_names_and_disabled_wins() {
    let ex = test_exec();
    let bus = lazy_bus(&ex);
    let cfg = cfg_with(&[
        ("enabled", r#"["power", "network"]"#),
        ("disabled", r#"["power"]"#),
    ]);

    let mut host = Host::new(&ex, &bus, &cfg, legacy_reg::BUILTINS).expect("host new");

    let expected = [
        ("wifi", "network"),
        ("bluetooth", "bluetooth"),
        ("audio", "audio"),
        ("display", "display"),
        ("power", "power"),
        ("media", "media"),
        ("notifications", "notifications"),
    ];
    for (legacy, canonical) in expected {
        let resolved = host.resolve_alias(legacy);
        assert_eq!(
            resolved.map(ModuleId::as_str),
            Some(canonical),
            "legacy --section `{legacy}` must resolve to `{canonical}`"
        );
    }
    assert_eq!(host.resolve_alias("unknown-section"), None);

    assert_eq!(
        host.status_of(&ModuleId::from_static("power")),
        Some(Status::Disabled(Reason::UserDisabled))
    );
    assert!(matches!(
        host.invoke(&ModuleId::from_static("power"), NodeId(0), Action::Press),
        Err(PluginError::Disabled { .. })
    ));

    host.set_enabled(&ModuleId::from_static("power"), true)
        .expect("enable power");
    assert!(
        wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
            id.as_str() == "power" && *st == Status::Running
        })
        .is_some()
    );

    let mut cx = Context::from_waker(Waker::noop());
    let mut stream = host.updates().subscribe();
    host.set_enabled(&ModuleId::from_static("power"), false)
        .expect("disable power");
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_disabled = false;
    while Instant::now() < deadline {
        if let Poll::Ready(Some((id, _, st))) = Pin::new(&mut stream).poll_next(&mut cx)
            && id.as_str() == "power"
            && st == Status::Disabled(Reason::UserDisabled)
        {
            saw_disabled = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        saw_disabled,
        "UpdateStream should publish Disabled(UserDisabled)"
    );

    host.shutdown();
}

// ---------------------------------------------------------------------------
// 2. Degraded start failure retried on NameOwnerChanged
// ---------------------------------------------------------------------------

static DEGRADED_BACKEND_UP: AtomicBool = AtomicBool::new(false);

struct DegradedMod;
impl DegradedMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "degraded-bt",
        name: "Degraded BT",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "bluetooth-disabled",
    };
    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for DegradedMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        if !DEGRADED_BACKEND_UP.load(Ordering::Acquire) {
            return Err(ModuleError::backend_unavailable(
                "Bluetooth service not running",
            ));
        }
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label).str_prop("text", "bt-up");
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

mod degraded_reg {
    use super::*;
    modules!(DegradedMod);
}

#[test]
fn start_failure_enters_degraded_and_retries_on_name_owner_changed() {
    DEGRADED_BACKEND_UP.store(false, Ordering::Release);
    let ex = test_exec();
    let bus = lazy_bus(&ex);
    let cfg = cfg_with(&[("enabled", r#"["degraded-bt"]"#)]);

    let mut host = Host::new(&ex, &bus, &cfg, degraded_reg::BUILTINS).expect("host new");
    assert!(
        wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
            id.as_str() == "degraded-bt" && matches!(st, Status::Degraded(_))
        })
        .is_some(),
        "failed start must enter Status::Degraded"
    );

    DEGRADED_BACKEND_UP.store(true, Ordering::Release);
    host.notify_name_owner_changed("org.bluez");

    assert!(
        wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
            id.as_str() == "degraded-bt" && *st == Status::Running
        })
        .is_some(),
        "NameOwnerChanged must retry Degraded module and reach Running"
    );

    host.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Privacy check: CaptureLayer asserts NO TextInput / view prop values logged
// ---------------------------------------------------------------------------

struct SecretMod;
impl SecretMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "secret-check",
        name: "Secret Check",
        caps: [UiQuickTile, UiSecretInput],
        place: [QuickTile],
        aliases: [],
        icon: "dialog-password",
    };
    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for SecretMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        let root = out
            .node(None, Kind::Section)
            .str_prop("title", "SECRET-SSID-VALUE-999")
            .id();
        out.node(Some(root), Kind::TextInput)
            .str_prop("placeholder", "SECRET-PLACEHOLDER-888")
            .bool_prop("secret", true);
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        ctx.request_redraw();
        Ok(())
    }
    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

mod secret_reg {
    use super::*;
    modules!(SecretMod);
}

#[test]
fn privacy_host_never_logs_text_input_or_view_prop_values() {
    let (layer, captured) = CaptureLayer::new();
    captured.register_secret("SUPER-SECRET-WIFI-PASS-42");
    captured.register_secret("SECRET-SELECT-ITEM-77");
    captured.register_secret("SECRET-SSID-VALUE-999");
    captured.register_secret("SECRET-PLACEHOLDER-888");

    layer.with_default(|| {
        let ex = test_exec();
        let bus = lazy_bus(&ex);
        let cfg = cfg_with(&[("enabled", r#"["secret-check"]"#)]);

        let mut host = Host::new(&ex, &bus, &cfg, secret_reg::BUILTINS).expect("host new");
        assert!(
            wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
                id.as_str() == "secret-check" && *st == Status::Running
            })
            .is_some()
        );

        let id = ModuleId::from_static("secret-check");
        host.invoke(&id, NodeId(1), Action::Submit("SUPER-SECRET-WIFI-PASS-42"))
            .expect("submit");
        host.invoke(&id, NodeId(1), Action::Select("SECRET-SELECT-ITEM-77"))
            .expect("select");
        assert!(
            wait_for_update(&host, Duration::from_secs(2), |mid, _, st| {
                mid.as_str() == "secret-check" && *st == Status::Running
            })
            .is_some()
        );

        host.shutdown();
    });

    assert_no_secret_fields(&captured);
}

// ---------------------------------------------------------------------------
// 4. Shared diagnosis queue (`queue_per_module = false`) + over-budget warning
// ---------------------------------------------------------------------------

struct SlowBudgetMod;
impl SlowBudgetMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "slow-budget",
        name: "Slow Budget",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "preferences-system",
    };
    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for SlowBudgetMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label).str_prop("text", "slow");
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        std::thread::sleep(Duration::from_millis(20));
        ctx.request_redraw();
        Ok(())
    }
    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

mod shared_reg {
    use super::*;
    modules!(SlowBudgetMod);
}

#[test]
fn shared_queue_diagnosis_mode_and_over_budget_warns_and_counts() {
    let (layer, captured) = CaptureLayer::new();
    layer.with_default(|| {
        let ex = test_exec();
        let bus = lazy_bus(&ex);
        let cfg = cfg_with(&[
            ("enabled", r#"["slow-budget"]"#),
            ("queue_per_module", "false"),
            ("builtin_budget_ms", "5"),
        ]);

        let mut host = Host::new(&ex, &bus, &cfg, shared_reg::BUILTINS).expect("host new");
        assert!(
            wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
                id.as_str() == "slow-budget" && *st == Status::Running
            })
            .is_some()
        );
        host.invoke(
            &ModuleId::from_static("slow-budget"),
            NodeId(0),
            Action::Press,
        )
        .expect("invoke");
        assert!(
            wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
                id.as_str() == "slow-budget" && *st == Status::Running
            })
            .is_some()
        );
        assert!(
            host.metrics().over_budget >= 1,
            "20 ms call with 5 ms budget must increment over_budget counter"
        );
        host.shutdown();
    });

    let over_budget_warns = captured
        .events()
        .into_iter()
        .filter(|ev| {
            ev.message
                .as_deref()
                .is_some_and(|m| m.contains("over budget"))
        })
        .count();
    assert!(over_budget_warns >= 1, "expected over-budget warning event");
}
