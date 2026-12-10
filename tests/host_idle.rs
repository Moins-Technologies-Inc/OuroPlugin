//! Zero-wakeup hidden idle-probe integration tests for built-in `Host` (CORE-008 Slice 2).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
use ouro_ipc::{Bus, BusKind, IpcConfig};
use ouro_plugin::{
    Action, Ctx, Deps, Host, HostEvent, Kind, Manifest, Module, ModuleError, NodeId, PluginConfig,
    Status, ViewBuilder, manifest, modules,
};
use ouro_test::idle::{DriverAllowList, IdleProbeOptions, idle_probe_with_options};

static SAW_HIDDEN: AtomicBool = AtomicBool::new(false);

struct IdleMod;
impl IdleMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "idle-mod",
        name: "Idle Mod",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "weather-clear-night",
    };
    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for IdleMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label).str_prop("text", "idle");
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        _ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        Ok(())
    }
    fn event(&mut self, ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        if *ev == HostEvent::Visibility(false) {
            SAW_HIDDEN.store(true, Ordering::Release);
        }
        Ok(())
    }
    fn stop(&mut self) {}
}

mod idle_reg {
    use super::*;
    modules!(IdleMod);
}

fn run_hidden_idle_probe(window: Duration, settle: Duration) {
    SAW_HIDDEN.store(false, Ordering::Release);
    let ex = ouro_test::exec().clone();
    let bus = Bus::lazy(
        &ex,
        BusKind::Address("unix:path=/nonexistent-idle-test.sock".to_owned()),
        &IpcConfig::default(),
    );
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
        overrides: vec![(
            KeyPath::field("plugin", "enabled"),
            "[\"idle-mod\"]".to_owned(),
        )],
    };
    let opts = OpenOptions::user(ouro_config::app_name!("plugin-idle"), dirs);
    let (store, _) = Store::open(&opts, &registry).expect("store");
    let cfg = (*store.get::<PluginConfig>().expect("cfg")).clone();

    let mut host = Host::new(&ex, &bus, &cfg, idle_reg::BUILTINS).expect("host new");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some((id, _, st)) = host.updates().try_recv()
            && id.as_str() == "idle-mod"
            && st == Status::Running
        {
            break;
        }
        assert!(Instant::now() < deadline, "idle-mod did not reach Running");
        std::thread::sleep(Duration::from_millis(5));
    }

    host.set_visible(false);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !SAW_HIDDEN.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "idle-mod did not receive Visibility(false)"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let allow = DriverAllowList::default();
    let report = idle_probe_with_options(
        std::process::id(),
        window,
        &allow,
        IdleProbeOptions {
            settle,
            window_restarts: 1,
        },
    )
    .expect("idle_probe");

    for th in &report.threads {
        if th.comm.starts_with("ouro-") || th.comm.starts_with("mod.") {
            assert_eq!(
                th.total, 0,
                "runtime/host thread `{}` (tid {}) woke {} times while hidden",
                th.comm, th.tid, th.total
            );
        }
    }

    host.shutdown();
}

#[test]
fn hidden_builtins_zero_wakeups_short() {
    run_hidden_idle_probe(Duration::from_secs(2), Duration::from_millis(300));
}

#[test]
#[ignore = "30 s full idle probe (CORE-008 acceptance 7)"]
fn hidden_builtins_zero_wakeups_30s() {
    let opts = IdleProbeOptions::default();
    run_hidden_idle_probe(Duration::from_secs(30), opts.settle);
}
