//! Integration tests for built-in `Host` runtime isolation, R10 `TestBus`, queue flood,
//! and `Invoke(Set)` coalescing (CORE-008 Slice 2).

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
use ouro_ipc::{Bus, BusKind, IpcConfig};
use ouro_plugin::{
    Action, Ctx, Deps, Host, HostEvent, Kind, Manifest, Module, ModuleError, ModuleId, NodeId,
    PluginConfig, PluginError, Status, ViewBuilder, ViewTree, manifest, modules,
};
use ouro_test::dbus::TestBus;
use ouro_test::log::CaptureLayer;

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
        BusKind::Address("unix:path=/nonexistent-ouro-plugin-test.sock".to_owned()),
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
// 1. Panicking built-in + healthy sibling
// ---------------------------------------------------------------------------

static PANIC_CREATES: AtomicU32 = AtomicU32::new(0);
static PANIC_ON_NEXT_INVOKE: AtomicBool = AtomicBool::new(false);

struct FlakyMod;
impl FlakyMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "flaky",
        name: "Flaky",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "dialog-warning",
    };

    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        PANIC_CREATES.fetch_add(1, Ordering::AcqRel);
        Ok(Box::new(Self))
    }
}

impl Module for FlakyMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label).str_prop("text", "flaky-ok");
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        if PANIC_ON_NEXT_INVOKE.swap(false, Ordering::AcqRel) {
            panic!("boom-in-builtin");
        }
        ctx.request_redraw();
        Ok(())
    }
    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

struct HealthyMod {
    presses: u32,
}
impl HealthyMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "healthy",
        name: "Healthy",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "emblem-ok",
    };

    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self { presses: 0 }))
    }
}

impl Module for HealthyMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label)
            .i64_prop("presses", i64::from(self.presses));
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        self.presses += 1;
        ctx.request_redraw();
        Ok(())
    }
    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

mod panic_reg {
    use super::*;
    modules!(FlakyMod, HealthyMod);
}

#[test]
fn panicking_builtin_is_recreated_and_logged_once_without_taking_down_host() {
    let (layer, captured) = CaptureLayer::new();
    layer.with_default(|| {
        PANIC_CREATES.store(0, Ordering::Release);
        PANIC_ON_NEXT_INVOKE.store(true, Ordering::Release);

        let ex = test_exec();
        let bus = lazy_bus(&ex);
        let cfg = cfg_with(&[
            ("enabled", r#"["flaky", "healthy"]"#),
            ("restart_backoff_ms", "[30, 60]"),
        ]);

        let mut host = Host::new(&ex, &bus, &cfg, panic_reg::BUILTINS).expect("host new");
        let (mut saw_flaky, mut saw_healthy) = (false, false);
        assert!(
            wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
                if *st == Status::Running {
                    if id.as_str() == "flaky" {
                        saw_flaky = true;
                    } else if id.as_str() == "healthy" {
                        saw_healthy = true;
                    }
                }
                saw_flaky && saw_healthy
            })
            .is_some(),
            "both flaky and healthy should reach Running"
        );
        assert_eq!(PANIC_CREATES.load(Ordering::Acquire), 1);

        host.invoke(&ModuleId::from_static("flaky"), NodeId(0), Action::Press)
            .expect("invoke accepted");

        host.invoke(&ModuleId::from_static("healthy"), NodeId(0), Action::Press)
            .expect("healthy invoke");
        assert!(
            wait_for_update(&host, Duration::from_secs(2), |id, tree, st| {
                id.as_str() == "healthy" && *st == Status::Running && tree.nodes().len() == 1
            })
            .is_some(),
            "healthy sibling must remain responsive"
        );

        assert!(
            wait_for_update(&host, Duration::from_secs(3), |id, _, st| {
                id.as_str() == "flaky"
                    && *st == Status::Running
                    && PANIC_CREATES.load(Ordering::Acquire) >= 2
            })
            .is_some(),
            "flaky should be recreated after backoff"
        );
        assert_eq!(PANIC_CREATES.load(Ordering::Acquire), 2);
        assert!(host.metrics().restarts >= 1);

        let panic_events: Vec<_> = captured
            .events()
            .into_iter()
            .filter(|ev| {
                ev.message
                    .as_deref()
                    .is_some_and(|m| m.contains("built-in panicked"))
                    && ev.fields.get("module").map(String::as_str) == Some("flaky")
            })
            .collect();
        assert_eq!(
            panic_events.len(),
            1,
            "expected exactly 1 panic log for flaky, got {panic_events:?}"
        );

        host.shutdown();
    });
}

// ---------------------------------------------------------------------------
// 2. 3 s stalled built-in does NOT delay another built-in
// ---------------------------------------------------------------------------

struct StallMod;
impl StallMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "staller",
        name: "Staller",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "process-working",
    };

    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for StallMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label).str_prop("text", "staller");
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        _action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        std::thread::sleep(Duration::from_secs(3));
        ctx.request_redraw();
        Ok(())
    }
    fn event(&mut self, _ev: &HostEvent, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

mod stall_reg {
    use super::*;
    modules!(StallMod, HealthyMod);
}

#[test]
fn three_second_stalled_builtin_does_not_delay_other_builtin() {
    let ex = test_exec();
    let bus = lazy_bus(&ex);
    let cfg = cfg_with(&[
        ("enabled", r#"["staller", "healthy"]"#),
        ("queue_per_module", "true"),
        ("builtin_budget_ms", "50"),
    ]);

    let mut host = Host::new(&ex, &bus, &cfg, stall_reg::BUILTINS).expect("host new");
    let (mut saw_staller, mut saw_healthy) = (false, false);
    assert!(
        wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
            if *st == Status::Running {
                if id.as_str() == "staller" {
                    saw_staller = true;
                } else if id.as_str() == "healthy" {
                    saw_healthy = true;
                }
            }
            saw_staller && saw_healthy
        })
        .is_some(),
        "both staller and healthy should reach Running"
    );

    host.invoke(&ModuleId::from_static("staller"), NodeId(0), Action::Press)
        .expect("staller invoke");

    let start = Instant::now();
    host.invoke(&ModuleId::from_static("healthy"), NodeId(0), Action::Press)
        .expect("healthy invoke");
    let got = wait_for_update(&host, Duration::from_millis(500), |id, _, st| {
        id.as_str() == "healthy" && *st == Status::Running
    });
    let elapsed = start.elapsed();
    assert!(
        got.is_some(),
        "healthy must complete while staller is blocked"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "healthy was delayed by {elapsed:?} while staller slept 3 s"
    );

    host.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Built-in batch calling synchronous Bus on TestBus succeeds (R10)
// ---------------------------------------------------------------------------

static BUS_CALL_OK: AtomicBool = AtomicBool::new(false);

struct BusMod;
impl BusMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "bus-check",
        name: "Bus Check",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "network-wired",
    };

    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for BusMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        let has_dbus = ctx
            .bus()
            .name_has_owner("org.freedesktop.DBus")
            .map_err(|e| ModuleError::backend_unavailable(e.to_string()))?;
        BUS_CALL_OK.store(has_dbus, Ordering::Release);
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Label)
            .bool_prop("connected", BUS_CALL_OK.load(Ordering::Acquire));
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

mod bus_reg {
    use super::*;
    modules!(BusMod);
}

#[test]
fn builtin_batch_synchronous_bus_call_on_test_bus_succeeds_r10() {
    BUS_CALL_OK.store(false, Ordering::Release);
    let tb = TestBus::session_like().expect("TestBus");
    let ex = test_exec();
    let bus = Bus::lazy(
        &ex,
        BusKind::Address(tb.address.clone()),
        &IpcConfig::default(),
    );
    let cfg = cfg_with(&[("enabled", r#"["bus-check"]"#)]);

    let mut host = Host::new(&ex, &bus, &cfg, bus_reg::BUILTINS).expect("host new");
    let upd = wait_for_update(&host, Duration::from_secs(5), |id, _, st| {
        id.as_str() == "bus-check" && *st == Status::Running
    });
    assert!(upd.is_some(), "bus-check should reach Running via TestBus");
    assert!(
        BUS_CALL_OK.load(Ordering::Acquire),
        "synchronous Bus::name_has_owner inside serial batch must succeed (R10)"
    );
    host.shutdown();
}

// ---------------------------------------------------------------------------
// 4. Queue flood -> Busy + single HostEvent::Resync; Invoke(Set) coalescing
// ---------------------------------------------------------------------------

struct Gate {
    mu: Mutex<bool>,
    cv: Condvar,
}
impl Gate {
    fn new() -> Self {
        Self {
            mu: Mutex::new(false),
            cv: Condvar::new(),
        }
    }
    fn wait(&self) {
        let mut open = self.mu.lock().expect("gate lock");
        while !*open {
            open = self.cv.wait(open).expect("gate wait");
        }
    }
    fn open(&self) {
        let mut open = self.mu.lock().expect("gate lock");
        *open = true;
        self.cv.notify_all();
    }
    fn close(&self) {
        let mut open = self.mu.lock().expect("gate lock");
        *open = false;
    }
}

static FLOOD_GATE: OnceLock<Gate> = OnceLock::new();
static FLOOD_EVENTS: OnceLock<Mutex<Vec<HostEvent>>> = OnceLock::new();
static FLOOD_SETS: OnceLock<Mutex<Vec<f64>>> = OnceLock::new();
static FLOOD_ENTERED_GATE: AtomicBool = AtomicBool::new(false);

fn flood_gate() -> &'static Gate {
    FLOOD_GATE.get_or_init(Gate::new)
}
fn flood_events() -> &'static Mutex<Vec<HostEvent>> {
    FLOOD_EVENTS.get_or_init(|| Mutex::new(Vec::new()))
}
fn flood_sets() -> &'static Mutex<Vec<f64>> {
    FLOOD_SETS.get_or_init(|| Mutex::new(Vec::new()))
}

struct FloodMod;
impl FloodMod {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "flood",
        name: "Flood",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: [],
        icon: "audio-volume-high",
    };

    fn make(_deps: &Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for FloodMod {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, out: &mut ViewBuilder<'_>) {
        out.node(None, Kind::Slider).f64_prop("value", 0.5);
    }
    fn invoke(
        &mut self,
        _node: NodeId,
        action: Action<'_>,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), ModuleError> {
        match action {
            Action::Press => {
                FLOOD_ENTERED_GATE.store(true, Ordering::Release);
                flood_gate().wait();
            }
            Action::Set(v) => {
                flood_sets().lock().expect("sets").push(v);
                ctx.request_redraw();
            }
            _ => {}
        }
        Ok(())
    }
    fn event(&mut self, ev: &HostEvent, ctx: &mut Ctx<'_>) -> Result<(), ModuleError> {
        flood_events().lock().expect("events").push(ev.clone());
        ctx.request_redraw();
        Ok(())
    }
    fn stop(&mut self) {}
}

mod flood_reg {
    use super::*;
    modules!(FloodMod);
}

static FLOOD_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn queue_flood_returns_busy_and_delivers_single_resync() {
    let _guard = FLOOD_TEST_LOCK.lock().expect("flood test lock");
    flood_gate().close();
    FLOOD_ENTERED_GATE.store(false, Ordering::Release);
    flood_events().lock().expect("events").clear();
    flood_sets().lock().expect("sets").clear();

    let ex = test_exec();
    let bus = lazy_bus(&ex);
    let cfg = cfg_with(&[("enabled", r#"["flood"]"#), ("queue_capacity", "8")]);

    let mut host = Host::new(&ex, &bus, &cfg, flood_reg::BUILTINS).expect("host new");
    assert!(
        wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
            id.as_str() == "flood" && *st == Status::Running
        })
        .is_some()
    );

    let id = ModuleId::from_static("flood");
    host.invoke(&id, NodeId(0), Action::Press)
        .expect("gate press");
    let deadline = Instant::now() + Duration::from_secs(2);
    while !FLOOD_ENTERED_GATE.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "flood module never entered gate");
        std::thread::sleep(Duration::from_millis(2));
    }

    let mut busy_count = 0usize;
    for _ in 0..12 {
        let _ = host.dispatch_event(&id, HostEvent::ConfigChanged);
    }
    for _ in 0..4 {
        if matches!(
            host.invoke(&id, NodeId(0), Action::Toggle(true)),
            Err(PluginError::Busy { .. })
        ) {
            busy_count += 1;
        }
    }
    assert!(
        busy_count >= 1,
        "overflowing invoke must return PluginError::Busy"
    );
    assert!(host.metrics().queue_full >= 1);

    flood_gate().open();
    std::thread::sleep(Duration::from_millis(150));

    let events = flood_events().lock().expect("events").clone();
    let resync_count = events.iter().filter(|e| **e == HostEvent::Resync).count();
    assert_eq!(
        resync_count, 1,
        "expected exactly one HostEvent::Resync, got {events:?}"
    );
    assert_eq!(
        events.first(),
        Some(&HostEvent::Resync),
        "HostEvent::Resync must be delivered before subsequent events"
    );

    host.shutdown();
}

#[test]
fn invoke_set_coalesces_within_serial_batch() {
    let _guard = FLOOD_TEST_LOCK.lock().expect("flood test lock");
    flood_gate().close();
    FLOOD_ENTERED_GATE.store(false, Ordering::Release);
    flood_events().lock().expect("events").clear();
    flood_sets().lock().expect("sets").clear();

    let ex = test_exec();
    let bus = lazy_bus(&ex);
    let cfg = cfg_with(&[("enabled", r#"["flood"]"#), ("queue_capacity", "32")]);

    let mut host = Host::new(&ex, &bus, &cfg, flood_reg::BUILTINS).expect("host new");
    assert!(
        wait_for_update(&host, Duration::from_secs(2), |id, _, st| {
            id.as_str() == "flood" && *st == Status::Running
        })
        .is_some()
    );

    let id = ModuleId::from_static("flood");
    host.invoke(&id, NodeId(0), Action::Press)
        .expect("gate press");
    let deadline = Instant::now() + Duration::from_secs(2);
    while !FLOOD_ENTERED_GATE.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "flood module never entered gate");
        std::thread::sleep(Duration::from_millis(2));
    }

    for i in 1..=6 {
        host.invoke(&id, NodeId(0), Action::Set(f64::from(i) * 0.1))
            .expect("set accepted");
    }

    flood_gate().open();
    assert!(
        wait_for_update(&host, Duration::from_secs(2), |mid, _, st| {
            mid.as_str() == "flood"
                && *st == Status::Running
                && !flood_sets().lock().expect("sets").is_empty()
        })
        .is_some()
    );
    std::thread::sleep(Duration::from_millis(50));

    let sets = flood_sets().lock().expect("sets").clone();
    assert_eq!(
        sets.len(),
        1,
        "expected 6 Sets to coalesce into 1, got {sets:?}"
    );
    assert!(
        (sets[0] - 0.6).abs() < 1e-9,
        "expected final value 0.6, got {}",
        sets[0]
    );
    assert_eq!(host.metrics().coalesced_invokes, 5);

    host.shutdown();
}
