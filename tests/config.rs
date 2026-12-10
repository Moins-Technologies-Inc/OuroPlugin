//! Target tests for `[plugin]` config (`PluginConfig`), ranges, `DynamicTable`, and `schema`.

use ouro_config::{ConfigDirs, OpenOptions, Registry, Section, Store};
use ouro_plugin::{PluginConfig, SandboxPolicy};

#[test]
fn plugin_config_defaults_match_a8_and_plan() {
    let cfg = PluginConfig::default();
    assert_eq!(
        cfg.enabled(),
        &[
            "power",
            "audio",
            "network",
            "bluetooth",
            "media",
            "user-switch",
            "notifications",
        ]
    );
    assert!(cfg.disabled().is_empty());
    assert!(*cfg.external());
    assert_eq!(cfg.search_path().len(), 3);
    assert!(cfg.trusted().is_empty());
    assert_eq!(*cfg.sandbox(), SandboxPolicy::Required);
    assert_eq!(cfg.bwrap_path().to_str(), Some("/usr/bin/bwrap"));
    assert_eq!(
        cfg.dbus_proxy_path().to_str(),
        Some("/usr/bin/xdg-dbus-proxy")
    );
    assert_eq!(
        cfg.systemd_run_path().to_str(),
        Some("/usr/bin/systemd-run")
    );
    assert!(cfg.sandbox_deny_extra().is_empty());
    assert!(cfg.sandbox_ro_roots_extra().is_empty());
    assert!(cfg.grants().is_empty());
    assert!(cfg.external_settings().is_empty());
    assert_eq!(*cfg.handshake_timeout_ms(), 2_000);
    assert_eq!(*cfg.call_timeout_ms(), 1_000);
    assert_eq!(*cfg.kill_grace_ms(), 2_000);
    assert_eq!(*cfg.hang_timeouts(), 3);
    assert_eq!(*cfg.invalid_view_limit(), 10);
    assert_eq!(*cfg.host_calls_in_flight(), 8);
    assert_eq!(
        cfg.restart_backoff_ms(),
        &[1_000, 2_000, 5_000, 15_000, 60_000]
    );
    assert_eq!(*cfg.max_restarts(), 5);
    assert_eq!(*cfg.restart_window_s(), 600);
    assert_eq!(*cfg.builtin_budget_ms(), 50);
    assert!(*cfg.queue_per_module());
    assert_eq!(*cfg.queue_capacity(), 64);
    assert_eq!(*cfg.max_nodes(), 512);
    assert_eq!(*cfg.max_view_bytes(), 65_536);
    assert_eq!(*cfg.default_memory_mb(), 256);
    assert_eq!(*cfg.default_tasks(), 64);
    assert_eq!(PluginConfig::NAMESPACE, "plugin");

    let mut errs = Vec::new();
    cfg.validate(&mut errs);
    assert!(errs.is_empty(), "defaults must validate: {errs:?}");
}

fn load_plugin_toml(toml_body: &str) -> (PluginConfig, Vec<ouro_config::ConfigWarning>) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg_dir = tmp.path().join("config/ouro");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir");
    std::fs::write(cfg_dir.join("config.toml"), toml_body).expect("write config");
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .expect("registry");
    let opts = OpenOptions::user(
        ouro_config::app_name!("plugin-test"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &registry).expect("store open");
    let cfg = store.get::<PluginConfig>().expect("get PluginConfig");
    ((*cfg).clone(), warnings)
}

#[test]
fn plugin_config_ranges_reject_out_of_bounds_values() {
    let (cfg, warnings) = load_plugin_toml(
        r#"
[plugin]
hang_timeouts = 21
invalid_view_limit = 0
host_calls_in_flight = 65
queue_capacity = 4
"#,
    );
    assert_eq!(*cfg.hang_timeouts(), 3);
    assert_eq!(*cfg.invalid_view_limit(), 10);
    assert_eq!(*cfg.host_calls_in_flight(), 8);
    assert_eq!(*cfg.queue_capacity(), 64);
    let non_layer_warnings: Vec<_> = warnings
        .iter()
        .filter(|w| !matches!(w, ouro_config::ConfigWarning::MissingLayerTarget { .. }))
        .collect();
    assert!(
        !non_layer_warnings.is_empty(),
        "expected validation warnings for out-of-range keys"
    );
}

#[test]
fn plugin_config_deserialises_dynamic_table_external_settings() {
    let (cfg, warnings) = load_plugin_toml(
        r#"
[plugin]
sandbox = "off"
hang_timeouts = 1
invalid_view_limit = 50
host_calls_in_flight = 64
queue_capacity = 4096

[plugin.grants]
casa = ["host.open-page", "net", "fs.data"]

[plugin.external_settings.casa]
refresh_s = 30
endpoint = "home.local"
enabled = true
"#,
    );
    let non_layer_warnings: Vec<_> = warnings
        .iter()
        .filter(|w| !matches!(w, ouro_config::ConfigWarning::MissingLayerTarget { .. }))
        .collect();
    assert!(
        non_layer_warnings.is_empty(),
        "unexpected validation warnings: {non_layer_warnings:?}"
    );
    assert_eq!(*cfg.sandbox(), SandboxPolicy::Off);
    assert_eq!(*cfg.hang_timeouts(), 1);
    assert_eq!(*cfg.invalid_view_limit(), 50);
    assert_eq!(*cfg.host_calls_in_flight(), 64);
    assert_eq!(*cfg.queue_capacity(), 4096);
    assert_eq!(
        cfg.grants().get("casa").map(Vec::as_slice),
        Some(
            [
                "host.open-page".to_owned(),
                "net".to_owned(),
                "fs.data".to_owned()
            ]
            .as_slice()
        )
    );
    let casa = cfg
        .external_settings()
        .get("casa")
        .expect("casa external_settings");
    assert_eq!(casa.get_i64("refresh_s"), Some(30));
    assert_eq!(casa.get_str("endpoint"), Some("home.local"));
    assert_eq!(casa.get_bool("enabled"), Some(true));
}

#[cfg(feature = "schema")]
#[test]
fn schema_json_includes_plugin_section() {
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .expect("registry");
    let schema = ouro_config::schema_json(&registry, None);
    let text = schema.to_string();
    assert!(text.contains("\"plugin\""), "schema missing plugin: {text}");
    assert!(text.contains("sandbox"), "schema missing sandbox: {text}");
    assert!(
        text.contains("external_settings"),
        "schema missing external_settings: {text}"
    );
    assert!(
        text.contains("host_calls_in_flight"),
        "schema missing host_calls_in_flight: {text}"
    );
}
