//! TDD tests for external `module.toml` discovery, spanned parsing, `exec` tamper checks,
//! `[limits]` clamping, `session-bus` trust gating, API 1.1 mismatch, and inotify watch
//! (CORE-008 Slice 4, Moins-Technologies-Inc/OuroPlugin#4).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
use ouro_ipc::{Bus, BusKind, IpcConfig};
use ouro_plugin::{
    ApiVersion, ExecRejection, Host, Manifest, ManifestWatcher, Module, ModuleError, PathEnv,
    PluginConfig, PluginError, Reason, SettingType, Source, Status, Transport, manifest, modules,
    parse_manifest_file, validate_exec_path,
};

struct DummyPower;
impl DummyPower {
    const MANIFEST: &'static Manifest = &manifest! {
        id: "power",
        name: "Power",
        caps: [UiQuickTile],
        place: [QuickTile],
        aliases: ["battery"],
        icon: "battery-good",
    };

    fn make(_deps: &ouro_plugin::Deps<'_>) -> Result<Box<dyn Module>, ModuleError> {
        Ok(Box::new(Self))
    }
}

impl Module for DummyPower {
    fn manifest(&self) -> &Manifest {
        Self::MANIFEST
    }
    fn start(&mut self, _ctx: &mut ouro_plugin::Ctx<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
    fn view(&self, _out: &mut ouro_plugin::ViewBuilder<'_>) {}
    fn invoke(
        &mut self,
        _node: ouro_plugin::NodeId,
        _action: ouro_plugin::Action<'_>,
        _ctx: &mut ouro_plugin::Ctx<'_>,
    ) -> Result<(), ModuleError> {
        Ok(())
    }
    fn event(
        &mut self,
        _ev: &ouro_plugin::HostEvent,
        _ctx: &mut ouro_plugin::Ctx<'_>,
    ) -> Result<(), ModuleError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

modules!(DummyPower);

fn cfg_with(overrides: &[(&str, String)]) -> PluginConfig {
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .expect("registry");
    let dirs = ConfigDirs {
        config_dir: None,
        share_dir: PathBuf::from("/nonexistent"),
        etc_dir: PathBuf::from("/nonexistent"),
        runtime_dir: None,
        hostname: None,
        env: Vec::new(),
        overrides: overrides
            .iter()
            .map(|(k, v)| (KeyPath::field("plugin", k), v.clone()))
            .collect(),
    };
    let opts = OpenOptions::user(ouro_config::app_name!("manifest-test"), dirs);
    let (store, _) = Store::open(&opts, &registry).expect("store");
    (*store.get::<PluginConfig>().expect("plugin cfg")).clone()
}

fn make_exec(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, b"#!/bin/sh\nexit 0\n").expect("write exec");
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).expect("chmod");
    p
}

fn valid_toml(id: &str, exec_path: &Path, extra: &str) -> String {
    format!(
        r#"schema = 1
id = "{id}"
name = "Demo {id}"
version = "0.1.0"
api = "1.0"
icon = "applications-system"
placements = ["quick-tile", "page"]
capabilities = ["host.notice", "fs.data"]
{extra}
[run]
transport = "spawn"
exec = "{}"
args = ["--module"]
"#,
        exec_path.display()
    )
}

#[test]
fn parse_manifest_syntax_and_field_errors_carry_path_line_col_and_never_rewrite() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();

    let bad_syntax = tmp.path().join("bad_syntax.toml");
    let raw_syntax = "schema = 1\nid = \"demo\"\nname = [\n";
    fs::write(&bad_syntax, raw_syntax).expect("write");
    let err = parse_manifest_file(&bad_syntax, &cfg, &env).expect_err("must fail syntax");
    let msg = err.to_string();
    assert!(msg.contains(&bad_syntax.display().to_string()), "msg={msg}");
    assert!(
        err.line.is_some() && err.col.is_some(),
        "missing span: {err:?}"
    );
    assert_eq!(fs::read_to_string(&bad_syntax).expect("read"), raw_syntax);

    let bad_schema = tmp.path().join("bad_schema.toml");
    let exec_p = make_exec(tmp.path(), "ok-bin", 0o755);
    let raw_schema = valid_toml("demo", &exec_p, "").replace("schema = 1", "schema = 99");
    fs::write(&bad_schema, &raw_schema).expect("write");
    let err = parse_manifest_file(&bad_schema, &cfg, &env).expect_err("must fail schema");
    assert_eq!(err.field.as_deref(), Some("schema"));
    assert_eq!(err.line, Some(1));
    assert!(err.col.is_some());
    assert_eq!(fs::read_to_string(&bad_schema).expect("read"), raw_schema);

    let bad_id = tmp.path().join("bad_id.toml");
    fs::write(&bad_id, valid_toml("Bad_ID", &exec_p, "")).expect("write");
    let err = parse_manifest_file(&bad_id, &cfg, &env).expect_err("must fail id");
    assert_eq!(err.field.as_deref(), Some("id"));
    assert_eq!(err.line, Some(2));
}

#[test]
fn unknown_keys_produce_warnings_and_limits_are_clamped_to_4x_defaults() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();
    let exec_p = make_exec(tmp.path(), "mod-bin", 0o755);

    let toml_text = format!(
        "{}\n[limits]\nmemory_mb = 999999\ntasks = 999999\nnice = 15\n[settings.refresh_s]\ntype = \"int\"\ndefault = 30\nmin = 5\nmax = 3600\ndoc = \"Refresh interval\"\n",
        valid_toml("casa", &exec_p, "future_key = true\n")
    );
    let manifest_path = tmp.path().join("module.toml");
    fs::write(&manifest_path, toml_text).expect("write");

    let parsed = parse_manifest_file(&manifest_path, &cfg, &env).expect("valid manifest");
    assert!(!parsed.warnings.is_empty(), "expected unknown-key warning");
    assert!(parsed.warnings.iter().any(|w| w.field == "future_key"));

    match &parsed.manifest.source {
        Source::External {
            limits, settings, ..
        } => {
            assert_eq!(limits.memory_mb, Some(*cfg.default_memory_mb() * 4));
            assert_eq!(limits.tasks, Some(*cfg.default_tasks() * 4));
            assert_eq!(limits.nice, Some(15));
            assert_eq!(settings.len(), 1);
            assert_eq!(settings[0].key, "refresh_s");
            assert_eq!(settings[0].ty, SettingType::Int);
        }
        Source::Builtin => panic!("expected external source"),
    }
}

#[test]
fn exec_tamper_checks_refuse_relative_missing_symlink_nonexec_and_world_writable() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();

    let rel_toml = tmp.path().join("rel.toml");
    fs::write(&rel_toml, valid_toml("m1", Path::new("bin/mod"), "")).expect("write");
    let err = parse_manifest_file(&rel_toml, &cfg, &env).expect_err("relative exec");
    assert_eq!(err.field.as_deref(), Some("run.exec"));

    let missing_toml = tmp.path().join("missing.toml");
    fs::write(
        &missing_toml,
        valid_toml("m2", &tmp.path().join("does-not-exist"), ""),
    )
    .expect("write");
    assert!(parse_manifest_file(&missing_toml, &cfg, &env).is_err());

    let real_bin = make_exec(tmp.path(), "real-bin", 0o755);
    let link_bin = tmp.path().join("link-bin");
    symlink(&real_bin, &link_bin).expect("symlink");
    let link_toml = tmp.path().join("link.toml");
    fs::write(&link_toml, valid_toml("m3", &link_bin, "")).expect("write");
    assert!(parse_manifest_file(&link_toml, &cfg, &env).is_err());

    let noexec_bin = make_exec(tmp.path(), "noexec-bin", 0o644);
    let noexec_toml = tmp.path().join("noexec.toml");
    fs::write(&noexec_toml, valid_toml("m4", &noexec_bin, "")).expect("write");
    assert!(parse_manifest_file(&noexec_toml, &cfg, &env).is_err());

    let ww_bin = make_exec(tmp.path(), "ww-bin", 0o777);
    let ww_toml = tmp.path().join("ww.toml");
    fs::write(&ww_toml, valid_toml("m5", &ww_bin, "")).expect("write");
    assert!(parse_manifest_file(&ww_toml, &cfg, &env).is_err());
}

#[test]
fn session_bus_transport_refused_for_untrusted_and_allowed_for_trusted() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let manifest_path = tmp.path().join("module.toml");
    let toml_text = r#"schema = 1
id = "ourolink"
name = "OuroLink"
version = "0.1.0"
api = "1.0"
icon = "network-wired"
placements = ["page"]
capabilities = ["host.notice"]

[run]
transport = "session-bus"
bus_name = "tech.moins.Ouro.LinkModule"
"#;
    fs::write(&manifest_path, toml_text).expect("write");

    let untrusted_cfg = PluginConfig::default();
    let err = parse_manifest_file(&manifest_path, &untrusted_cfg, &env)
        .expect_err("untrusted session-bus must fail");
    assert_eq!(err.field.as_deref(), Some("run.transport"));

    let trusted_cfg = cfg_with(&[("trusted", "[\"ourolink\"]".to_owned())]);
    let parsed = parse_manifest_file(&manifest_path, &trusted_cfg, &env)
        .expect("trusted session-bus must pass");
    match &parsed.manifest.source {
        Source::External {
            transport,
            bus_name,
            ..
        } => {
            assert_eq!(*transport, Transport::SessionBus);
            assert_eq!(bus_name.as_deref(), Some("tech.moins.Ouro.LinkModule"));
        }
        Source::Builtin => panic!("expected external"),
    }
}

#[test]
fn host_discover_precedence_builtins_win_and_api_1_1_is_disabled_api_mismatch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let exec_p = make_exec(tmp.path(), "ext-bin", 0o755);

    let cfg_dir = env.xdg_config_home.join("ouro/modules");
    let data_dir = env.xdg_data_home.join("ouro/modules");
    let sys_dir = tmp.path().join("usr/share/ouro/modules");
    fs::create_dir_all(cfg_dir.join("power")).expect("mkdir");
    fs::create_dir_all(cfg_dir.join("casa")).expect("mkdir");
    fs::create_dir_all(data_dir.join("casa")).expect("mkdir");
    fs::create_dir_all(sys_dir.join("future")).expect("mkdir");

    fs::write(
        cfg_dir.join("power/module.toml"),
        valid_toml("power", &exec_p, ""),
    )
    .expect("write");
    fs::write(
        cfg_dir.join("casa/module.toml"),
        valid_toml("casa", &exec_p, "aliases = [\"home\", \"battery\"]\n"),
    )
    .expect("write");
    fs::write(
        data_dir.join("casa/module.toml"),
        valid_toml("casa", &exec_p, "").replace("Demo casa", "Shadow casa"),
    )
    .expect("write");
    fs::write(
        sys_dir.join("future/module.toml"),
        valid_toml("future", &exec_p, "").replace("api = \"1.0\"", "api = \"1.1\""),
    )
    .expect("write");

    let ex = ouro_test::exec().clone();
    let bus = Bus::lazy(
        &ex,
        BusKind::Address("unix:path=/nonexistent-discover.sock".to_owned()),
        &IpcConfig::default(),
    );

    let search_toml = format!(
        "[\"{}\", \"{}\", \"{}\"]",
        cfg_dir.display(),
        data_dir.display(),
        sys_dir.display()
    );
    let cfg = cfg_with(&[("search_path", search_toml)]);
    let mut host = Host::new(&ex, &bus, &cfg, BUILTINS).expect("host");
    let report = host.discover_with_env(&env);

    assert_eq!(report.builtins, 1);
    assert_eq!(report.discovered.len(), 2, "casa + future: {report:?}");
    assert_eq!(report.duplicates.len(), 2, "power + data/casa: {report:?}");
    assert!(report.invalid.is_empty(), "invalid={:?}", report.invalid);

    assert_eq!(
        host.resolve_alias("battery").map(|m| m.as_str()),
        Some("power")
    );
    assert_eq!(host.resolve_alias("home").map(|m| m.as_str()), Some("casa"));

    let casa_id = ouro_plugin::ModuleId::from_static("casa");
    assert_eq!(
        host.manifest(&casa_id).map(|m| m.name.as_ref()),
        Some("Demo casa")
    );

    let future_id = ouro_plugin::ModuleId::from_static("future");
    assert_eq!(
        host.status_of(&future_id),
        Some(Status::Disabled(Reason::ApiMismatch {
            required: ApiVersion { major: 1, minor: 1 },
            host: ApiVersion { major: 1, minor: 0 },
        }))
    );
    assert!(matches!(
        host.set_enabled(&future_id, true),
        Err(PluginError::ApiMismatch { .. })
    ));

    host.shutdown();
}

#[test]
fn manifest_watcher_detects_new_manifest_via_exec_watch_fd() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let search_dir = tmp.path().join("modules");
    fs::create_dir_all(&search_dir).expect("mkdir");

    let ex = ouro_test::exec().clone();
    let mut watcher =
        ManifestWatcher::new(&ex, std::slice::from_ref(&search_dir)).expect("watcher");
    assert!(watcher.watched_count() >= 1);

    let mod_dir = search_dir.join("newmod");
    fs::create_dir_all(&mod_dir).expect("mkdir");
    fs::write(mod_dir.join("module.toml"), "schema = 1\n").expect("write");

    let changed = watcher.wait_event_timeout(Duration::from_secs(2));
    assert!(
        changed,
        "expected inotify event for newly created module dir"
    );
}

#[test]
fn exec_path_rejects_untrusted_owner() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let exec_p = make_exec(tmp.path(), "owner-check-bin", 0o755);
    let env = PathEnv::for_home(tmp.path().to_path_buf());

    assert_eq!(validate_exec_path(&exec_p, env.euid), Ok(()));

    // When running as a non-root user, a different expected_euid must trigger UntrustedOwner
    // both directly and via `parse_manifest_file`.
    if env.euid != 0 {
        let wrong_euid = env.euid.wrapping_add(1);
        assert_eq!(
            validate_exec_path(&exec_p, wrong_euid),
            Err(ExecRejection::UntrustedOwner)
        );

        let manifest_path = tmp.path().join("module.toml");
        fs::write(&manifest_path, valid_toml("ownercheck", &exec_p, "")).expect("write");
        let mut wrong_env = env;
        wrong_env.euid = wrong_euid;
        let err = parse_manifest_file(&manifest_path, &PluginConfig::default(), &wrong_env)
            .expect_err("expected untrusted owner rejection");
        assert!(
            err.to_string().contains("not trusted"),
            "unexpected error: {err}"
        );
    }
}
