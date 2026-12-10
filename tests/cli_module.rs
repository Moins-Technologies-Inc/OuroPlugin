//! TDD tests for `ouro_plugin::cli` (`list`, `enable`, `disable`, `grant`, `revoke`, `status`)
//! compiled cleanly with `--no-default-features` (CORE-008 Slice 4).

use std::fs;
use std::os::unix::fs::PermissionsExt;

use ouro_config::{ConfigDirs, app_name};
use ouro_plugin::cli::{CliContext, Command, ExitCode, run};
use ouro_plugin::{Manifest, Module, ModuleError, NET_GRANT_WARNING, PathEnv, manifest, modules};

#[test]
fn cli_list_enable_disable_grant_revoke_status_workflow() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let env = PathEnv::for_home(home.clone());

    let mod_dir = env.xdg_config_home.join("ouro/modules/casa");
    fs::create_dir_all(&mod_dir).expect("mkdir");
    let bin = home.join("casa-bin");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").expect("write");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        mod_dir.join("module.toml"),
        format!(
            r#"schema = 1
id = "casa"
name = "Casa"
version = "0.2.0"
api = "1.0"
icon = "go-home"
placements = ["quick-tile"]
capabilities = ["host.notice", "net"]

[run]
transport = "spawn"
exec = "{}"
"#,
            bin.display()
        ),
    )
    .expect("write manifest");

    let ctx = CliContext::new(
        app_name!("ouro-cli-test"),
        ConfigDirs::under(tmp.path()),
        env,
        &[],
    );

    let mut out = Vec::new();
    let code = run(Command::List, &ctx, &mut out).expect("list");
    assert_eq!(code, ExitCode::OK);
    let list_text = String::from_utf8(out).expect("utf8");
    assert!(list_text.contains("casa"), "list={list_text}");

    let mut out = Vec::new();
    let res = run(
        Command::Grant {
            id: "casa",
            caps: &["dbus.session"],
        },
        &ctx,
        &mut out,
    );
    assert!(res.is_err(), "non-grantable cap must fail");

    let mut out = Vec::new();
    let code = run(
        Command::Grant {
            id: "casa",
            caps: &["host.notice", "net"],
        },
        &ctx,
        &mut out,
    )
    .expect("grant");
    assert_eq!(code, ExitCode::OK);
    let grant_text = String::from_utf8(out).expect("utf8");
    assert!(
        grant_text.contains(NET_GRANT_WARNING),
        "expected net warning in output: {grant_text}"
    );

    let mut out = Vec::new();
    let code = run(Command::Enable { id: "casa" }, &ctx, &mut out).expect("enable");
    assert_eq!(code, ExitCode::OK);

    let mut out = Vec::new();
    let code = run(Command::Status { id: Some("casa") }, &ctx, &mut out).expect("status");
    assert_eq!(code, ExitCode::OK);
    let status_text = String::from_utf8(out).expect("utf8");
    assert!(status_text.contains("casa"), "status={status_text}");
    assert!(status_text.contains("host.notice"), "status={status_text}");

    let mut out = Vec::new();
    let code = run(
        Command::Revoke {
            id: "casa",
            caps: &["net"],
        },
        &ctx,
        &mut out,
    )
    .expect("revoke");
    assert_eq!(code, ExitCode::OK);

    let mut out = Vec::new();
    let code = run(Command::Disable { id: "casa" }, &ctx, &mut out).expect("disable");
    assert_eq!(code, ExitCode::OK);
}

struct BuiltinPower;
impl BuiltinPower {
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

impl Module for BuiltinPower {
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

modules!(BuiltinPower);

#[test]
fn cli_builtin_alias_beats_alphabetically_earlier_external_module() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let env = PathEnv::for_home(home.clone());

    let mod_dir = env.xdg_config_home.join("ouro/modules/aaa");
    fs::create_dir_all(&mod_dir).expect("mkdir");
    let bin = home.join("aaa-bin");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").expect("write");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        mod_dir.join("module.toml"),
        format!(
            r#"schema = 1
id = "aaa"
name = "External AAA"
version = "0.1.0"
api = "1.0"
icon = "application-x-executable"
placements = ["quick-tile"]
aliases = ["battery"]
capabilities = ["host.notice"]

[run]
transport = "spawn"
exec = "{}"
"#,
            bin.display()
        ),
    )
    .expect("write manifest");

    let ctx = CliContext::new(
        app_name!("ouro-cli-alias-test"),
        ConfigDirs::under(tmp.path()),
        env,
        BUILTINS,
    );

    let mut out = Vec::new();
    let code = run(
        Command::Status {
            id: Some("battery"),
        },
        &ctx,
        &mut out,
    )
    .expect("status");
    assert_eq!(code, ExitCode::OK);
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.starts_with("power "),
        "expected built-in power to win alias 'battery' over external 'aaa', got: {text}"
    );
    assert!(
        !text.starts_with("aaa "),
        "external module must not shadow built-in alias: {text}"
    );
}
