//! Security TDD tests for the capability validator, allow-list-first + bidirectional deny-list
//! `fs.ro`, `openat2(RESOLVE_NO_SYMLINKS)` walk, `fs.data` `AT_SYMLINK_NOFOLLOW` + owner/0700
//! check, `dbus.talk` 1.0 allow-list, `net` grant warning, typed `[settings.*]` validation,
//! and grant store diffing/persistence (CORE-008 Slice 4, Moins-Technologies-Inc/OuroPlugin#4).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};

use ouro_config::{ConfigDirs, DynamicTable, KeyPath, OpenOptions, Registry, Store, app_name};
use ouro_plugin::{
    CapRejection, Capability, CapabilityValidator, ModuleId, NET_GRANT_WARNING, PathEnv,
    PluginConfig, SettingSchema, SettingType, SettingValue, diff_grants, parse_capability,
    persist_grants, revoke_grants, validate_external_settings,
};

fn cfg_with(overrides: &[(&str, String)]) -> PluginConfig {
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
            .map(|(k, v)| (KeyPath::field("plugin", k), v.clone()))
            .collect(),
    };
    let opts = OpenOptions::user(app_name!("caps-test"), dirs);
    let (store, _) = Store::open(&opts, &registry).expect("store");
    (*store.get::<PluginConfig>().expect("plugin cfg")).clone()
}

#[test]
fn non_grantable_capabilities_are_refused() {
    for raw in [
        "dbus.session",
        "dbus.system",
        "fs.rw:/tmp",
        "fs.rw:*",
        "fs.rw",
        "ui.secret-input",
    ] {
        let res = parse_capability(raw);
        assert!(
            matches!(res, Err(CapRejection::NonGrantable { .. })),
            "expected NonGrantable for {raw}, got {res:?}"
        );
    }
}

#[test]
fn fs_ro_refuses_broad_paths_protected_paths_outside_roots_and_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let env = PathEnv::for_home(home.clone());
    let id = ModuleId::from_static("casa");

    for rel in [
        ".ssh",
        ".gnupg",
        ".pki",
        ".local/share/keyrings",
        ".password-store",
        ".config/Bitwarden",
        ".config/Bitwarden CLI",
        ".mozilla",
        ".config/vivaldi",
        ".config/chromium",
        ".config/google-chrome",
        ".config/BraveSoftware",
        ".var",
        ".config/ouro",
        ".local/share/ouro",
        ".config/systemd",
        ".config/autostart",
        ".config/environment.d",
        ".local/share/applications",
        ".config/hypr",
        ".config/fish",
        ".local/share/fish",
        ".aws",
        ".kube",
        ".docker",
        ".config/gh",
        ".cargo",
        ".hermes",
        ".config/hermes",
        ".cloudflared",
        ".config/rclone",
        ".config/onedrive",
        ".local/share/onedrive",
        ".config/Code",
        ".vscode",
        ".vscode-oss",
        ".config/spotify-player",
        ".cache/spotify-player",
        ".thunderbird",
        ".config/Mullvad VPN",
        ".config/mailcraft",
        ".local/share/mailcraft",
        "dev",
        "notes",
        "Documents/project",
        "DocumentsEvil",
        ".config/casa",
        ".config/ouro-casa",
        ".local/share/casa",
    ] {
        fs::create_dir_all(home.join(rel)).expect("mkdir");
    }
    for file in [
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".bash_history",
        ".zsh_history",
        ".netrc",
        ".cargo/credentials.toml",
    ] {
        fs::write(home.join(file), b"dummy").expect("write");
    }

    fs::create_dir_all(home.join("Documents/secret-extra")).expect("mkdir");
    let cfg = cfg_with(&[
        (
            "sandbox_ro_roots_extra",
            format!(
                "[\"{}\", \"{}\"]",
                home.display(),
                home.join(".config").display()
            ),
        ),
        (
            "sandbox_deny_extra",
            format!("[\"{}\"]", home.join("Documents/secret-extra").display()),
        ),
    ]);

    let validator = CapabilityValidator::new(&cfg, env.clone());

    for broad in [
        "~",
        "~/.config",
        "~/.local",
        "~/.local/share",
        "~/.cache",
        "~/.config/ouro/..",
        "/",
    ] {
        assert!(
            validator.validate_fs_ro(&id, broad, false).is_err(),
            "broad path must be refused: {broad}"
        );
    }

    for denied in [
        "~/.ssh",
        "~/.ssh/id_ed25519",
        "~/.gnupg",
        "~/.pki",
        "~/.local/share/keyrings",
        "~/.password-store",
        "~/.config/Bitwarden",
        "~/.config/Bitwarden CLI",
        "~/.mozilla",
        "~/.config/vivaldi",
        "~/.config/chromium",
        "~/.config/google-chrome",
        "~/.config/BraveSoftware",
        "~/.var",
        "~/.config/ouro",
        "~/.local/share/ouro",
        "~/.config/systemd",
        "~/.config/autostart",
        "~/.config/environment.d",
        "~/.local/share/applications",
        "~/.config/hypr",
        "~/.config/fish",
        "~/.local/share/fish",
        "~/.bashrc",
        "~/.bash_profile",
        "~/.profile",
        "~/.zshrc",
        "~/.zshenv",
        "~/.bash_history",
        "~/.zsh_history",
        "~/.netrc",
        "~/.aws",
        "~/.kube",
        "~/.docker",
        "~/.config/gh",
        "~/.cargo/credentials.toml",
        "~/.hermes",
        "~/.config/hermes",
        "~/.cloudflared",
        "~/.config/rclone",
        "~/.config/onedrive",
        "~/.local/share/onedrive",
        "~/.config/Code",
        "~/.vscode",
        "~/.vscode-oss",
        "~/.config/spotify-player",
        "~/.cache/spotify-player",
        "~/.thunderbird",
        "~/.config/Mullvad VPN",
        "~/.config/mailcraft",
        "~/.local/share/mailcraft",
        "~/dev",
        "~/Documents/secret-extra",
        // Ancestors that CONTAIN a deny-listed path (exercises reverse direction `denied.starts_with(path)`)
        "~/Documents",
        "~/.cargo",
    ] {
        assert!(
            validator.validate_fs_ro(&id, denied, false).is_err(),
            "denied path must be refused: {denied}"
        );
    }

    let strict_cfg = PluginConfig::default();
    let strict_val = CapabilityValidator::new(&strict_cfg, env);
    for outside in ["~/notes", "~/DocumentsEvil", "/etc/passwd", "relative/path"] {
        assert!(
            strict_val.validate_fs_ro(&id, outside, false).is_err(),
            "outside-root path must be refused: {outside}"
        );
    }

    for ok in [
        "$XDG_CONFIG_HOME/casa",
        "$XDG_CONFIG_HOME/ouro-casa/",
        "$XDG_DATA_HOME/casa",
        "~/Documents/project",
    ] {
        assert!(
            strict_val.validate_fs_ro(&id, ok, false).is_ok(),
            "expected valid path: {ok}"
        );
    }

    let evil_link = home.join("Documents/evil-link");
    symlink(home.join(".ssh"), &evil_link).expect("symlink");
    assert!(matches!(
        strict_val.validate_fs_ro(&id, "~/Documents/evil-link", false),
        Err(CapRejection::FsRoSymlink { .. })
    ));

    let target = home.join("Documents/swap");
    fs::create_dir_all(&target).expect("mkdir");
    assert!(
        strict_val
            .validate_fs_ro(&id, "~/Documents/swap", true)
            .is_ok()
    );
    fs::remove_dir(&target).expect("rmdir");
    symlink(home.join(".ssh"), &target).expect("symlink");
    assert!(matches!(
        strict_val.validate_fs_ro(&id, "~/Documents/swap", true),
        Err(CapRejection::FsRoSymlink { .. })
    ));

    let bad_utf8 = OsStr::from_bytes(b"/usr/share/\xffbad");
    assert!(strict_val.validate_fs_ro_os(&id, bad_utf8, false).is_err());
}

#[test]
fn dbus_talk_allow_list_and_net_grant_warning() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = PluginConfig::default();
    let validator = CapabilityValidator::new(&cfg, PathEnv::for_home(tmp.path().to_path_buf()));
    let id = ModuleId::from_static("media-ext");

    assert!(
        validator
            .validate_capability(
                &id,
                &Capability::DbusTalk("org.mpris.MediaPlayer2.*".into())
            )
            .is_ok()
    );
    assert!(
        validator
            .validate_capability(
                &id,
                &Capability::DbusTalk("org.mpris.MediaPlayer2.spotify".into())
            )
            .is_ok()
    );

    for denied in [
        "org.freedesktop.systemd1.Manager",
        "tech.moins.Ouro.Privileged",
        "org.freedesktop.secrets",
        "org.freedesktop.portal.Desktop",
        "*",
        "org.mpris.MediaPlayer2.",
        "org.mpris.MediaPlayer2..evil",
    ] {
        assert!(
            validator
                .validate_capability(&id, &Capability::DbusTalk(denied.to_owned().into()))
                .is_err(),
            "expected refusal for dbus.talk:{denied}"
        );
    }

    assert!(
        NET_GRANT_WARNING.contains("network access, including local services of other programs")
    );
    assert!(NET_GRANT_WARNING.contains("@/tmp/.X11-unix/X*"));
    assert_eq!(Capability::Net.grant_description(), NET_GRANT_WARNING);
}

#[test]
fn fs_data_enforces_no_symlink_owner_and_0700() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();
    let validator = CapabilityValidator::new(&cfg, env.clone());
    let id = ModuleId::from_static("casa");

    let dir = validator.prepare_fs_data(&id).expect("create fs.data");
    let mode = fs::symlink_metadata(&dir)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(validator.prepare_fs_data(&id).is_err());

    fs::remove_dir(&dir).expect("rmdir");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("mkdir");
    symlink(&elsewhere, &dir).expect("symlink");
    assert!(validator.prepare_fs_data(&id).is_err());

    fs::remove_file(&dir).expect("unlink");
    fs::create_dir_all(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let mut other_env = env;
    other_env.euid = other_env.euid.wrapping_add(1);
    let other_validator = CapabilityValidator::new(&cfg, other_env);
    assert!(other_validator.prepare_fs_data(&id).is_err());
}

#[test]
fn grant_diff_persistence_backup_and_external_settings_validation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry = Registry::builder()
        .with::<PluginConfig>()
        .build()
        .expect("reg");
    let opts = OpenOptions::user(app_name!("ouro-plugin-test"), ConfigDirs::under(tmp.path()));
    let (mut store, _) = Store::open(&opts, &registry).expect("open store");
    let id = ModuleId::from_static("casa");

    persist_grants(
        &mut store,
        &id,
        &[Capability::HostNotice, Capability::FsData],
    )
    .expect("persist");
    let cfg = store.get::<PluginConfig>().expect("get");
    assert_eq!(
        cfg.grants().get("casa").map(Vec::as_slice),
        Some(&["host.notice".to_owned(), "fs.data".to_owned()][..])
    );

    let diff = diff_grants(
        &[Capability::HostNotice, Capability::FsData],
        &[Capability::HostNotice, Capability::FsData, Capability::Net],
    );
    assert!(diff.needs_prompt());
    assert_eq!(diff.added, vec![Capability::Net]);
    assert_eq!(
        diff.unchanged,
        vec![Capability::HostNotice, Capability::FsData]
    );
    assert!(diff.removed.is_empty());

    persist_grants(&mut store, &id, &[Capability::HostNotice, Capability::Net]).expect("persist 2");
    let config_dir = tmp.path().join("config/ouro");
    let has_backup = fs::read_dir(&config_dir)
        .expect("readdir")
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".bak-"));
    assert!(
        has_backup,
        "expected ouro-config backup in {}",
        config_dir.display()
    );

    revoke_grants(&mut store, &id, Some(&[Capability::Net])).expect("revoke one");
    let cfg = store.get::<PluginConfig>().expect("get");
    assert_eq!(
        cfg.grants().get("casa").map(Vec::as_slice),
        Some(&["host.notice".to_owned()][..])
    );

    let schemas = vec![
        SettingSchema {
            key: "refresh_s".into(),
            ty: SettingType::Int,
            doc: "Refresh seconds".into(),
            default: Some(SettingValue::Int(30)),
            min: Some(SettingValue::Int(5)),
            max: Some(SettingValue::Int(3600)),
        },
        SettingSchema {
            key: "enabled_flag".into(),
            ty: SettingType::Bool,
            doc: "Flag".into(),
            default: Some(SettingValue::Bool(true)),
            min: None,
            max: None,
        },
    ];

    let empty = DynamicTable::new();
    let validated = validate_external_settings(&schemas, &empty).expect("defaults");
    assert_eq!(validated.get("refresh_s"), Some(&SettingValue::Int(30)));
    assert_eq!(
        validated.get("enabled_flag"),
        Some(&SettingValue::Bool(true))
    );

    let doc: DynamicTable =
        toml_edit::de::from_str("refresh_s = 1\n").expect("parse dynamic table");
    assert!(validate_external_settings(&schemas, &doc).is_err());

    let bad_type: DynamicTable =
        toml_edit::de::from_str("refresh_s = \"fast\"\n").expect("parse dynamic table");
    assert!(validate_external_settings(&schemas, &bad_type).is_err());

    let unknown: DynamicTable =
        toml_edit::de::from_str("unknown_key = 1\n").expect("parse dynamic table");
    assert!(validate_external_settings(&schemas, &unknown).is_err());
}

#[test]
fn custom_xdg_homes_enforce_full_builtin_deny_list() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let custom_cfg = tmp.path().join("custom-xdg-config");
    let custom_data = tmp.path().join("custom-xdg-data");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&custom_cfg).expect("mkdir cfg");
    fs::create_dir_all(&custom_data).expect("mkdir data");

    let mut env = PathEnv::for_home(home);
    env.xdg_config_home = custom_cfg.clone();
    env.xdg_data_home = custom_data.clone();
    let cfg = PluginConfig::default();
    let validator = CapabilityValidator::new(&cfg, env);

    // Every `.config/<sub>` and `.local/share/<sub>` entry in BUILTIN_DENY_LIST must be refused
    // under customized XDG_CONFIG_HOME / XDG_DATA_HOME even when the module ID matches `<sub>`
    // (which puts `$XDG_CONFIG_HOME/<id>` or `$XDG_DATA_HOME/<id>` in the allow-list).
    let cfg_cases = [
        ("gh", "$XDG_CONFIG_HOME/gh", custom_cfg.join("gh")),
        (
            "systemd",
            "$XDG_CONFIG_HOME/systemd",
            custom_cfg.join("systemd"),
        ),
        ("ouro", "$XDG_CONFIG_HOME/ouro", custom_cfg.join("ouro")),
        (
            "mailcraft",
            "$XDG_CONFIG_HOME/mailcraft",
            custom_cfg.join("mailcraft"),
        ),
        (
            "rclone",
            "$XDG_CONFIG_HOME/rclone",
            custom_cfg.join("rclone"),
        ),
        ("fish", "$XDG_CONFIG_HOME/fish", custom_cfg.join("fish")),
    ];
    for (mod_id, xdg_raw, abs_path) in cfg_cases {
        fs::create_dir_all(&abs_path).expect("mkdir cfg target");
        let id = ModuleId::parse(mod_id).expect("valid id");
        let res_xdg = validator.validate_fs_ro(&id, xdg_raw, true);
        assert!(
            matches!(res_xdg, Err(CapRejection::FsRoDenied { .. })),
            "expected FsRoDenied for {mod_id} -> {xdg_raw}, got {res_xdg:?}"
        );
        let abs_str = abs_path.to_str().expect("utf8");
        let res_abs = validator.validate_fs_ro(&id, abs_str, true);
        assert!(
            matches!(res_abs, Err(CapRejection::FsRoDenied { .. })),
            "expected FsRoDenied for {mod_id} -> {abs_str}, got {res_abs:?}"
        );
    }

    let data_cases = [
        (
            "keyrings",
            "$XDG_DATA_HOME/keyrings",
            custom_data.join("keyrings"),
        ),
        ("ouro", "$XDG_DATA_HOME/ouro", custom_data.join("ouro")),
        (
            "mailcraft",
            "$XDG_DATA_HOME/mailcraft",
            custom_data.join("mailcraft"),
        ),
        (
            "applications",
            "$XDG_DATA_HOME/applications",
            custom_data.join("applications"),
        ),
    ];
    for (mod_id, xdg_raw, abs_path) in data_cases {
        fs::create_dir_all(&abs_path).expect("mkdir data target");
        let id = ModuleId::parse(mod_id).expect("valid id");
        let res_xdg = validator.validate_fs_ro(&id, xdg_raw, true);
        assert!(
            matches!(res_xdg, Err(CapRejection::FsRoDenied { .. })),
            "expected FsRoDenied for {mod_id} -> {xdg_raw}, got {res_xdg:?}"
        );
        let abs_str = abs_path.to_str().expect("utf8");
        let res_abs = validator.validate_fs_ro(&id, abs_str, true);
        assert!(
            matches!(res_abs, Err(CapRejection::FsRoDenied { .. })),
            "expected FsRoDenied for {mod_id} -> {abs_str}, got {res_abs:?}"
        );
    }
}

#[test]
fn fs_ro_rejects_double_slash_after_tilde_or_xdg_prefix() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();
    let validator = CapabilityValidator::new(&cfg, env);
    let id = ModuleId::from_static("casa");

    for bad in [
        "~//usr/share",
        "$HOME//usr/share",
        "$XDG_CONFIG_HOME//usr/share",
        "$XDG_DATA_HOME//usr/share",
    ] {
        let res = validator.validate_fs_ro(&id, bad, false);
        assert!(
            matches!(res, Err(CapRejection::FsRoInvalidPath { .. })),
            "expected FsRoInvalidPath for {bad}, got {res:?}"
        );
    }
}

#[test]
fn dbus_talk_enforces_max_len_and_no_leading_digit_segments() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();
    let validator = CapabilityValidator::new(&cfg, env);
    let id = ModuleId::from_static("media");

    let prefix = "org.mpris.MediaPlayer2.";
    let max_ok = format!("{prefix}{}", "a".repeat(255 - prefix.len()));
    assert_eq!(max_ok.len(), 255);
    assert!(
        validator
            .validate_capability(&id, &Capability::DbusTalk(max_ok.into()))
            .is_ok()
    );

    let too_long = format!("{prefix}{}", "a".repeat(256 - prefix.len()));
    assert_eq!(too_long.len(), 256);
    assert!(
        validator
            .validate_capability(&id, &Capability::DbusTalk(too_long.into()))
            .is_err()
    );

    for bad in [
        "org.mpris.MediaPlayer2.123player",
        "org.mpris.MediaPlayer2.vlc.123",
        "org.mpris.MediaPlayer2.0",
    ] {
        assert!(
            validator
                .validate_capability(&id, &Capability::DbusTalk(bad.to_owned().into()))
                .is_err(),
            "expected refusal for leading-digit segment: {bad}"
        );
    }
}

#[test]
fn fs_data_rejects_special_mode_bits_and_symlinked_parent_without_side_effects() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());
    let cfg = PluginConfig::default();
    let validator = CapabilityValidator::new(&cfg, env.clone());
    let id = ModuleId::from_static("casa");

    // 1. Symlinked `$XDG_DATA_HOME/ouro` must be rejected WITHOUT creating `module-data` inside
    //    the symlink target.
    fs::create_dir_all(&env.xdg_data_home).expect("mkdir xdg_data_home");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("mkdir elsewhere");
    let ouro_link = env.xdg_data_home.join("ouro");
    symlink(&elsewhere, &ouro_link).expect("symlink ouro");

    let res = validator.prepare_fs_data(&id);
    assert!(
        matches!(res, Err(CapRejection::FsDataUnsafe { .. })),
        "expected FsDataUnsafe for symlinked ouro parent, got {res:?}"
    );
    assert!(
        !elsewhere.join("module-data").exists(),
        "prepare_fs_data must not create module-data through a symlinked parent"
    );

    // 2. Replace symlink with real directory and verify sticky bit (0o1700) is refused.
    fs::remove_file(&ouro_link).expect("unlink");
    let dir = validator.prepare_fs_data(&id).expect("create fs.data");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o1700)).expect("chmod 1700");
    let res = validator.prepare_fs_data(&id);
    assert!(
        matches!(res, Err(CapRejection::FsDataUnsafe { .. })),
        "expected FsDataUnsafe for 0o1700 sticky bit, got {res:?}"
    );
}
