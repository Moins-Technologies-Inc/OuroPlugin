//! Unit tests for Slice 5 sandbox launcher: golden `bwrap`, `systemd-run`, and
//! `xdg-dbus-proxy` argv builders, `ProcessSpec` `FdMap` target 3 / `PDEATHSIG` split,
//! host binary trust verification, and `plugin.sandbox = off` refusal for untrusted ids
//! (CORE-008 Slice 5, Moins-Technologies-Inc/OuroPlugin#5).

use std::borrow::Cow;
use std::ffi::OsString;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store, app_name};
use ouro_plugin::sandbox::{
    BwrapArgsInput, EffectiveLimits, HostBinaryRejection, MODULE_IPC_FD, SANDBOX_DBUS_ADDRESS,
    SANDBOX_DBUS_SOCKET, SandboxLauncher, SandboxMode, build_bwrap_argv, build_dbus_proxy_argv,
    build_systemd_run_argv, compute_effective_limits, resolve_sandbox_mode,
    sanitize_argv_for_trace, validate_lang, verify_host_binary, verify_host_binary_with_owner,
};
use ouro_plugin::{
    API, CapRejection, Capability, LimitsSpec, Manifest, ModuleId, PathEnv, Placement,
    PluginConfig, PluginError, Reason, SandboxSpec, Source, Transport,
};
use ouro_runtime::Signal;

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
    let opts = OpenOptions::user(app_name!("sandbox-unit"), dirs);
    let (store, _) = Store::open(&opts, &registry).expect("store");
    (*store.get::<PluginConfig>().expect("plugin cfg")).clone()
}

fn to_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect()
}

fn sample_manifest(id: &'static str, sandbox_enabled: bool, caps: Vec<Capability>) -> Manifest {
    Manifest {
        id: ModuleId::from_static(id),
        name: Cow::Borrowed("Demo"),
        version: Cow::Borrowed("0.1.0"),
        api: API,
        capabilities: Cow::Owned(caps),
        placements: Cow::Borrowed(&[Placement::QuickTile]),
        aliases: Cow::Borrowed(&[]),
        icon: Cow::Borrowed("application-x-executable"),
        source: Source::External {
            exec: PathBuf::from("/usr/bin/true"),
            args: vec!["--flag".to_owned()],
            transport: Transport::Spawn,
            bus_name: None,
            sandbox: SandboxSpec {
                enabled: sandbox_enabled,
                ro: Cow::Borrowed(&[]),
            },
            limits: LimitsSpec::default(),
            settings: Vec::new(),
        },
    }
}

#[test]
fn bwrap_golden_argv_baseline_minimal() {
    let input = BwrapArgsInput {
        exec: PathBuf::from("/usr/bin/ouro-casa"),
        args: vec!["--control-center-module".to_owned()],
        net: false,
        fs_data: None,
        fs_ro: Vec::new(),
        dbus_proxy_socket: None,
        lang: None,
    };
    let argv = to_strings(&build_bwrap_argv(&input));

    let expected: Vec<&str> = vec![
        "--unshare-all",
        "--unshare-user",
        "--die-with-parent",
        "--new-session",
        "--disable-userns",
        "--assert-userns-disabled",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "HOME",
        "/home/module",
        "--setenv",
        "OURO_MODULE_FD",
        "3",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/bin",
        "/sbin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--ro-bind-try",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--ro-bind-try",
        "/etc/localtime",
        "/etc/localtime",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--dir",
        "/home/module",
        "--chdir",
        "/home/module",
        "--",
        "/usr/bin/ouro-casa",
        "--control-center-module",
    ];
    assert_eq!(argv, expected);

    let unshare_user_pos = argv
        .iter()
        .position(|a| a == "--unshare-user")
        .expect("--unshare-user");
    let disable_userns_pos = argv
        .iter()
        .position(|a| a == "--disable-userns")
        .expect("--disable-userns");
    let assert_userns_pos = argv
        .iter()
        .position(|a| a == "--assert-userns-disabled")
        .expect("--assert-userns-disabled");
    assert!(
        unshare_user_pos < disable_userns_pos && disable_userns_pos < assert_userns_pos,
        "--unshare-user must strictly precede --disable-userns --assert-userns-disabled"
    );
    assert!(!argv.iter().any(|a| a == "--share-net"));
    assert!(!argv.iter().any(|a| a == "/etc/resolv.conf"));
    assert!(!argv.iter().any(|a| a == SANDBOX_DBUS_SOCKET));
}

#[test]
fn bwrap_golden_argv_with_all_capabilities_and_lang_filter() {
    let input = BwrapArgsInput {
        exec: PathBuf::from("/usr/bin/ouro-casa"),
        args: vec!["--serve".to_owned()],
        net: true,
        fs_data: Some(PathBuf::from("/var/tmp/demo/data/casa")),
        fs_ro: vec![PathBuf::from("/var/tmp/demo/Documents/notes")],
        dbus_proxy_socket: Some(PathBuf::from("/run/user/1000/ouro/modules/casa/bus")),
        lang: Some("en_US.UTF-8".to_owned()),
    };
    let argv = to_strings(&build_bwrap_argv(&input));

    let unshare_all_pos = argv
        .iter()
        .position(|a| a == "--unshare-all")
        .expect("--unshare-all");
    let share_net_pos = argv
        .iter()
        .position(|a| a == "--share-net")
        .expect("--share-net");
    let unshare_user_pos = argv
        .iter()
        .position(|a| a == "--unshare-user")
        .expect("--unshare-user");
    let disable_userns_pos = argv
        .iter()
        .position(|a| a == "--disable-userns")
        .expect("--disable-userns");
    assert_eq!(share_net_pos, unshare_all_pos + 1);
    assert!(unshare_user_pos < disable_userns_pos);

    assert!(
        argv.windows(3)
            .any(|w| w == ["--setenv", "LANG", "en_US.UTF-8"])
    );
    assert!(
        argv.windows(3)
            .any(|w| w == ["--setenv", "DBUS_SESSION_BUS_ADDRESS", SANDBOX_DBUS_ADDRESS])
    );
    for etc in [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/ssl",
        "/etc/ca-certificates",
    ] {
        assert!(
            argv.windows(3).any(|w| w == ["--ro-bind-try", etc, etc]),
            "missing net mount {etc}"
        );
    }
    assert!(
        argv.windows(3)
            .any(|w| w == ["--bind", "/var/tmp/demo/data/casa", "/home/module/data"])
    );
    assert!(argv.windows(3).any(|w| {
        w == [
            "--ro-bind",
            "/var/tmp/demo/Documents/notes",
            "/var/tmp/demo/Documents/notes",
        ]
    }));
    assert!(argv.windows(3).any(|w| {
        w == [
            "--bind",
            "/run/user/1000/ouro/modules/casa/bus",
            SANDBOX_DBUS_SOCKET,
        ]
    }));

    assert_eq!(validate_lang("en_US.UTF-8"), Some("en_US.UTF-8"));
    assert_eq!(validate_lang("fr_CA.UTF-8@euro"), Some("fr_CA.UTF-8@euro"));
    assert_eq!(validate_lang(""), None);
    assert_eq!(validate_lang("en_US.UTF-8; id"), None);
    assert_eq!(validate_lang("en_US/evil"), None);
}

#[test]
fn systemd_run_golden_argv_and_limit_clamping() {
    let cfg = PluginConfig::default();
    let default_limits = compute_effective_limits(&cfg, &LimitsSpec::default());
    assert_eq!(
        default_limits,
        EffectiveLimits {
            memory_mb: 256,
            tasks: 64,
        }
    );

    let clamped = compute_effective_limits(
        &cfg,
        &LimitsSpec {
            memory_mb: Some(99_999),
            tasks: Some(99_999),
            nice: None,
        },
    );
    assert_eq!(
        clamped,
        EffectiveLimits {
            memory_mb: 1024,
            tasks: 256,
        }
    );

    let inner = vec![OsString::from("--unshare-all"), OsString::from("--")];
    let argv = to_strings(&build_systemd_run_argv(
        default_limits,
        Path::new("/usr/bin/bwrap"),
        &inner,
    ));
    assert_eq!(
        argv,
        vec![
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "-p",
            "MemoryMax=256M",
            "-p",
            "MemorySwapMax=0",
            "-p",
            "TasksMax=64",
            "--",
            "/usr/bin/bwrap",
            "--unshare-all",
            "--",
        ]
    );
}

#[test]
fn dbus_proxy_golden_argv_and_allowlist_refusal() {
    let argv = to_strings(
        &build_dbus_proxy_argv(
            3,
            "unix:path=/var/tmp/testbus/b",
            Path::new("/var/tmp/run/ouro/modules/media/bus"),
            &["org.mpris.MediaPlayer2.*"],
        )
        .expect("allowed mpris"),
    );
    assert_eq!(
        argv,
        vec![
            "--fd=3",
            "unix:path=/var/tmp/testbus/b",
            "/var/tmp/run/ouro/modules/media/bus",
            "--filter",
            "--see=org.mpris.MediaPlayer2.*",
            "--call=org.mpris.MediaPlayer2.*=org.mpris.MediaPlayer2.*@/org/mpris/MediaPlayer2",
            "--call=org.mpris.MediaPlayer2.*=org.mpris.MediaPlayer2.Player.*@/org/mpris/MediaPlayer2",
            "--call=org.mpris.MediaPlayer2.*=org.freedesktop.DBus.Properties.*@/org/mpris/MediaPlayer2",
            "--broadcast=org.mpris.MediaPlayer2.*=org.freedesktop.DBus.Properties.PropertiesChanged@/org/mpris/MediaPlayer2",
        ]
    );

    for bad in [
        "org.freedesktop.systemd1",
        "org.freedesktop.systemd1.*",
        "tech.moins.Ouro.*",
        "org.freedesktop.secrets",
    ] {
        let err = build_dbus_proxy_argv(
            3,
            "unix:path=/var/tmp/testbus/b",
            Path::new("/var/tmp/run/bus"),
            &[bad],
        )
        .expect_err("disallowed dbus.talk must fail");
        assert!(matches!(err, CapRejection::DbusTalkNotAllowed { .. }));
    }
}

#[test]
fn process_spec_fd_map_target_3_pdeathsig_and_trace_redaction() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let env = PathEnv::for_home(tmp.path().to_path_buf());

    // Sandboxed module: target_fd == 3, parent_death_signal == None (bwrap --die-with-parent).
    let cfg_req = PluginConfig::default();
    let manifest_sandboxed = sample_manifest("casa", true, vec![]);
    let prepared_sb = SandboxLauncher::new(&cfg_req)
        .prepare_process(&manifest_sandboxed, &[], &env, Some("en_US.UTF-8"), None)
        .expect("prepare sandboxed");
    assert!(prepared_sb.sandboxed);
    assert_eq!(prepared_sb.target_fd, MODULE_IPC_FD);
    assert_eq!(prepared_sb.parent_death_signal, None);
    assert_eq!(prepared_sb.program, PathBuf::from("/usr/bin/systemd-run"));

    let (sanitized, env_names) = sanitize_argv_for_trace(&prepared_sb.args);
    assert!(env_names.contains(&"PATH".to_owned()));
    assert!(env_names.contains(&"HOME".to_owned()));
    assert!(env_names.contains(&"OURO_MODULE_FD".to_owned()));
    assert!(env_names.contains(&"LANG".to_owned()));
    assert!(
        !sanitized.iter().any(|s| s == "en_US.UTF-8"),
        "env values must never appear in trace-sanitized argv"
    );

    let (sock_a, _sock_b) = UnixStream::pair().expect("socketpair");
    let _spec = prepared_sb.into_process_spec(OwnedFd::from(sock_a));

    // Trusted unsandboxed module: target_fd == 3, parent_death_signal == Some(Signal::KILL).
    let cfg_off = cfg_with(&[
        ("sandbox", "\"off\"".to_owned()),
        ("trusted", "[\"casa\"]".to_owned()),
    ]);
    let manifest_unsandboxed = sample_manifest("casa", false, vec![]);
    let prepared_un = SandboxLauncher::new(&cfg_off)
        .prepare_process(&manifest_unsandboxed, &[], &env, None, None)
        .expect("prepare trusted unsandboxed");
    assert!(!prepared_un.sandboxed);
    assert_eq!(prepared_un.target_fd, MODULE_IPC_FD);
    assert_eq!(prepared_un.parent_death_signal, Some(Signal::KILL));
    assert_eq!(prepared_un.program, PathBuf::from("/usr/bin/true"));
}

#[test]
fn host_binary_trust_verification_refuses_tampering_and_accepts_system_bins() {
    for sys_bin in [
        "/usr/bin/bwrap",
        "/usr/bin/xdg-dbus-proxy",
        "/usr/bin/systemd-run",
    ] {
        verify_host_binary(Path::new(sys_bin))
            .unwrap_or_else(|e| panic!("{sys_bin} should pass trust check: {e}"));
    }

    assert!(matches!(
        verify_host_binary(Path::new("usr/bin/bwrap")),
        Err(HostBinaryRejection::NotAbsolute { .. })
    ));

    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("no-such-bin");
    assert!(matches!(
        verify_host_binary(&missing),
        Err(HostBinaryRejection::Io { .. })
    ));

    let link = tmp.path().join("bwrap-link");
    symlink("/usr/bin/bwrap", &link).expect("symlink");
    assert!(matches!(
        verify_host_binary(&link),
        Err(HostBinaryRejection::NotRegular { .. })
    ));

    assert!(matches!(
        verify_host_binary(tmp.path()),
        Err(HostBinaryRejection::NotRegular { .. })
    ));

    let user_bin = tmp.path().join("fake-bwrap");
    fs::write(&user_bin, b"#!/bin/sh\n").expect("write");
    fs::set_permissions(&user_bin, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    assert!(matches!(
        verify_host_binary(&user_bin),
        Err(HostBinaryRejection::NotRootOwned { .. })
    ));

    let euid = rustix::process::geteuid().as_raw();
    verify_host_binary_with_owner(&user_bin, euid).expect("0755 owned by euid");

    fs::set_permissions(&user_bin, fs::Permissions::from_mode(0o775)).expect("chmod 775");
    assert!(matches!(
        verify_host_binary_with_owner(&user_bin, euid),
        Err(HostBinaryRejection::WritableByGroupOrOther { .. })
    ));

    fs::set_permissions(&user_bin, fs::Permissions::from_mode(0o757)).expect("chmod 757");
    assert!(matches!(
        verify_host_binary_with_owner(&user_bin, euid),
        Err(HostBinaryRejection::WritableByGroupOrOther { .. })
    ));

    fs::set_permissions(&user_bin, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    assert!(matches!(
        verify_host_binary_with_owner(&user_bin, euid),
        Err(HostBinaryRejection::NotExecutable { .. })
    ));
}

#[test]
fn sandbox_policy_off_refused_for_untrusted_ids() {
    let cfg_off = cfg_with(&[
        ("sandbox", "\"off\"".to_owned()),
        ("trusted", "[\"trusted-mod\"]".to_owned()),
    ]);
    let untrusted = ModuleId::from_static("untrusted-mod");
    let trusted = ModuleId::from_static("trusted-mod");

    let refused = resolve_sandbox_mode(&cfg_off, &untrusted, false)
        .expect_err("sandbox=off must be refused for untrusted module");
    assert!(matches!(
        refused,
        PluginError::Disabled {
            reason: Reason::SandboxFailed { .. },
            ..
        }
    ));

    assert_eq!(
        resolve_sandbox_mode(&cfg_off, &trusted, false).expect("trusted unsandboxed"),
        SandboxMode::UnsandboxedTrusted
    );
    assert_eq!(
        resolve_sandbox_mode(&cfg_off, &trusted, true).expect("trusted opts into sandbox"),
        SandboxMode::Sandboxed
    );

    let cfg_req = PluginConfig::default();
    assert_eq!(
        resolve_sandbox_mode(&cfg_req, &untrusted, false).expect("required forces sandbox"),
        SandboxMode::Sandboxed
    );
    assert_eq!(
        resolve_sandbox_mode(&cfg_req, &trusted, false).expect("required forces sandbox"),
        SandboxMode::Sandboxed
    );
}
