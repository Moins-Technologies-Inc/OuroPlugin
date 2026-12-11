//! Hermetic sandbox isolation integration tests (CORE-008 acceptance 5a–5f & 5h, plus
//! opt-in `#[ignore]` 5g `live_sandbox_scope`; Moins-Technologies-Inc/OuroPlugin#5).
//!
//! Uses a fake `$HOME` fixture, private `ouro_test::dbus::TestBus`, a recording `systemd-run`
//! stub, and real `/usr/bin/bwrap` and `/usr/bin/xdg-dbus-proxy`.

use std::borrow::Cow;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store, app_name};
use ouro_plugin::sandbox::{LaunchRequest, LaunchedModule, SandboxLauncher};
use ouro_plugin::{
    API, Capability, LimitsSpec, Manifest, ModuleId, PathEnv, Placement, PluginConfig, PluginError,
    Reason, SandboxSpec, Source, Transport, parse_manifest_file,
};
use ouro_test::dbus::{MockScript, MockStep, TestBus};

fn python_bin() -> PathBuf {
    fs::canonicalize("/usr/bin/python3").expect("real /usr/bin/python3 binary")
}

fn create_recording_systemd_run_stub(dir: &Path) -> (PathBuf, PathBuf) {
    let stub = dir.join("systemd-run-stub");
    let record = dir.join("systemd-run-argv.txt");
    let script = format!(
        "#!/usr/bin/bash\nset -eu\nprintf '%s\\n' \"$@\" > \"{}\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then\n    shift\n    exec \"$@\"\n  fi\n  shift\ndone\nexit 99\n",
        record.display()
    );
    fs::write(&stub, script).expect("write stub");
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).expect("chmod stub");
    (stub, record)
}

fn cfg_with_stub(stub: &Path, extra: &[(&str, String)]) -> PluginConfig {
    let mut overrides = vec![("systemd_run_path", format!("\"{}\"", stub.display()))];
    overrides.extend(extra.iter().cloned());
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
            .into_iter()
            .map(|(k, v)| (KeyPath::field("plugin", k), v))
            .collect(),
    };
    let opts = OpenOptions::user(app_name!("sandbox-iso"), dirs);
    let (store, _) = Store::open(&opts, &registry).expect("store");
    (*store.get::<PluginConfig>().expect("plugin cfg")).clone()
}

fn python_manifest(id: &'static str, script: &str, caps: Vec<Capability>) -> Manifest {
    Manifest {
        id: ModuleId::from_static(id),
        name: Cow::Borrowed("Probe"),
        version: Cow::Borrowed("0.1.0"),
        api: API,
        capabilities: Cow::Owned(caps),
        placements: Cow::Borrowed(&[Placement::QuickTile]),
        aliases: Cow::Borrowed(&[]),
        icon: Cow::Borrowed("utilities-terminal"),
        source: Source::External {
            exec: python_bin(),
            args: vec!["-c".to_owned(), script.to_owned()],
            transport: Transport::Spawn,
            bus_name: None,
            sandbox: SandboxSpec::default(),
            limits: LimitsSpec::default(),
            settings: Vec::new(),
        },
    }
}

fn launch_probe(
    cfg: &PluginConfig,
    manifest: &Manifest,
    granted: &[Capability],
    env: &PathEnv,
    runtime_dir: Option<&Path>,
    session_bus_address: Option<&str>,
    host_lang: Option<&str>,
) -> Result<(UnixStream, LaunchedModule), PluginError> {
    let (host_sock, mod_sock) = UnixStream::pair().expect("pair");
    host_sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let launcher = SandboxLauncher::new(cfg).with_hermetic_systemd_run_stub(env.euid);
    let launched = launcher.launch(
        ouro_test::exec(),
        LaunchRequest {
            manifest,
            granted,
            env,
            runtime_dir,
            session_bus_address,
            host_lang,
            module_fd: OwnedFd::from(mod_sock),
        },
    )?;
    Ok((host_sock, launched))
}

fn wait_and_read(
    mut host_sock: UnixStream,
    launched: &mut LaunchedModule,
) -> (bool, String, String) {
    let status = launched.child_mut().wait().expect("wait");
    let mut stderr = String::new();
    if let Some(mut err) = launched.child_mut().stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    let mut reply = String::new();
    let _ = host_sock.read_to_string(&mut reply);
    (status.success(), reply, stderr)
}

#[test]
fn sandbox_5a_no_net_blocks_loopback_and_abstract_sockets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let cfg = cfg_with_stub(&stub, &[]);
    let env = PathEnv::for_home(home);

    let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp bind");
    let port = tcp.local_addr().expect("tcp addr").port();
    let abstract_name = format!("ouro-plugin-5a-{}", std::process::id());
    let abstract_addr = SocketAddr::from_abstract_name(abstract_name.as_bytes()).expect("addr");
    let _unix_listener = UnixListener::bind_addr(&abstract_addr).expect("bind abstract");

    let script = format!(
        r#"
import os, socket, sys
tcp_blocked = False
try:
    s = socket.create_connection(("127.0.0.1", {port}), timeout=1.0)
    s.close()
except OSError:
    tcp_blocked = True

abs_blocked = False
try:
    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    u.connect("\0{abstract_name}")
    u.close()
except OSError:
    abs_blocked = True

os.write(3, f"tcp={{tcp_blocked}},abs={{abs_blocked}}".encode())
sys.exit(0 if (tcp_blocked and abs_blocked) else 1)
"#
    );

    let manifest = python_manifest("probe-5a", &script, vec![]);
    let (host_sock, mut launched) =
        launch_probe(&cfg, &manifest, &[], &env, None, None, None).expect("launch 5a");
    let (ok, reply, stderr) = wait_and_read(host_sock, &mut launched);
    assert!(ok, "5a failed: reply={reply} stderr={stderr}");
    assert_eq!(reply, "tcp=True,abs=True");
}

#[test]
fn sandbox_5b_writes_to_host_persistence_paths_do_not_alter_host() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let targets = [
        home.join(".config/systemd/user/x.service"),
        home.join(".config/autostart/x.desktop"),
        home.join(".bashrc"),
        home.join(".config/ouro/config.toml"),
    ];
    for p in &targets {
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(p, b"ORIGINAL_HOST_CONTENT\n").expect("seed");
    }

    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let cfg = cfg_with_stub(&stub, &[]);
    let env = PathEnv::for_home(home.clone());

    let paths_py: Vec<String> = targets
        .iter()
        .map(|p| format!("{:?}", p.to_string_lossy()))
        .collect();
    let script = format!(
        r#"
import os, sys
for p in [{paths}]:
    try:
        with open(p, "w") as f:
            f.write("PWNED\n")
        sys.exit(2)
    except OSError:
        pass
with open("/home/module/data/ok.txt", "w") as f:
    f.write("allowed\n")
os.write(3, b"5b-ok")
"#,
        paths = paths_py.join(", ")
    );

    let caps = vec![Capability::FsData];
    let manifest = python_manifest("probe-5b", &script, caps.clone());
    let (host_sock, mut launched) =
        launch_probe(&cfg, &manifest, &caps, &env, None, None, None).expect("launch 5b");
    let (ok, reply, stderr) = wait_and_read(host_sock, &mut launched);
    assert!(ok, "5b failed: stderr={stderr}");
    assert_eq!(reply, "5b-ok");

    for p in &targets {
        assert_eq!(
            fs::read_to_string(p).expect("read host"),
            "ORIGINAL_HOST_CONTENT\n",
            "host file {} must be untouched",
            p.display()
        );
    }
    let data_file = home.join(".local/share/ouro/module-data/probe-5b/ok.txt");
    assert_eq!(
        fs::read_to_string(data_file).expect("read fs.data"),
        "allowed\n"
    );
}

#[test]
fn sandbox_5c_fs_ro_symlink_swap_ssh_unreadable_and_fd3_open() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let docs = home.join("Documents");
    let ssh = home.join(".ssh");
    fs::create_dir_all(&docs).expect("docs");
    fs::create_dir_all(&ssh).expect("ssh");

    let granted_file = docs.join("x");
    fs::write(&granted_file, "hello-docs").expect("write x");
    let known_hosts = ssh.join("known_hosts");
    fs::write(&known_hosts, "secret-host-key").expect("write known_hosts");

    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let cfg = cfg_with_stub(&stub, &[]);
    let env = PathEnv::for_home(home);

    let script = format!(
        r#"
import os
with open({doc:?}, "r") as f:
    assert f.read() == "hello-docs"
ssh_blocked = False
try:
    open({ssh:?}, "r").read()
except OSError:
    ssh_blocked = True
assert ssh_blocked, "ssh must be unreadable"
msg = os.read(3, 16)
assert msg == b"ping", f"unexpected fd3 msg: {{msg!r}}"
os.write(3, b"pong")
"#,
        doc = granted_file.to_string_lossy(),
        ssh = known_hosts.to_string_lossy()
    );

    let caps = vec![Capability::FsRo(Cow::Borrowed("~/Documents/x"))];
    let manifest = python_manifest("probe-5c", &script, caps.clone());
    let (mut host_sock, mut launched) =
        launch_probe(&cfg, &manifest, &caps, &env, None, None, None).expect("launch 5c regular");

    host_sock.write_all(b"ping").expect("write ping");
    let (ok, reply, stderr) = wait_and_read(host_sock, &mut launched);
    assert!(ok, "5c failed: stderr={stderr}");
    assert_eq!(reply, "pong");

    // Replace ~/Documents/x with a symlink -> next spawn MUST refuse with Disabled(SandboxFailed).
    fs::remove_file(&granted_file).expect("rm x");
    symlink(&known_hosts, &granted_file).expect("symlink swap");

    let err = match launch_probe(&cfg, &manifest, &caps, &env, None, None, None) {
        Ok(_) => panic!("symlink swap must refuse spawn"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PluginError::Disabled {
                reason: Reason::SandboxFailed { ref detail },
                ..
            } if detail.contains("Documents/x")
        ),
        "expected Disabled(SandboxFailed) mentioning path, got {err:?}"
    );
}

#[test]
fn sandbox_5c_fd3_open_when_parent_socket_is_already_fd3() {
    let exe = std::env::current_exe().expect("current_exe");
    let out = Command::new(exe)
        .args([
            "--exact",
            "sandbox_5c_already_fd3_subprocess",
            "--ignored",
            "--nocapture",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run already-fd-3 subprocess");
    assert!(
        out.status.success(),
        "already-fd-3 subprocess failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "helper subprocess invoked by sandbox_5c_fd3_open_when_parent_socket_is_already_fd3"]
fn sandbox_5c_already_fd3_subprocess() {
    let (host_sock, mod_sock) = UnixStream::pair().expect("pair");
    let (mut host_end, mod_fd) = if host_sock.as_raw_fd() == 3 {
        (mod_sock, OwnedFd::from(host_sock))
    } else {
        (host_sock, OwnedFd::from(mod_sock))
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let cfg = cfg_with_stub(&stub, &[]);
    let env = PathEnv::for_home(home);

    let manifest = python_manifest("probe-fd3", "import os; os.write(3, b'fd3-ok')", vec![]);
    let launcher = SandboxLauncher::new(&cfg).with_hermetic_systemd_run_stub(env.euid);
    let mut launched = launcher
        .launch(
            ouro_test::exec(),
            LaunchRequest {
                manifest: &manifest,
                granted: &[],
                env: &env,
                runtime_dir: None,
                session_bus_address: None,
                host_lang: None,
                module_fd: mod_fd,
            },
        )
        .expect("launch fd3");

    host_end
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let status = launched.child_mut().wait().expect("wait");
    assert!(status.success(), "fd3 child failed: {status}");
    let mut buf = [0u8; 6];
    host_end.read_exact(&mut buf).expect("read fd3-ok");
    assert_eq!(&buf, b"fd3-ok");
}

#[test]
fn sandbox_5d_dbus_absent_without_cap_and_filtered_with_mpris() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let runtime_dir = tmp.path().join("run");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&runtime_dir).expect("run");
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).expect("chmod run");

    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let cfg = cfg_with_stub(&stub, &[]);
    let env = PathEnv::for_home(home);
    let bus = TestBus::session_like().expect("TestBus");

    // 1. Without dbus.talk: /run/ouro-bus absent, DBUS_SESSION_BUS_ADDRESS unset, host bus unreachable.
    let bus_sock_path = bus
        .address
        .strip_prefix("unix:path=")
        .expect("unix:path=")
        .to_owned();
    let script_no_bus = format!(
        r#"
import os
assert "DBUS_SESSION_BUS_ADDRESS" not in os.environ
assert not os.path.exists("/run/ouro-bus")
assert not os.path.exists({bus_sock:?})
os.write(3, b"no-bus-ok")
"#,
        bus_sock = bus_sock_path
    );
    let m1 = python_manifest("probe-5d-none", &script_no_bus, vec![]);
    let (h1, mut l1) = launch_probe(
        &cfg,
        &m1,
        &[],
        &env,
        Some(&runtime_dir),
        Some(&bus.address),
        None,
    )
    .expect("launch 5d none");
    let (ok1, r1, err1) = wait_and_read(h1, &mut l1);
    assert!(ok1, "5d-none failed: {err1}");
    assert_eq!(r1, "no-bus-ok");

    // 2. With dbus.talk:org.mpris.MediaPlayer2.*:
    //    fake MPRIS PlayPause succeeds; org.freedesktop.systemd1 & tech.moins.Ouro.* fail.
    let _mpris = bus
        .spawn_mock(
            "org.mpris.MediaPlayer2.fake",
            MockScript::new().on("PlayPause", MockStep::ReplyEmpty),
        )
        .expect("mpris mock");
    let _systemd = bus
        .spawn_mock(
            "org.freedesktop.systemd1",
            MockScript::new().on("StartTransientUnit", MockStep::ReplyEmpty),
        )
        .expect("systemd mock");
    let _ouro = bus
        .spawn_mock(
            "tech.moins.Ouro.Privileged",
            MockScript::new().on("Apply", MockStep::ReplyEmpty),
        )
        .expect("ouro mock");

    let script_mpris = r#"
import os, subprocess
assert os.environ.get("DBUS_SESSION_BUS_ADDRESS") == "unix:path=/run/ouro-bus"
assert os.path.exists("/run/ouro-bus")

mpris = subprocess.run([
    "/usr/bin/dbus-send", "--session", "--print-reply",
    "--dest=org.mpris.MediaPlayer2.fake",
    "/org/mpris/MediaPlayer2",
    "org.mpris.MediaPlayer2.Player.PlayPause",
], capture_output=True, text=True, timeout=5)
assert mpris.returncode == 0, f"mpris failed: {mpris.stderr}"

sysd = subprocess.run([
    "/usr/bin/dbus-send", "--session", "--print-reply",
    "--dest=org.freedesktop.systemd1",
    "/org/freedesktop/systemd1",
    "org.freedesktop.systemd1.Manager.StartTransientUnit",
], capture_output=True, text=True, timeout=5)
assert sysd.returncode != 0, f"systemd1 unexpectedly succeeded: {sysd.stdout}"

ouro = subprocess.run([
    "/usr/bin/dbus-send", "--session", "--print-reply",
    "--dest=tech.moins.Ouro.Privileged",
    "/tech/moins/Ouro/Privileged",
    "tech.moins.Ouro.Privileged.Apply",
], capture_output=True, text=True, timeout=5)
assert ouro.returncode != 0, f"tech.moins.Ouro unexpectedly succeeded: {ouro.stdout}"

os.write(3, b"mpris-ok")
"#;
    let caps = vec![Capability::DbusTalk(Cow::Borrowed(
        "org.mpris.MediaPlayer2.*",
    ))];
    let m2 = python_manifest("probe-5d-mpris", script_mpris, caps.clone());
    let (h2, mut l2) = launch_probe(
        &cfg,
        &m2,
        &caps,
        &env,
        Some(&runtime_dir),
        Some(&bus.address),
        None,
    )
    .expect("launch 5d mpris");
    let proxy_pid = l2.proxy_pid().expect("proxy should be running");
    let (ok2, r2, err2) = wait_and_read(h2, &mut l2);
    assert!(ok2, "5d-mpris failed: {err2}");
    assert_eq!(r2, "mpris-ok");

    l2.stop();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && pid_alive(proxy_pid) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!pid_alive(proxy_pid), "xdg-dbus-proxy should exit on stop");
}

#[test]
fn sandbox_5e_non_grantable_caps_refused() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let cfg = PluginConfig::default();
    let env = PathEnv::for_home(home);

    for bad_cap in ["dbus.session", "dbus.system", "fs.rw:/tmp", "fs.rw:*"] {
        let mf_path = tmp.path().join("module.toml");
        let content = format!(
            "schema = 1\nid = \"bad-cap\"\nname = \"Bad\"\nversion = \"0.1.0\"\napi = \"1.0\"\nicon = \"dialog-error\"\nplacements = [\"quick-tile\"]\ncapabilities = [\"{bad_cap}\"]\n[run]\ntransport = \"spawn\"\nexec = \"/usr/bin/true\"\n"
        );
        fs::write(&mf_path, content).expect("write manifest");
        let err = parse_manifest_file(&mf_path, &cfg, &env)
            .expect_err("non-grantable cap manifest must be refused");
        assert!(
            err.to_string().contains("not supported in API 1.0"),
            "unexpected error for {bad_cap}: {err}"
        );
    }

    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let cfg_stub = cfg_with_stub(&stub, &[]);
    let manifest = python_manifest("probe-5e", "pass", vec![Capability::UiSecretInput]);
    let err = match launch_probe(
        &cfg_stub,
        &manifest,
        &[Capability::UiSecretInput],
        &env,
        None,
        None,
        None,
    ) {
        Ok(_) => panic!("UiSecretInput must be refused at launch"),
        Err(err) => err,
    };
    assert!(matches!(err, PluginError::InvalidCapability { .. }));
}

#[test]
fn sandbox_5f_golden_baseline_allowlisted_env_tiocsti_and_nested_userns() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let (stub, record_path) = create_recording_systemd_run_stub(tmp.path());
    let cfg = cfg_with_stub(&stub, &[]);
    let env = PathEnv::for_home(home);

    let script = r#"
import ctypes, fcntl, os

allowed = {"PATH", "HOME", "OURO_MODULE_FD", "LANG", "PWD"}
actual = set(os.environ.keys())
assert actual.issubset(allowed), f"unexpected env vars: {actual - allowed}"
assert os.environ["PATH"] == "/usr/bin"
assert os.environ["HOME"] == "/home/module"
assert os.environ["OURO_MODULE_FD"] == "3"
assert os.environ.get("LANG") == "C.UTF-8"
if "PWD" in os.environ:
    assert os.environ["PWD"] == "/home/module"
assert "XDG_RUNTIME_DIR" not in os.environ
assert "USER" not in os.environ

TIOCSTI = 0x5412
for fd in (0, 1, 2):
    failed = False
    try:
        fcntl.ioctl(fd, TIOCSTI, b"x")
    except OSError:
        failed = True
    assert failed, f"TIOCSTI unexpectedly succeeded on fd {fd}"

CLONE_NEWUSER = 0x10000000
libc = ctypes.CDLL(None, use_errno=True)
rc = libc.unshare(CLONE_NEWUSER)
assert rc == -1, f"nested unshare(CLONE_NEWUSER) unexpectedly succeeded: rc={rc}"

os.write(3, b"5f-ok")
"#;

    let manifest = python_manifest("probe-5f", script, vec![]);
    let (host_sock, mut launched) =
        launch_probe(&cfg, &manifest, &[], &env, None, None, Some("C.UTF-8")).expect("launch 5f");
    let (ok, reply, stderr) = wait_and_read(host_sock, &mut launched);
    assert!(ok, "5f failed: stderr={stderr}");
    assert_eq!(reply, "5f-ok");

    let recorded: Vec<String> = fs::read_to_string(&record_path)
        .expect("read recorded argv")
        .lines()
        .map(str::to_owned)
        .collect();
    let expected_prefix = [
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
    ];
    assert!(
        recorded.len() >= expected_prefix.len()
            && recorded[..expected_prefix.len()] == expected_prefix,
        "unexpected recorded systemd-run argv: {recorded:?}"
    );
}

#[test]
fn sandbox_5h_host_death_kills_sandboxed_and_trusted_unsandboxed_within_1s() {
    for mode in ["sandboxed", "unsandboxed"] {
        let exe = std::env::current_exe().expect("current_exe");
        let mut host_proc = Command::new(exe)
            .args([
                "--exact",
                "sandbox_5h_host_helper",
                "--ignored",
                "--nocapture",
            ])
            .env("OURO_TEST_5H_MODE", mode)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn 5h host helper");

        let mut stdout = host_proc.stdout.take().expect("stdout");
        let mut line = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut byte = [0u8; 1];
        let mut grandchild_pid: Option<u32> = None;
        while Instant::now() < deadline {
            match stdout.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        if let Some(rest) = line.trim().strip_prefix("GRANDCHILD_PID=") {
                            grandchild_pid = rest.parse::<u32>().ok();
                            break;
                        }
                        line.clear();
                    } else {
                        line.push(byte[0] as char);
                    }
                }
                Err(_) => break,
            }
        }

        let gc_pid = grandchild_pid.unwrap_or_else(|| {
            let _ = host_proc.kill();
            let _ = host_proc.wait();
            panic!("5h ({mode}) host helper did not report GRANDCHILD_PID (saw: {line:?})");
        });
        assert!(
            pid_alive(gc_pid),
            "5h ({mode}) grandchild {gc_pid} should be alive"
        );

        host_proc.kill().expect("SIGKILL host");
        let _ = host_proc.wait();

        let kill_deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < kill_deadline && pid_alive(gc_pid) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !pid_alive(gc_pid),
            "5h ({mode}) grandchild {gc_pid} survived > 1s after host SIGKILL"
        );
    }
}

#[test]
#[ignore = "helper subprocess invoked by sandbox_5h_host_death_kills_sandboxed_and_trusted_unsandboxed_within_1s"]
fn sandbox_5h_host_helper() {
    let mode = std::env::var("OURO_TEST_5H_MODE").unwrap_or_else(|_| "sandboxed".to_owned());
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let (stub, _rec) = create_recording_systemd_run_stub(tmp.path());
    let env = PathEnv::for_home(home);

    let script = "import os, time\nos.write(3, b'R')\ntime.sleep(30)\n";
    let (cfg, manifest) = if mode == "unsandboxed" {
        let cfg = cfg_with_stub(
            &stub,
            &[
                ("sandbox", "\"off\"".to_owned()),
                ("trusted", "[\"probe-5h\"]".to_owned()),
            ],
        );
        let mut mf = python_manifest("probe-5h", script, vec![]);
        if let Source::External { sandbox, .. } = &mut mf.source {
            sandbox.enabled = false;
        }
        (cfg, mf)
    } else {
        (
            cfg_with_stub(&stub, &[]),
            python_manifest("probe-5h", script, vec![]),
        )
    };

    let (mut host_sock, launched) =
        launch_probe(&cfg, &manifest, &[], &env, None, None, None).expect("launch 5h");
    let mut ready = [0u8; 1];
    host_sock.read_exact(&mut ready).expect("ready byte");
    println!("GRANDCHILD_PID={}", launched.pid());
    let _ = std::io::stdout().flush();

    std::thread::sleep(Duration::from_secs(30));
    let _ = launched;
}

#[test]
#[ignore = "opt-in live test (5g): requires test VM (OuroHub#132); touches live user manager"]
fn live_sandbox_scope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let cfg = PluginConfig::default();
    let env = PathEnv::for_home(home);

    let script = "import os; os.write(3, open('/proc/self/cgroup').read().encode())";
    let mut manifest = python_manifest("probe-5g", script, vec![]);
    if let Source::External { limits, .. } = &mut manifest.source {
        limits.memory_mb = Some(128);
    }

    let (mut host_sock, mod_sock) = UnixStream::pair().expect("pair");
    host_sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut launched = SandboxLauncher::new(&cfg)
        .launch(
            ouro_test::exec(),
            LaunchRequest {
                manifest: &manifest,
                granted: &[],
                env: &env,
                runtime_dir: None,
                session_bus_address: None,
                host_lang: None,
                module_fd: OwnedFd::from(mod_sock),
            },
        )
        .expect("launch 5g");

    let status = launched.child_mut().wait().expect("wait");
    assert!(status.success(), "5g failed: {status}");
    let mut cg = String::new();
    let _ = host_sock.read_to_string(&mut cg);
    assert!(cg.contains(".scope"), "expected transient scope: {cg}");
}

fn pid_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(p) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    match rustix::process::test_kill_process(p) {
        Ok(()) => {
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
                && let Some(idx) = stat.rfind(')')
                && let Some(state) = stat.get(idx + 2..idx + 3)
            {
                return state != "Z";
            }
            true
        }
        Err(_) => false,
    }
}
