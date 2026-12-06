//! Live end-to-end integration tests for `locksh-guestd` over `--listen-unix`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use locksh_guestd::proto::{
    parse_json, try_read_guest_frame, write_exec_request, write_host_frame, ExecRequest,
    GuestFrame, HostFrame,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_sock_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("locksh-guestd-test-{}-{}-{}.sock", tag, pid, n))
}

struct DaemonGuard {
    child: Child,
    sock_path: PathBuf,
}

impl DaemonGuard {
    fn start(tag: &str, extra_args: &[&str]) -> Self {
        let sock_path = unique_sock_path(tag);
        let _ = fs::remove_file(&sock_path);

        let bin = env!("CARGO_BIN_EXE_locksh-guestd");
        let mut cmd = Command::new(bin);
        cmd.arg("--listen-unix")
            .arg(&sock_path)
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let child = cmd.spawn().expect("failed to spawn locksh-guestd");
        let guard = Self { child, sock_path };

        // Wait up to 3s for Unix socket to accept connections.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if guard.sock_path.exists() && UnixStream::connect(&guard.sock_path).is_ok() {
                return guard;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "locksh-guestd did not create listening socket at {}",
            guard.sock_path.display()
        );
    }

    fn connect(&self) -> UnixStream {
        let stream = UnixStream::connect(&self.sock_path).expect("connect to guestd unix socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set_read_timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("set_write_timeout");
        stream
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock_path);
    }
}

#[test]
fn test_interactive_sh_stdin_stdout_and_exit_code() {
    let daemon = DaemonGuard::start("sh-interactive", &[]);
    let mut stream = daemon.connect();

    let req = ExecRequest {
        cmd: vec!["/bin/sh".to_string()],
        cwd: Some("/tmp".to_string()),
        env: BTreeMap::new(),
        cols: 120,
        rows: 36,
        use_shim: false,
        use_landlock: false,
        read_only_workspace: false,
        ..Default::default()
    };
    write_exec_request(&mut stream, &req).expect("send ExecRequest");

    write_host_frame(
        &mut stream,
        &HostFrame::Stdin {
            data: b"echo GUESTD_OK\nexit 7\n".to_vec(),
        },
    )
    .expect("send stdin commands");

    let mut output = Vec::new();
    let mut exit_code: Option<i32> = None;

    while let Some(frame) = try_read_guest_frame(&mut stream).expect("read guest frame") {
        match frame {
            GuestFrame::Stdout { data } => output.extend_from_slice(&data),
            GuestFrame::Exit { code } => {
                exit_code = Some(code);
                break;
            }
            GuestFrame::Error { message } => {
                panic!("unexpected guest error frame: {}", message);
            }
        }
    }

    let stdout_str = String::from_utf8_lossy(&output);
    assert!(
        stdout_str.contains("GUESTD_OK"),
        "expected stdout to contain GUESTD_OK, got: {:?}",
        stdout_str
    );
    assert_eq!(
        exit_code,
        Some(7),
        "expected exit code 7, got {:?} (stdout: {:?})",
        exit_code,
        stdout_str
    );
}

#[test]
fn test_env_resize_and_signal_forwarding() {
    let daemon = DaemonGuard::start("env-signal", &[]);

    // 1. Verify env + resize
    {
        let mut stream = daemon.connect();
        let mut env = BTreeMap::new();
        env.insert("LOCKSH_TEST_TOKEN".to_string(), "ALPHA_99".to_string());
        let req = ExecRequest {
            cmd: vec!["/bin/sh".to_string()],
            cwd: Some("/tmp".to_string()),
            env,
            cols: 80,
            rows: 24,
            use_shim: false,
            use_landlock: false,
            read_only_workspace: false,
            ..Default::default()
        };
        write_exec_request(&mut stream, &req).expect("send ExecRequest");
        write_host_frame(&mut stream, &HostFrame::Resize { cols: 110, rows: 42 })
            .expect("send resize");
        write_host_frame(
            &mut stream,
            &HostFrame::Stdin {
                data: b"echo TOKEN=$LOCKSH_TEST_TOKEN\nexit 0\n".to_vec(),
            },
        )
        .expect("send stdin");

        let mut output = Vec::new();
        let mut exit_code = None;
        while let Some(frame) = try_read_guest_frame(&mut stream).expect("read frame") {
            match frame {
                GuestFrame::Stdout { data } => output.extend_from_slice(&data),
                GuestFrame::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                GuestFrame::Error { message } => panic!("unexpected error: {}", message),
            }
        }
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("TOKEN=ALPHA_99"),
            "expected env token in output, got: {:?}",
            text
        );
        assert_eq!(exit_code, Some(0));
    }

    // 2. Verify signal frame terminates child process group
    {
        let mut stream = daemon.connect();
        let req = ExecRequest {
            cmd: vec!["/bin/sh".to_string(), "-c".to_string(), "echo READY; exec sleep 30".to_string()],
            cwd: Some("/tmp".to_string()),
            env: BTreeMap::new(),
            cols: 80,
            rows: 24,
            use_shim: false,
            use_landlock: false,
            read_only_workspace: false,
            ..Default::default()
        };
        write_exec_request(&mut stream, &req).expect("send ExecRequest");

        let mut output = Vec::new();
        let mut sent_signal = false;
        let mut exit_code = None;

        while let Some(frame) = try_read_guest_frame(&mut stream).expect("read frame") {
            match frame {
                GuestFrame::Stdout { data } => {
                    output.extend_from_slice(&data);
                    if !sent_signal && String::from_utf8_lossy(&output).contains("READY") {
                        // SIGTERM = 15
                        write_host_frame(&mut stream, &HostFrame::Signal { sig: 15 })
                            .expect("send SIGTERM");
                        sent_signal = true;
                    }
                }
                GuestFrame::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                GuestFrame::Error { message } => panic!("unexpected error: {}", message),
            }
        }
        assert!(sent_signal, "expected READY output before sending signal");
        assert_eq!(
            exit_code,
            Some(128 + 15),
            "expected SIGTERM exit code 143, got {:?}",
            exit_code
        );
    }
}

#[test]
fn test_disconnect_kills_child_process_group() {
    let daemon = DaemonGuard::start("disconnect-kill", &[]);
    let mut stream = daemon.connect();

    let req = ExecRequest {
        cmd: vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo CHILD_PID=$$; exec sleep 60".to_string(),
        ],
        cwd: Some("/tmp".to_string()),
        env: BTreeMap::new(),
        cols: 80,
        rows: 24,
        use_shim: false,
        use_landlock: false,
        read_only_workspace: false,
        ..Default::default()
    };
    write_exec_request(&mut stream, &req).expect("send ExecRequest");

    let mut output = Vec::new();
    let child_pid: i32 = loop {
        match try_read_guest_frame(&mut stream).expect("read frame") {
            Some(GuestFrame::Stdout { data }) => {
                output.extend_from_slice(&data);
                let text = String::from_utf8_lossy(&output);
                if let Some(pos) = text.find("CHILD_PID=") {
                    let rest = &text[pos + "CHILD_PID=".len()..];
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if !digits.is_empty() && rest.len() > digits.len() {
                        break digits.parse().expect("valid pid");
                    }
                }
            }
            other => panic!("unexpected frame while waiting for CHILD_PID: {:?}", other),
        }
    };

    // Abruptly drop host connection; daemon must SIGKILL child process group.
    drop(stream);

    let proc_dir = Path::new("/proc").join(child_pid.to_string());
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !proc_dir.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "child pid {} is still alive in /proc after host disconnect",
        child_pid
    );
}

#[test]
fn test_check_flag_outputs_valid_json() {
    let bin = env!("CARGO_BIN_EXE_locksh-guestd");
    let out = Command::new(bin)
        .args(["--check", "--port", "7702"])
        .output()
        .expect("run locksh-guestd --check");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let parsed = parse_json(stdout.trim()).expect("valid JSON");
    let obj = parsed.as_object().expect("JSON object");
    assert!(obj.get("vsock").and_then(|v| v.as_bool()).is_some());
    assert_eq!(obj.get("port").and_then(|v| v.as_i64()), Some(7702));
    assert!(obj.get("shim_present").and_then(|v| v.as_bool()).is_some());
}

#[test]
fn test_pid1_reaper_mode_preserves_exit_code_and_handles_sigterm() {
    let mut daemon = DaemonGuard::start("pid1-reaper", &["--pid1"]);
    let mut stream = daemon.connect();

    let req = ExecRequest {
        cmd: vec!["/bin/sh".to_string()],
        cwd: Some("/tmp".to_string()),
        env: BTreeMap::new(),
        cols: 120,
        rows: 36,
        use_shim: false,
        use_landlock: false,
        read_only_workspace: false,
        ..Default::default()
    };
    write_exec_request(&mut stream, &req).expect("send ExecRequest");
    write_host_frame(
        &mut stream,
        &HostFrame::Stdin {
            data: b"echo REAPER_OK\nexit 42\n".to_vec(),
        },
    )
    .expect("send stdin");

    let mut output = Vec::new();
    let mut exit_code = None;
    while let Some(frame) = try_read_guest_frame(&mut stream).expect("read frame") {
        match frame {
            GuestFrame::Stdout { data } => output.extend_from_slice(&data),
            GuestFrame::Exit { code } => {
                exit_code = Some(code);
                break;
            }
            GuestFrame::Error { message } => panic!("unexpected error: {}", message),
        }
    }
    assert!(String::from_utf8_lossy(&output).contains("REAPER_OK"));
    assert_eq!(exit_code, Some(42));
    drop(stream);

    // Send SIGTERM to daemon and verify clean exit with status 0 (no host reboot since pid != 1).
    let pid = daemon.child.id() as i32;
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe {
        assert_eq!(kill(pid, 15), 0);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = daemon.child.try_wait().expect("try_wait") {
            assert!(status.success(), "expected clean exit 0 on SIGTERM, got {:?}", status);
            break;
        }
        assert!(Instant::now() < deadline, "daemon did not exit promptly on SIGTERM");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn test_require_shim_fails_closed_when_shim_missing() {
    let daemon = DaemonGuard::start(
        "require-shim",
        &["--require-shim", "--shim", "/nonexistent/locksh-shim"],
    );
    let mut stream = daemon.connect();
    let req = ExecRequest {
        cmd: vec!["/bin/echo".to_string(), "should-not-run".to_string()],
        cwd: Some("/tmp".to_string()),
        env: BTreeMap::new(),
        cols: 80,
        rows: 24,
        use_shim: false, // attacker attempts to bypass shim; --require-shim must override
        use_landlock: false,
        read_only_workspace: false,
        ..Default::default()
    };
    write_exec_request(&mut stream, &req).expect("send ExecRequest");
    match try_read_guest_frame(&mut stream).expect("read guest frame") {
        Some(GuestFrame::Error { message }) => {
            assert!(
                message.contains("locksh-shim"),
                "expected locksh-shim error message, got: {}",
                message
            );
        }
        other => panic!("expected GuestFrame::Error when shim is missing, got {:?}", other),
    }
}
