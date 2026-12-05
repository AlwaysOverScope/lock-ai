//! `locksh-guestd` — MicroVM PID 1 & `AF_VSOCK` guest PTY exec daemon.

use std::env;
use std::ffi::OsString;
use std::io;
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use locksh_guestd::init;
use locksh_guestd::proto::{
    read_exec_request, try_read_host_frame, write_guest_frame, GuestFrame, HostFrame,
};
use locksh_guestd::pty::{self, PtyChild, DEFAULT_SHIM_PATH, DEFAULT_UNPRIV_GID, DEFAULT_UNPRIV_UID};
use locksh_guestd::vsock::{
    poll_readable_or_wakeup, probe_vsock, GuestListener, GuestStream, DEFAULT_GUEST_EXEC_PORT,
};

const USAGE: &str = "\
Usage:
  locksh-guestd --check [--port <port>] [--shim <path>]
  locksh-guestd [--port <port>] [--listen-unix <path>] [--pid1] [--shim <path>] [--require-shim] [--uid <uid>] [--gid <gid>]

Options:
  --port <port>          AF_VSOCK port to listen on (default: 7702)
  --listen-unix <path>   Listen on a Unix domain socket instead of AF_VSOCK (for tests/dev)
  --pid1                 Run in MicroVM PID 1 mode (mount virtual fs, reap zombies, poweroff on SIGTERM)
  --shim <path>          Path to locksh-shim binary (default: /usr/local/bin/locksh-shim)
  --require-shim         Always require locksh-shim even on --listen-unix connections (always enforced on AF_VSOCK)
  --uid <uid>            Unprivileged UID to drop to when running as root (default: 1000)
  --gid <gid>            Unprivileged GID to drop to when running as root (default: 1000)
  --check                Print JSON capability/status report and exit
  -h, --help             Show this help text";

#[derive(Debug, PartialEq, Eq)]
struct Config {
    port: u32,
    listen_unix: Option<PathBuf>,
    pid1: bool,
    shim_path: PathBuf,
    require_shim: bool,
    uid: u32,
    gid: u32,
    check: bool,
    help: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: DEFAULT_GUEST_EXEC_PORT,
            listen_unix: None,
            pid1: false,
            shim_path: PathBuf::from(DEFAULT_SHIM_PATH),
            require_shim: false,
            uid: DEFAULT_UNPRIV_UID,
            gid: DEFAULT_UNPRIV_GID,
            check: false,
            help: false,
        }
    }
}

fn parse_nonzero_id(flag: &str, val: &str) -> Result<u32, String> {
    let id: u32 = val
        .parse()
        .map_err(|_| format!("invalid {} value '{}'", flag, val))?;
    if id == 0 {
        return Err(format!("{} must be greater than 0 (non-root)", flag));
    }
    Ok(id)
}

fn parse_port(val: &str) -> Result<u32, String> {
    let port: u32 = val
        .parse()
        .map_err(|_| format!("invalid --port value '{}'", val))?;
    if port == 0 {
        return Err("--port must be greater than 0".to_string());
    }
    Ok(port)
}

fn parse_args<I>(args: I) -> Result<Config, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut cfg = Config::default();
    let mut iter = args.into_iter();
    let _prog = iter.next();

    while let Some(arg) = iter.next() {
        let Some(s) = arg.to_str() else {
            return Err(format!("invalid non-UTF-8 argument: {:?}", arg));
        };
        match s {
            "--port" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --port".to_string())?;
                let vs = val
                    .to_str()
                    .ok_or_else(|| "non-UTF-8 value for --port".to_string())?;
                cfg.port = parse_port(vs)?;
            }
            "--listen-unix" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --listen-unix".to_string())?;
                if val.is_empty() {
                    return Err("empty value for --listen-unix".to_string());
                }
                cfg.listen_unix = Some(PathBuf::from(val));
            }
            "--shim" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --shim".to_string())?;
                if val.is_empty() {
                    return Err("empty value for --shim".to_string());
                }
                cfg.shim_path = PathBuf::from(val);
            }
            "--pid1" => cfg.pid1 = true,
            "--require-shim" => cfg.require_shim = true,
            "--uid" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --uid".to_string())?;
                let vs = val
                    .to_str()
                    .ok_or_else(|| "non-UTF-8 value for --uid".to_string())?;
                cfg.uid = parse_nonzero_id("--uid", vs)?;
            }
            "--gid" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --gid".to_string())?;
                let vs = val
                    .to_str()
                    .ok_or_else(|| "non-UTF-8 value for --gid".to_string())?;
                cfg.gid = parse_nonzero_id("--gid", vs)?;
            }
            "--check" => cfg.check = true,
            "-h" | "--help" => cfg.help = true,
            other if other.starts_with("--port=") => {
                cfg.port = parse_port(&other["--port=".len()..])?;
            }
            other if other.starts_with("--uid=") => {
                cfg.uid = parse_nonzero_id("--uid", &other["--uid=".len()..])?;
            }
            other if other.starts_with("--gid=") => {
                cfg.gid = parse_nonzero_id("--gid", &other["--gid=".len()..])?;
            }
            other if other.starts_with("--listen-unix=") => {
                let val = &other["--listen-unix=".len()..];
                if val.is_empty() {
                    return Err("empty value for --listen-unix=".to_string());
                }
                cfg.listen_unix = Some(PathBuf::from(val));
            }
            other if other.starts_with("--shim=") => {
                let val = &other["--shim=".len()..];
                if val.is_empty() {
                    return Err("empty value for --shim=".to_string());
                }
                cfg.shim_path = PathBuf::from(val);
            }
            other => {
                return Err(format!("unknown argument '{}'", other));
            }
        }
    }

    Ok(cfg)
}

fn format_check_json(vsock: bool, port: u32, shim_present: bool) -> String {
    format!(
        "{{\"vsock\":{},\"port\":{},\"shim_present\":{}}}",
        vsock, port, shim_present
    )
}

fn send_frame_locked(writer: &Arc<Mutex<GuestStream>>, frame: &GuestFrame) -> io::Result<()> {
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    write_guest_frame(&mut *guard, frame)
}

fn handle_connection(
    mut stream: GuestStream,
    shim_path: &Path,
    require_shim: bool,
    target_uid: u32,
    target_gid: u32,
) {
    let is_vsock = matches!(stream, GuestStream::Vsock(_));

    // 1. Read initial ExecRequest frame.
    let mut req = match read_exec_request(&mut stream) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_guest_frame(
                &mut stream,
                &GuestFrame::Error {
                    message: format!("invalid exec request: {}", e),
                },
            );
            return;
        }
    };

    // Always force locksh-shim confinement on AF_VSOCK (MicroVM) connections or when --require-shim is set.
    if is_vsock || require_shim {
        req.use_shim = true;
    }

    // 2. Spawn PTY child process (dropping root privileges to target_uid:target_gid when running as root).
    let child = match PtyChild::spawn_as(&req, shim_path, target_uid, target_gid) {
        Ok(c) => c,
        Err(e) => {
            let _ = write_guest_frame(
                &mut stream,
                &GuestFrame::Error {
                    message: format!("spawn failed: {}", e),
                },
            );
            return;
        }
    };

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            child.kill_group();
            let _ = child.wait();
            let _ = write_guest_frame(
                &mut stream,
                &GuestFrame::Error {
                    message: format!("stream clone failed: {}", e),
                },
            );
            return;
        }
    };

    let writer_master = match child.try_clone_master() {
        Ok(fd) => fd,
        Err(e) => {
            child.kill_group();
            let _ = child.wait();
            let _ = write_guest_frame(
                &mut stream,
                &GuestFrame::Error {
                    message: format!("pty dup failed: {}", e),
                },
            );
            return;
        }
    };

    let (stop_read, stop_write) = match init::create_wakeup_pipe() {
        Ok(p) => p,
        Err(e) => {
            child.kill_group();
            let _ = child.wait();
            let _ = write_guest_frame(
                &mut stream,
                &GuestFrame::Error {
                    message: format!("wakeup pipe failed: {}", e),
                },
            );
            return;
        }
    };

    let writer = Arc::new(Mutex::new(stream));
    let done = Arc::new(AtomicBool::new(false));
    let host_disconnected = Arc::new(AtomicBool::new(false));
    let child_pid = child.pid();

    // 3. Host -> PTY thread: reads stdin/resize/signal frames and forwards to the child.
    let done_in = Arc::clone(&done);
    let disconnected_in = Arc::clone(&host_disconnected);
    let writer_in = Arc::clone(&writer);
    let mut host_reader = reader_stream;

    let input_thread = thread::spawn(move || {
        loop {
            if done_in.load(Ordering::SeqCst) {
                break;
            }
            match poll_readable_or_wakeup(host_reader.as_raw_fd(), Some(stop_read.as_raw_fd())) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => {
                    disconnected_in.store(true, Ordering::SeqCst);
                    pty::kill_pgrp(child_pid);
                    break;
                }
            }
            if done_in.load(Ordering::SeqCst) {
                break;
            }
            match try_read_host_frame(&mut host_reader) {
                Ok(Some(HostFrame::Stdin { data })) => {
                    if !data.is_empty() && pty::write_all_fd(writer_master.as_raw_fd(), &data).is_err()
                    {
                        break;
                    }
                }
                Ok(Some(HostFrame::Resize { cols, rows })) => {
                    let _ = pty::resize_fd(writer_master.as_raw_fd(), cols, rows);
                }
                Ok(Some(HostFrame::Signal { sig })) => {
                    let _ = pty::signal_pgrp(child_pid, sig);
                }
                Ok(None) => {
                    // Host closed connection before child exited: terminate child process group.
                    disconnected_in.store(true, Ordering::SeqCst);
                    pty::kill_pgrp(child_pid);
                    break;
                }
                Err(e) => {
                    if !done_in.load(Ordering::SeqCst) {
                        let _ = send_frame_locked(
                            &writer_in,
                            &GuestFrame::Error {
                                message: format!("host frame error: {}", e),
                            },
                        );
                        disconnected_in.store(true, Ordering::SeqCst);
                        pty::kill_pgrp(child_pid);
                    }
                    break;
                }
            }
        }
    });

    // 4. PTY -> Host loop: stream PTY stdout chunks until slave closes (EOF/EIO).
    let mut buf = [0u8; 4096];
    loop {
        match child.read_output(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let frame = GuestFrame::Stdout {
                    data: buf[..n].to_vec(),
                };
                if send_frame_locked(&writer, &frame).is_err() {
                    host_disconnected.store(true, Ordering::SeqCst);
                    child.kill_group();
                    break;
                }
            }
            Err(_) => {
                if host_disconnected.load(Ordering::SeqCst) {
                    child.kill_group();
                }
                break;
            }
        }
    }

    // 5. Reap child and send final Exit frame.
    if host_disconnected.load(Ordering::SeqCst) {
        child.kill_group();
    }
    let exit_code = child.wait().unwrap_or(1);

    if !host_disconnected.load(Ordering::SeqCst) {
        let _ = send_frame_locked(&writer, &GuestFrame::Exit { code: exit_code });
    }

    // 6. Wake and join the Host -> PTY input thread, then cleanly shut down the stream.
    done.store(true, Ordering::SeqCst);
    let _ = pty::write_all_fd(stop_write.as_raw_fd(), &[1]);
    drop(stop_write);
    {
        let guard = writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.shutdown(Shutdown::Write);
    }
    let _ = input_thread.join();
}

fn run_daemon(cfg: Config) -> i32 {
    let pid1_mode = cfg.pid1 || init::is_pid1();
    let runtime = match init::bootstrap(pid1_mode) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("locksh-guestd: init bootstrap failed: {}", e);
            return 1;
        }
    };

    let listener = match cfg.listen_unix.as_deref() {
        Some(path) => match GuestListener::bind_unix(path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "locksh-guestd: failed to bind unix socket {}: {}",
                    path.display(),
                    e
                );
                return 1;
            }
        },
        None => match GuestListener::bind_vsock(cfg.port) {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "locksh-guestd: failed to bind AF_VSOCK port {}: {}",
                    cfg.port, e
                );
                return 1;
            }
        },
    };

    let shim_path = Arc::new(cfg.shim_path);
    let require_shim = cfg.require_shim;
    let target_uid = cfg.uid;
    let target_gid = cfg.gid;
    let wakeup_fd = runtime.shutdown_wakeup_fd();

    while !init::shutdown_requested() {
        match poll_readable_or_wakeup(listener.as_raw_fd(), Some(wakeup_fd)) {
            Ok(true) => {}
            Ok(false) => {
                if init::shutdown_requested() {
                    break;
                }
                continue;
            }
            Err(e) => {
                if init::shutdown_requested() {
                    break;
                }
                eprintln!("locksh-guestd: poll error: {}", e);
                continue;
            }
        }

        match listener.accept() {
            Ok(stream) => {
                let shim = Arc::clone(&shim_path);
                if let Err(e) = thread::Builder::new()
                    .name("guest-exec".to_string())
                    .spawn(move || {
                        handle_connection(stream, &shim, require_shim, target_uid, target_gid)
                    })
                {
                    eprintln!("locksh-guestd: failed to spawn connection thread: {}", e);
                }
            }
            Err(e) => {
                if init::shutdown_requested() {
                    break;
                }
                eprintln!("locksh-guestd: accept error: {}", e);
            }
        }
    }

    drop(listener);
    runtime.shutdown_and_poweroff(pid1_mode);
    0
}

fn main() {
    let cfg = match parse_args(env::args_os()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("locksh-guestd: error: {}\n\n{}", msg, USAGE);
            process::exit(2);
        }
    };

    if cfg.help {
        println!("{}", USAGE);
        process::exit(0);
    }

    if cfg.check {
        let report = format_check_json(
            probe_vsock(),
            cfg.port,
            pty::is_executable(&cfg.shim_path),
        );
        println!("{}", report);
        process::exit(0);
    }

    process::exit(run_daemon(cfg));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(slice: &[&str]) -> Vec<OsString> {
        slice.iter().map(OsString::from).collect()
    }

    #[test]
    fn test_parse_defaults_and_flags() {
        let cfg = parse_args(os_args(&["locksh-guestd"])).unwrap();
        assert_eq!(cfg.port, 7702);
        assert_eq!(cfg.listen_unix, None);
        assert!(!cfg.pid1);
        assert_eq!(cfg.shim_path, PathBuf::from("/usr/local/bin/locksh-shim"));
        assert!(!cfg.require_shim);
        assert_eq!(cfg.uid, 1000);
        assert_eq!(cfg.gid, 1000);
        assert!(!cfg.check);

        let cfg2 = parse_args(os_args(&[
            "locksh-guestd",
            "--port",
            "8800",
            "--listen-unix=/tmp/guestd.sock",
            "--pid1",
            "--shim",
            "/opt/locksh-shim",
            "--require-shim",
            "--uid",
            "2000",
            "--gid=2001",
            "--check",
        ]))
        .unwrap();
        assert_eq!(cfg2.port, 8800);
        assert_eq!(cfg2.listen_unix, Some(PathBuf::from("/tmp/guestd.sock")));
        assert!(cfg2.pid1);
        assert_eq!(cfg2.shim_path, PathBuf::from("/opt/locksh-shim"));
        assert!(cfg2.require_shim);
        assert_eq!(cfg2.uid, 2000);
        assert_eq!(cfg2.gid, 2001);
        assert!(cfg2.check);
    }

    #[test]
    fn test_parse_errors() {
        assert!(parse_args(os_args(&["locksh-guestd", "--port", "0"])).is_err());
        assert!(parse_args(os_args(&["locksh-guestd", "--port", "abc"])).is_err());
        assert!(parse_args(os_args(&["locksh-guestd", "--uid", "0"])).is_err());
        assert!(parse_args(os_args(&["locksh-guestd", "--gid=0"])).is_err());
        assert!(parse_args(os_args(&["locksh-guestd", "--listen-unix"])).is_err());
        assert!(parse_args(os_args(&["locksh-guestd", "--unknown"])).is_err());
    }

    #[test]
    fn test_format_check_json() {
        assert_eq!(
            format_check_json(true, 7702, false),
            r#"{"vsock":true,"port":7702,"shim_present":false}"#
        );
    }
}
