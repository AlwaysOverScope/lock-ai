//! Pure-Rust Linux PTY allocation, process-group session spawn, window resize, and signal forwarding.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::ptr;

use crate::init;
use crate::proto::ExecRequest;

const O_RDWR: c_int = 0o2;
const O_NOCTTY: c_int = 0o400;
const O_CLOEXEC: c_int = 0o2000000;

const X_OK: c_int = 1;

const EPERM: i32 = 1;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;

const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGQUIT: c_int = 3;
const SIGKILL: c_int = 9;
const SIGPIPE: c_int = 13;
const SIGTERM: c_int = 15;
const SIGCHLD: c_int = 17;
const SIG_DFL: usize = 0;

// Linux asm-generic ioctl constants (identical on x86_64 and aarch64).
const TIOCSCTTY: c_ulong = 0x540E;
const TIOCSWINSZ: c_ulong = 0x5414;
const TIOCGPTN: c_ulong = 0x8004_5430;
const TIOCSPTLCK: c_ulong = 0x4004_5431;

/// Default path to `locksh-shim` inside MicroVMs.
pub const DEFAULT_SHIM_PATH: &str = "/usr/local/bin/locksh-shim";
/// Default unprivileged UID/GID to drop to when `locksh-guestd` runs as root inside a MicroVM.
pub const DEFAULT_UNPRIV_UID: u32 = 1000;
pub const DEFAULT_UNPRIV_GID: u32 = 1000;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

extern "C" {
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn execve(
        pathname: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int;
    fn access(pathname: *const c_char, mode: c_int) -> c_int;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn setuid(uid: u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setgroups(size: usize, list: *const u32) -> c_int;
    fn fchown(fd: c_int, owner: u32, group: u32) -> c_int;
    fn _exit(status: c_int) -> !;
}

/// Checks whether a binary exists and is executable (`access(path, X_OK) == 0`).
pub fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { access(c_path.as_ptr(), X_OK) == 0 }
}

/// Returns `true` for dynamic-linker, glibc, or shell injection environment variables
/// that must never be passed into sandboxed child processes.
pub fn is_dangerous_env_entry(key: &str, value: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('\0') {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("LD_") {
        return true;
    }
    if matches!(
        upper.as_str(),
        "GCONV_PATH"
            | "LOCPATH"
            | "NLSPATH"
            | "HOSTALIASES"
            | "MALLOC_TRACE"
            | "RESOLV_HOST_CONF"
            | "GETCONF_DIR"
            | "GLIBC_TUNABLES"
            | "LOCALDOMAIN"
            | "RES_OPTIONS"
            | "NIS_PATH"
            | "IFS"
            | "ENV"
            | "BASH_ENV"
            | "SHELLOPTS"
            | "PS4"
            | "CDPATH"
            | "GLOBIGNORE"
    ) {
        return true;
    }
    if upper == "TMPDIR" {
        return !is_safe_confined_path(value);
    }
    false
}

/// Returns `true` only if `dir` is an absolute path with no `..` traversal components
/// pointing inside `/workspace` or `/tmp` (resolving symlinks when the path exists).
pub fn is_safe_confined_path(dir: &str) -> bool {
    if !dir.starts_with('/') {
        return false;
    }
    let path = Path::new(dir);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let check_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    check_path == Path::new("/workspace")
        || check_path.starts_with("/workspace/")
        || check_path == Path::new("/tmp")
        || check_path.starts_with("/tmp/")
}

/// Builds the final argv list, wrapping with `locksh-shim` when `req.use_shim` is true.
/// Fails closed with `ErrorKind::NotFound` if `req.use_shim` is true and `shim_path` is missing
/// or not executable (never silently falls back to unshimmed execution).
pub fn build_exec_argv(
    req: &ExecRequest,
    shim_path: &Path,
    effective_cwd: Option<&str>,
) -> io::Result<Vec<String>> {
    build_exec_argv_with_pty(req, shim_path, effective_cwd, None)
}

/// Like `build_exec_argv`, scoping Landlock `--rw` to the session's exact slave PTY
/// device (`/dev/pts/<N>`) instead of the entire `/dev/pts` directory when `slave_pty_path`
/// is provided.
pub fn build_exec_argv_with_pty(
    req: &ExecRequest,
    shim_path: &Path,
    _effective_cwd: Option<&str>,
    slave_pty_path: Option<&str>,
) -> io::Result<Vec<String>> {
    if req.use_shim {
        if !is_executable(shim_path) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "locksh-shim required but not found or not executable at {}",
                    shim_path.display()
                ),
            ));
        }
        let mut argv = vec![
            shim_path.to_string_lossy().into_owned(),
            "--drop-caps".to_string(),
            "--seccomp".to_string(),
            "--deny-net".to_string(),
            "--allow-vsock".to_string(),
        ];
        if let Some(mb) = req.max_fsize_mb.filter(|&v| v > 0) {
            argv.push("--max-fsize-mb".to_string());
            argv.push(mb.to_string());
        }
        if let Some(procs) = req.max_procs.filter(|&v| v > 0) {
            argv.push("--max-procs".to_string());
            argv.push(procs.to_string());
        }
        if let Some(sec) = req.max_cpu_sec.filter(|&v| v > 0) {
            argv.push("--max-cpu-sec".to_string());
            argv.push(sec.to_string());
        }
        if req.use_landlock || req.read_only_workspace {
            argv.push("--strict-landlock".to_string());
            for ro in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"] {
                argv.push("--ro-if-exists".to_string());
                argv.push(ro.to_string());
            }
            argv.push("--rw".to_string());
            argv.push("/tmp".to_string());
            for dev_path in [
                "/dev/null",
                "/dev/zero",
                "/dev/urandom",
                "/dev/tty",
            ] {
                if Path::new(dev_path).exists() {
                    argv.push("--rw".to_string());
                    argv.push(dev_path.to_string());
                }
            }
            if let Some(pty_path) = slave_pty_path.filter(|p| !p.is_empty()) {
                argv.push("--rw".to_string());
                argv.push(pty_path.to_string());
            } else if Path::new("/dev/pts").exists() {
                argv.push("--rw".to_string());
                argv.push("/dev/pts".to_string());
            }
            if Path::new("/workspace").exists() {
                argv.push(if req.read_only_workspace {
                    "--ro".to_string()
                } else {
                    "--rw".to_string()
                });
                argv.push("/workspace".to_string());
            }
        }
        argv.push("--".to_string());
        argv.extend(req.cmd.iter().cloned());
        Ok(argv)
    } else {
        Ok(req.cmd.clone())
    }
}

fn resolve_executable(program: &str, path_env: &str) -> String {
    if program.contains('/') {
        return program.to_string();
    }
    for dir in path_env.split(':') {
        let candidate = if dir.is_empty() {
            PathBuf::from(program)
        } else {
            Path::new(dir).join(program)
        };
        if is_executable(&candidate) {
            return candidate.to_string_lossy().into_owned();
        }
    }
    program.to_string()
}

fn set_winsize_fd(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = Winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { ioctl(fd, TIOCSWINSZ, &ws as *const Winsize) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_child_err(fd: c_int, stage: u8, errno: i32) {
    let mut msg = [0u8; 5];
    msg[0] = stage;
    msg[1..5].copy_from_slice(&errno.to_le_bytes());
    unsafe {
        let _ = write(fd, msg.as_ptr().cast::<c_void>(), msg.len());
    }
}

/// Handle to a running child process attached to a Linux PTY master.
pub struct PtyChild {
    master: OwnedFd,
    pid: i32,
}

impl PtyChild {
    /// Allocates a Linux PTY via `/dev/ptmx`, sets the window size, forks a new session/process group,
    /// attaches the slave PTY as controlling terminal on stdin/stdout/stderr, drops privileges if root,
    /// and execs the target command.
    pub fn spawn(req: &ExecRequest, shim_path: &Path) -> io::Result<Self> {
        Self::spawn_as(req, shim_path, DEFAULT_UNPRIV_UID, DEFAULT_UNPRIV_GID)
    }

    /// Same as `spawn`, dropping privileges to `(target_uid, target_gid)` when `geteuid() == 0`.
    pub fn spawn_as(
        req: &ExecRequest,
        shim_path: &Path,
        target_uid: u32,
        target_gid: u32,
    ) -> io::Result<Self> {
        if req.cmd.is_empty() || req.cmd[0].is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "command cannot be empty",
            ));
        }

        let is_root = unsafe { geteuid() == 0 };
        if is_root && (target_uid == 0 || target_gid == 0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to execute guest child as root (uid/gid must be non-zero)",
            ));
        }

        // 1. Open PTY master (/dev/ptmx) with O_RDWR | O_NOCTTY | O_CLOEXEC.
        let ptmx = CString::new("/dev/ptmx").unwrap();
        let master_raw = unsafe { open(ptmx.as_ptr(), O_RDWR | O_NOCTTY | O_CLOEXEC) };
        if master_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `open` succeeded and returned a valid owned fd.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

        // 2. Unlock PTY slave (TIOCSPTLCK = 0).
        let unlock: c_int = 0;
        if unsafe { ioctl(master.as_raw_fd(), TIOCSPTLCK, &unlock as *const c_int) } != 0 {
            return Err(io::Error::last_os_error());
        }

        // 3. Query slave PTY number (TIOCGPTN) -> /dev/pts/<n>.
        let mut pty_num: c_uint = 0;
        if unsafe { ioctl(master.as_raw_fd(), TIOCGPTN, &mut pty_num as *mut c_uint) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let slave_path_str = format!("/dev/pts/{}", pty_num);
        let slave_path = CString::new(slave_path_str.as_str()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid slave pty path")
        })?;

        // 4. Configure initial window size on the PTY master.
        set_winsize_fd(master.as_raw_fd(), req.cols, req.rows)?;

        // 5. Prepare all CStrings, argv, envp, and cwd BEFORE fork() so the child performs
        //    zero heap allocations and only async-signal-safe syscalls.
        let effective_cwd: Option<String> = match req.cwd.as_deref() {
            Some(dir) if !dir.is_empty() => Some(dir.to_string()),
            _ if init::is_pid1() && Path::new("/workspace").is_dir() => {
                Some("/workspace".to_string())
            }
            _ => None,
        };
        let cwd_cstr = match effective_cwd.as_deref() {
            Some(dir) => Some(CString::new(dir).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "cwd contains NUL byte")
            })?),
            None => None,
        };

        let argv_strings = build_exec_argv_with_pty(
            req,
            shim_path,
            effective_cwd.as_deref(),
            Some(slave_path_str.as_str()),
        )?;

        let mut env_map: BTreeMap<String, String> = env::vars()
            .filter(|(k, v)| !is_dangerous_env_entry(k, v))
            .collect();
        env_map
            .entry("PATH".to_string())
            .or_insert_with(|| "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
        env_map
            .entry("TERM".to_string())
            .or_insert_with(|| "xterm-256color".to_string());
        for (k, v) in &req.env {
            if is_dangerous_env_entry(k, v) {
                continue;
            }
            env_map.insert(k.clone(), v.clone());
        }

        let path_env = env_map
            .get("PATH")
            .cloned()
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_string());
        let resolved_program = resolve_executable(&argv_strings[0], &path_env);

        let prog_cstr = CString::new(resolved_program).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "program path contains NUL byte")
        })?;
        let argv_cstrs: Vec<CString> = argv_strings
            .iter()
            .map(|s| {
                CString::new(s.as_str()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "argv element contains NUL byte")
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut argv_ptrs: Vec<*const c_char> = argv_cstrs.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(ptr::null());

        let env_cstrs: Vec<CString> = env_map
            .iter()
            .map(|(k, v)| {
                CString::new(format!("{}={}", k, v)).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "env entry contains NUL byte")
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut envp_ptrs: Vec<*const c_char> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(ptr::null());

        // 6. Create CLOEXEC error-reporting pipe so exec/chdir failures propagate cleanly.
        let mut err_pipe = [-1 as c_int; 2];
        if unsafe { pipe2(err_pipe.as_mut_ptr(), O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` succeeded.
        let err_read = unsafe { OwnedFd::from_raw_fd(err_pipe[0]) };
        let err_write = unsafe { OwnedFd::from_raw_fd(err_pipe[1]) };
        let err_write_raw = err_write.as_raw_fd();
        let err_read_raw = err_read.as_raw_fd();
        let master_fd_raw = master.as_raw_fd();

        // 7. Serialize fork()+register against PID 1 zombie reaper.
        let reaper_guard = init::lock_reaper();
        let pid = unsafe { fork() };
        if pid < 0 {
            drop(reaper_guard);
            return Err(io::Error::last_os_error());
        }

        if pid == 0 {
            // --- CHILD PROCESS (async-signal-safe syscalls only) ---
            unsafe {
                signal(SIGHUP, SIG_DFL);
                signal(SIGINT, SIG_DFL);
                signal(SIGQUIT, SIG_DFL);
                signal(SIGPIPE, SIG_DFL);
                signal(SIGTERM, SIG_DFL);
                signal(SIGCHLD, SIG_DFL);

                let _ = close(err_read_raw);
                let _ = close(master_fd_raw);

                if setsid() < 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    write_child_err(err_write_raw, 1, e);
                    _exit(126);
                }

                let slave_fd = open(slave_path.as_ptr(), O_RDWR);
                if slave_fd < 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    write_child_err(err_write_raw, 2, e);
                    _exit(126);
                }

                if ioctl(slave_fd, TIOCSCTTY, 0 as c_int) != 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    write_child_err(err_write_raw, 3, e);
                    _exit(126);
                }

                if is_root && fchown(slave_fd, target_uid, target_gid) != 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    write_child_err(err_write_raw, 7, e);
                    _exit(126);
                }

                if dup2(slave_fd, 0) < 0 || dup2(slave_fd, 1) < 0 || dup2(slave_fd, 2) < 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    write_child_err(err_write_raw, 4, e);
                    _exit(126);
                }
                if slave_fd > 2 {
                    let _ = close(slave_fd);
                }

                if is_root {
                    if setgroups(0, ptr::null()) != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        write_child_err(err_write_raw, 8, e);
                        _exit(126);
                    }
                    if setgid(target_gid) != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        write_child_err(err_write_raw, 9, e);
                        _exit(126);
                    }
                    if setuid(target_uid) != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        write_child_err(err_write_raw, 10, e);
                        _exit(126);
                    }
                    if getuid() == 0 || geteuid() == 0 {
                        write_child_err(err_write_raw, 11, EPERM);
                        _exit(126);
                    }
                }

                if let Some(ref c_cwd) = cwd_cstr {
                    if chdir(c_cwd.as_ptr()) != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        write_child_err(err_write_raw, 5, e);
                        _exit(126);
                    }
                }

                execve(prog_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                write_child_err(err_write_raw, 6, e);
                _exit(if e == ENOENT { 127 } else { 126 });
            }
        }

        // --- PARENT PROCESS ---
        init::register_child(pid);
        drop(reaper_guard);
        drop(err_write);

        // Read from error pipe: 0 bytes means execve succeeded (CLOEXEC closed write end).
        let mut err_buf = [0u8; 5];
        let mut total = 0usize;
        while total < err_buf.len() {
            let n = unsafe {
                read(
                    err_read.as_raw_fd(),
                    err_buf[total..].as_mut_ptr().cast::<c_void>(),
                    err_buf.len() - total,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        drop(err_read);

        if total == 5 {
            let stage = err_buf[0];
            let errno = i32::from_le_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]]);
            let os_err = io::Error::from_raw_os_error(errno);
            let _ = init::wait_for_child(pid);
            let label = match stage {
                1 => "setsid",
                2 => "open slave pty",
                3 => "TIOCSCTTY",
                4 => "dup2 stdio",
                5 => "chdir",
                6 => "execve",
                7 => "fchown slave pty",
                8 => "setgroups",
                9 => "setgid",
                10 => "setuid",
                11 => "verify non-root uid",
                _ => "child setup",
            };
            return Err(io::Error::new(
                os_err.kind(),
                format!("{} failed: {}", label, os_err),
            ));
        }

        Ok(Self { master, pid })
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    pub fn master_raw_fd(&self) -> RawFd {
        self.master.as_raw_fd()
    }

    pub fn try_clone_master(&self) -> io::Result<OwnedFd> {
        self.master.try_clone()
    }

    /// Reads PTY output from the master FD.
    /// Treats Linux's `EIO` (returned once all slave FDs close) as clean EOF (`Ok(0)`).
    pub fn read_output(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                read(
                    self.master.as_raw_fd(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(EINTR) => continue,
                    Some(EIO) => return Ok(0),
                    _ => return Err(err),
                }
            }
            return Ok(n as usize);
        }
    }

    /// Resizes the PTY window dimensions via `TIOCSWINSZ`.
    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        set_winsize_fd(self.master.as_raw_fd(), cols, rows)
    }

    /// Forwards a POSIX signal to the child's process group (`kill(-pid, sig)`).
    pub fn signal(&self, sig: i32) -> io::Result<()> {
        signal_pgrp(self.pid, sig)
    }

    /// Force-kills the child's process group (`kill(-pid, SIGKILL)`).
    pub fn kill_group(&self) {
        kill_pgrp(self.pid);
    }

    /// Waits for the child process to exit and returns its POSIX exit code.
    pub fn wait(&self) -> io::Result<i32> {
        init::wait_for_child(self.pid)
    }
}

/// Writes all bytes to a PTY master FD, retrying on `EINTR`.
pub fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { write(fd, data.as_ptr().cast::<c_void>(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to PTY master",
            ));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// Resizes a PTY master FD via `TIOCSWINSZ`.
pub fn resize_fd(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    set_winsize_fd(fd, cols, rows)
}

/// Sends a POSIX signal to process group `-pid`, falling back to `pid` on `ESRCH`.
pub fn signal_pgrp(pid: i32, sig: i32) -> io::Result<()> {
    if sig <= 0 || sig > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid signal number {}", sig),
        ));
    }
    let rc = unsafe { kill(-pid, sig) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ESRCH) {
        let rc2 = unsafe { kill(pid, sig) };
        if rc2 == 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }
    Err(err)
}

/// Force-kills process group `-pid` (and `pid` directly as fallback) with `SIGKILL`.
pub fn kill_pgrp(pid: i32) {
    unsafe {
        let _ = kill(-pid, SIGKILL);
        let _ = kill(pid, SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_exec_argv_fails_closed_when_shim_missing() {
        let req = ExecRequest {
            cmd: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            use_shim: true,
            ..Default::default()
        };
        let err = build_exec_argv(&req, Path::new("/nonexistent/locksh-shim"), None)
            .expect_err("expected fail-closed NotFound error when locksh-shim is missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn test_build_exec_argv_wraps_when_shim_executable() {
        let req = ExecRequest {
            cmd: vec!["/bin/sh".into()],
            use_shim: true,
            use_landlock: false,
            ..Default::default()
        };
        // /bin/sh exists and is executable on Linux, so we can test wrapping logic directly.
        let argv = build_exec_argv(&req, Path::new("/bin/sh"), Some("/tmp")).unwrap();
        assert_eq!(
            argv,
            vec![
                "/bin/sh",
                "--drop-caps",
                "--seccomp",
                "--deny-net",
                "--allow-vsock",
                "--",
                "/bin/sh"
            ]
        );
    }

    #[test]
    fn test_build_exec_argv_direct_when_use_shim_false() {
        let req = ExecRequest {
            cmd: vec!["/bin/sh".into()],
            use_shim: false,
            ..Default::default()
        };
        let argv = build_exec_argv(&req, Path::new("/bin/sh"), None).unwrap();
        assert_eq!(argv, vec!["/bin/sh"]);
    }

    #[test]
    fn test_build_exec_argv_landlock_narrows_dev_and_rejects_unconfined_cwd() {
        let req = ExecRequest {
            cmd: vec!["/bin/sh".into()],
            use_shim: true,
            use_landlock: true,
            read_only_workspace: true,
            max_fsize_mb: Some(256),
            max_procs: Some(64),
            max_cpu_sec: Some(120),
            ..Default::default()
        };
        let argv = build_exec_argv(&req, Path::new("/bin/sh"), Some("/etc")).unwrap();
        assert!(
            argv.contains(&"--strict-landlock".to_string()),
            "expected --strict-landlock in argv: {:?}",
            argv
        );
        assert!(argv.windows(2).any(|w| w == ["--max-fsize-mb", "256"]));
        assert!(argv.windows(2).any(|w| w == ["--max-procs", "64"]));
        assert!(argv.windows(2).any(|w| w == ["--max-cpu-sec", "120"]));
        assert!(
            !argv.windows(2).any(|w| w == ["--rw", "/dev"]),
            "blanket --rw /dev must not be granted: {:?}",
            argv
        );
        assert!(
            !argv.windows(2).any(|w| w == ["--rw", "/etc"]),
            "unconfined cwd /etc must not receive --rw: {:?}",
            argv
        );
        assert!(argv.windows(2).any(|w| w == ["--rw", "/dev/null"]));
        assert!(
            !argv.windows(2).any(|w| w == ["--rw", "/workspace"]),
            "read_only_workspace must not grant --rw /workspace: {:?}",
            argv
        );
    }

    #[test]
    fn test_build_exec_argv_scopes_landlock_to_exact_slave_pty() {
        let req = ExecRequest {
            cmd: vec!["/bin/sh".into()],
            use_shim: true,
            use_landlock: true,
            ..Default::default()
        };
        let argv = build_exec_argv_with_pty(
            &req,
            Path::new("/bin/sh"),
            Some("/workspace"),
            Some("/dev/pts/7"),
        )
        .unwrap();
        assert!(
            argv.windows(2).any(|w| w == ["--rw", "/dev/pts/7"]),
            "expected exact slave PTY --rw /dev/pts/7 in argv: {:?}",
            argv
        );
        assert!(
            !argv.windows(2).any(|w| w == ["--rw", "/dev/pts"]),
            "blanket --rw /dev/pts must not be granted when slave PTY path is known: {:?}",
            argv
        );
    }

    #[test]
    fn test_dangerous_env_entries_filtered() {
        for (k, v) in [
            ("LD_PRELOAD", "/workspace/evil.so"),
            ("LD_LIBRARY_PATH", "/workspace"),
            ("ld_audit", "/tmp/x.so"),
            ("GCONV_PATH", "/tmp"),
            ("LOCPATH", "/tmp"),
            ("NLSPATH", "/tmp"),
            ("HOSTALIASES", "/tmp/hosts"),
            ("MALLOC_TRACE", "/tmp/trace"),
            ("RESOLV_HOST_CONF", "/tmp/host.conf"),
            ("IFS", "x"),
            ("ENV", "/tmp/rc"),
            ("BASH_ENV", "/tmp/rc"),
            ("TMPDIR", "/etc"),
            ("TMPDIR", "/workspace/../etc"),
        ] {
            assert!(
                is_dangerous_env_entry(k, v),
                "expected {}={} to be rejected",
                k,
                v
            );
        }
        assert!(!is_dangerous_env_entry("TMPDIR", "/tmp"));
        assert!(!is_dangerous_env_entry("TMPDIR", "/workspace/tmp"));
        assert!(!is_dangerous_env_entry("TERM", "xterm-256color"));
    }
}
