//! MicroVM PID 1 bootstrap, virtual filesystem mounts, `SIGCHLD` zombie reaper, and clean `SIGTERM` poweroff.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

const MS_NOSUID: c_ulong = 2;
const MS_NODEV: c_ulong = 4;
const MS_NOEXEC: c_ulong = 8;

const O_CLOEXEC: c_int = 0o2000000;
const O_NONBLOCK: c_int = 0o4000;

const EINTR: i32 = 4;
const ECHILD: i32 = 10;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;

const WNOHANG: c_int = 1;

const SIGINT: c_int = 2;
const SIGKILL: c_int = 9;
const SIGPIPE: c_int = 13;
const SIGTERM: c_int = 15;
const SIGCHLD: c_int = 17;

const SIG_IGN: usize = 1;

/// `LINUX_REBOOT_CMD_POWER_OFF` (`0x4321FEDC`) from `<linux/reboot.h>`.
pub const LINUX_REBOOT_CMD_POWER_OFF: c_int = 0x4321_FEDC_u32 as c_int;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static REAPER_ACTIVE: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_WAKEUP_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
static SIGCHLD_WAKEUP_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" {
    fn getpid() -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn waitpid(pid: c_int, wstatus: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn sync();
    fn reboot(cmd: c_int) -> c_int;
}

extern "C" fn handle_sigterm(_sig: c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    let fd = SHUTDOWN_WAKEUP_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = write(fd, (&byte as *const u8).cast::<c_void>(), 1);
        }
    }
}

extern "C" fn handle_sigchld(_sig: c_int) {
    let fd = SIGCHLD_WAKEUP_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = write(fd, (&byte as *const u8).cast::<c_void>(), 1);
        }
    }
}

/// Returns `true` if the current process is Linux PID 1.
pub fn is_pid1() -> bool {
    unsafe { getpid() == 1 }
}

/// Returns `true` once `SIGTERM` or `SIGINT` has requested daemon shutdown.
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Ignores `SIGPIPE` so writes to closed host streams return `EPIPE` instead of killing the daemon.
pub fn ignore_sigpipe() {
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

/// Creates a non-blocking close-on-exec pipe (`(read_end, write_end)`).
pub fn create_wakeup_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as c_int; 2];
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and created two valid fds.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn drain_pipe(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

/// Decodes a Linux `waitpid` status integer into a POSIX shell-style exit code.
pub fn decode_wait_status(status: c_int) -> i32 {
    // WIFEXITED(s): (s & 0x7f) == 0 -> WEXITSTATUS(s): (s >> 8) & 0xff
    if (status & 0x7f) == 0 {
        (status >> 8) & 0xff
    } else {
        // WIFSIGNALED(s): WTERMSIG(s) = s & 0x7f -> 128 + sig
        let sig = status & 0x7f;
        128 + sig
    }
}

// ---------------------------------------------------------------------------
// Coordinated child registry (prevents PID 1 zombie reaper vs waitpid races)
// ---------------------------------------------------------------------------

struct ChildRegistry {
    /// Serializes `fork()` + registration against `waitpid(-1, WNOHANG)` so a fast-exiting
    /// tracked child can never be reaped as an "unknown orphan" before its PID is inserted.
    reaper_gate: Mutex<()>,
    state: Mutex<HashMap<i32, Option<i32>>>,
    cvar: Condvar,
}

impl ChildRegistry {
    fn new() -> Self {
        Self {
            reaper_gate: Mutex::new(()),
            state: Mutex::new(HashMap::new()),
            cvar: Condvar::new(),
        }
    }
}

fn registry() -> &'static ChildRegistry {
    static REGISTRY: OnceLock<ChildRegistry> = OnceLock::new();
    REGISTRY.get_or_init(ChildRegistry::new)
}

/// Acquires the reaper serialization lock while spawning and registering a child PID.
pub fn lock_reaper() -> std::sync::MutexGuard<'static, ()> {
    registry()
        .reaper_gate
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Registers a newly spawned child PID so its exit status is preserved by the PID 1 reaper
/// and tracked for clean shutdown.
pub fn register_child(pid: i32) {
    let mut map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
    map.insert(pid, None);
}

/// Non-blocking zombie reaper loop (`waitpid(-1, WNOHANG)`).
/// Returns the number of reaped child processes.
pub fn reap_zombies() -> usize {
    let _gate = lock_reaper();
    let mut reaped = 0usize;
    loop {
        let mut status: c_int = 0;
        let pid = unsafe { waitpid(-1, &mut status as *mut c_int, WNOHANG) };
        if pid > 0 {
            reaped += 1;
            let code = decode_wait_status(status);
            let mut map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&pid) {
                *slot = Some(code);
                registry().cvar.notify_all();
            }
        } else if pid == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            // ECHILD means no remaining children.
            break;
        }
    }
    reaped
}

/// Waits for a tracked child PID and returns its exit code.
/// Works seamlessly both with the PID 1 zombie reaper active and in standalone mode.
pub fn wait_for_child(pid: i32) -> io::Result<i32> {
    if REAPER_ACTIVE.load(Ordering::SeqCst) {
        // Trigger one immediate non-blocking reap in case SIGCHLD was coalesced.
        let _ = reap_zombies();
        let mut map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match map.get(&pid) {
                Some(Some(code)) => {
                    let exit_code = *code;
                    map.remove(&pid);
                    return Ok(exit_code);
                }
                Some(None) => {
                    let (guard, _) = registry()
                        .cvar
                        .wait_timeout(map, Duration::from_millis(200))
                        .unwrap_or_else(|e| e.into_inner());
                    map = guard;
                    drop(map);
                    let _ = reap_zombies();
                    map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
                }
                None => {
                    return Err(io::Error::from_raw_os_error(ECHILD));
                }
            }
        }
    } else {
        loop {
            let mut status: c_int = 0;
            let rc = unsafe { waitpid(pid, &mut status as *mut c_int, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                let mut map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&pid);
                return Err(err);
            }
            let mut map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&pid);
            return Ok(decode_wait_status(status));
        }
    }
}

/// Kills all currently active child process groups (used during daemon shutdown).
pub fn terminate_all_children() {
    let pids: Vec<i32> = {
        let map = registry().state.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter_map(|(&pid, status)| if status.is_none() { Some(pid) } else { None })
            .collect()
    };
    if pids.is_empty() {
        return;
    }
    for &pid in &pids {
        unsafe {
            let _ = kill(-pid, SIGTERM);
        }
    }
    thread::sleep(Duration::from_millis(100));
    for &pid in &pids {
        unsafe {
            let _ = kill(-pid, SIGKILL);
            let _ = kill(pid, SIGKILL);
        }
    }
    let _ = reap_zombies();
}

// ---------------------------------------------------------------------------
// Virtual filesystem mounts for PID 1 MicroVM boot
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MountSpec {
    source: &'static str,
    target: &'static str,
    fstype: &'static str,
    flags: c_ulong,
    data: Option<&'static str>,
    fallback_on_einval: bool,
}

const VIRTUAL_MOUNTS: &[MountSpec] = &[
    MountSpec {
        source: "proc",
        target: "/proc",
        fstype: "proc",
        flags: MS_NOSUID | MS_NODEV | MS_NOEXEC,
        data: Some("hidepid=2"),
        fallback_on_einval: true,
    },
    MountSpec {
        source: "sysfs",
        target: "/sys",
        fstype: "sysfs",
        flags: MS_NOSUID | MS_NODEV | MS_NOEXEC,
        data: None,
        fallback_on_einval: false,
    },
    MountSpec {
        source: "devtmpfs",
        target: "/dev",
        fstype: "devtmpfs",
        flags: MS_NOSUID | MS_NOEXEC,
        data: None,
        fallback_on_einval: false,
    },
    MountSpec {
        source: "devpts",
        target: "/dev/pts",
        fstype: "devpts",
        flags: MS_NOSUID | MS_NOEXEC,
        data: Some("gid=5,mode=0620,ptmxmode=0666"),
        fallback_on_einval: false,
    },
    MountSpec {
        source: "tmpfs",
        target: "/tmp",
        fstype: "tmpfs",
        flags: MS_NOSUID | MS_NODEV | MS_NOEXEC,
        data: Some("mode=1777,size=64M"),
        fallback_on_einval: false,
    },
    MountSpec {
        source: "tmpfs",
        target: "/run",
        fstype: "tmpfs",
        flags: MS_NOSUID | MS_NODEV | MS_NOEXEC,
        data: Some("mode=0755,size=16M"),
        fallback_on_einval: false,
    },
];

/// Returns `true` if `path` is an existing directory whose device ID (`st_dev`)
/// differs from its parent directory, indicating a filesystem is already mounted there.
pub fn is_mountpoint(path: &Path) -> bool {
    if path == Path::new("/") {
        return true;
    }
    let Some(raw_parent) = path.parent() else {
        return false;
    };
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_dir() {
        return false;
    }
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    meta.dev() != parent_meta.dev()
}

fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: c_ulong,
    data: Option<&str>,
    fallback_on_einval: bool,
) {
    if is_mountpoint(Path::new(target)) {
        return;
    }
    if let Err(e) = fs::create_dir_all(target) {
        eprintln!(
            "locksh-guestd: warning: mkdir {} failed: {}",
            target, e
        );
    }
    let c_src = CString::new(source).expect("valid mount source");
    let c_tgt = CString::new(target).expect("valid mount target");
    let c_fs = CString::new(fstype).expect("valid fstype");
    let c_data = data.map(|d| CString::new(d).expect("valid mount data"));
    let data_ptr = c_data
        .as_ref()
        .map_or(ptr::null(), |s| s.as_ptr().cast::<c_void>());

    let rc = unsafe { mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), flags, data_ptr) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if fallback_on_einval && data.is_some() && err.raw_os_error() == Some(EINVAL) {
            let fb_rc = unsafe {
                mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    flags,
                    ptr::null(),
                )
            };
            if fb_rc != 0 {
                let fb_err = io::Error::last_os_error();
                if fb_err.raw_os_error() != Some(EBUSY) {
                    eprintln!(
                        "locksh-guestd: warning: mount {} ({}) on {} failed (fallback): {}",
                        source, fstype, target, fb_err
                    );
                }
            }
            return;
        }
        if err.raw_os_error() != Some(EBUSY) {
            eprintln!(
                "locksh-guestd: warning: mount {} ({}) on {} failed: {}",
                source, fstype, target, err
            );
        }
    }
}

fn is_block_device(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.file_type().is_block_device())
        .unwrap_or(false)
}

/// Mounts minimal hardened virtual filesystems for MicroVM PID 1:
/// `/proc`, `/sys`, `/dev`, `/dev/pts`, `/tmp`, `/run`, and `/workspace` (from `/dev/vdb` if present).
/// Paths that are already mountpoints (e.g. pre-mounted by `/sbin/init`) are skipped so
/// PID 1 never stacks duplicate or weaker mounts on top of existing ones.
pub fn mount_virtual_filesystems() {
    for spec in VIRTUAL_MOUNTS {
        mount_fs(
            spec.source,
            spec.target,
            spec.fstype,
            spec.flags,
            spec.data,
            spec.fallback_on_einval,
        );
    }

    let _ = fs::create_dir_all("/workspace");
    if is_block_device(Path::new("/dev/vdb")) {
        mount_fs(
            "/dev/vdb",
            "/workspace",
            "ext4",
            MS_NOSUID | MS_NODEV,
            None,
            false,
        );
    }
}

/// Holds open wakeup pipe descriptors for the daemon lifetime.
pub struct InitRuntime {
    shutdown_read: OwnedFd,
    _shutdown_write: OwnedFd,
    _sigchld_write: Option<OwnedFd>,
    reaper_thread: Option<thread::JoinHandle<()>>,
}

impl InitRuntime {
    /// Returns the read end of the shutdown wakeup pipe (becomes readable on `SIGTERM`/`SIGINT`).
    pub fn shutdown_wakeup_fd(&self) -> RawFd {
        self.shutdown_read.as_raw_fd()
    }

    /// Performs orderly shutdown: kills remaining children, stops the reaper thread,
    /// calls `sync()`, and if running as PID 1 invokes `reboot(LINUX_REBOOT_CMD_POWER_OFF)`.
    pub fn shutdown_and_poweroff(mut self, pid1_mode: bool) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
        let fd = SHUTDOWN_WAKEUP_WRITE_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let byte: u8 = 1;
            unsafe {
                let _ = write(fd, (&byte as *const u8).cast::<c_void>(), 1);
            }
        }

        terminate_all_children();

        if let Some(handle) = self.reaper_thread.take() {
            let _ = handle.join();
        }

        if pid1_mode && is_pid1() {
            unsafe {
                sync();
                let _ = reboot(LINUX_REBOOT_CMD_POWER_OFF);
            }
        }
    }
}

/// Initializes signal handling and (when `pid1_mode` is true) mounts virtual filesystems
/// and starts the non-blocking `SIGCHLD` zombie reaper loop.
pub fn bootstrap(pid1_mode: bool) -> io::Result<InitRuntime> {
    ignore_sigpipe();

    if pid1_mode && is_pid1() {
        mount_virtual_filesystems();
    }

    let (shutdown_read, shutdown_write) = create_wakeup_pipe()?;
    SHUTDOWN_WAKEUP_WRITE_FD.store(shutdown_write.as_raw_fd(), Ordering::SeqCst);

    unsafe {
        signal(SIGTERM, handle_sigterm as *const () as usize);
        signal(SIGINT, handle_sigterm as *const () as usize);
    }

    let (sigchld_write, reaper_thread) = if pid1_mode {
        let (sigchld_read, sigchld_write) = create_wakeup_pipe()?;
        SIGCHLD_WAKEUP_WRITE_FD.store(sigchld_write.as_raw_fd(), Ordering::SeqCst);
        REAPER_ACTIVE.store(true, Ordering::SeqCst);

        unsafe {
            signal(SIGCHLD, handle_sigchld as *const () as usize);
        }

        let shutdown_poll_fd = shutdown_read.try_clone()?;
        let handle = thread::Builder::new()
            .name("zombie-reaper".to_string())
            .spawn(move || {
                while !shutdown_requested() {
                    let _ = crate::vsock::poll_readable_or_wakeup(
                        sigchld_read.as_raw_fd(),
                        Some(shutdown_poll_fd.as_raw_fd()),
                    );
                    drain_pipe(sigchld_read.as_raw_fd());
                    let _ = reap_zombies();
                }
                let _ = reap_zombies();
            })?;
        (Some(sigchld_write), Some(handle))
    } else {
        (None, None)
    };

    Ok(InitRuntime {
        shutdown_read,
        _shutdown_write: shutdown_write,
        _sigchld_write: sigchld_write,
        reaper_thread,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_wait_status() {
        // Normal exit code 0
        assert_eq!(decode_wait_status(0), 0);
        // Normal exit code 7 (shifted left by 8)
        assert_eq!(decode_wait_status(7 << 8), 7);
        // Killed by SIGTERM (15) -> 128 + 15 = 143
        assert_eq!(decode_wait_status(15), 143);
        // Killed by SIGKILL (9) -> 128 + 9 = 137
        assert_eq!(decode_wait_status(9), 137);
    }

    #[test]
    fn test_reboot_constant() {
        assert_eq!(LINUX_REBOOT_CMD_POWER_OFF as u32, 0x4321_FEDC);
    }

    #[test]
    fn test_is_mountpoint_detection() {
        assert!(is_mountpoint(Path::new("/")));
        assert!(is_mountpoint(Path::new("/proc")));

        let base = std::env::temp_dir().join(format!(
            "locksh-guestd-mp-test-{}",
            std::process::id()
        ));
        let child = base.join("subdir");
        fs::create_dir_all(&child).expect("create temp dirs");

        // Regular subdirectory shares st_dev with its parent -> not a mountpoint.
        assert!(!is_mountpoint(&child));
        // Non-existent path -> not a mountpoint.
        assert!(!is_mountpoint(&base.join("does-not-exist")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_virtual_mount_hardening_flags() {
        let find = |target: &str| {
            VIRTUAL_MOUNTS
                .iter()
                .find(|m| m.target == target)
                .unwrap_or_else(|| panic!("missing virtual mount spec for {}", target))
        };

        let proc_m = find("/proc");
        assert_eq!(proc_m.flags, MS_NOSUID | MS_NODEV | MS_NOEXEC);
        assert_eq!(proc_m.data, Some("hidepid=2"));
        assert!(proc_m.fallback_on_einval);

        let sys_m = find("/sys");
        assert_eq!(sys_m.flags, MS_NOSUID | MS_NODEV | MS_NOEXEC);

        let dev_m = find("/dev");
        assert_eq!(dev_m.flags, MS_NOSUID | MS_NOEXEC);

        let devpts_m = find("/dev/pts");
        assert_eq!(devpts_m.flags, MS_NOSUID | MS_NOEXEC);

        let tmp_m = find("/tmp");
        assert_eq!(tmp_m.flags, MS_NOSUID | MS_NODEV | MS_NOEXEC);

        let run_m = find("/run");
        assert_eq!(run_m.flags, MS_NOSUID | MS_NODEV | MS_NOEXEC);
    }
}
