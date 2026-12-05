//! Low-level Linux syscall and libc FFI declarations (zero external crates).
//!
//! Rust's `std` links against libc on Linux, so `syscall`, `prctl`, `open`, and
//! `close` are directly available via `extern "C"`.

#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_long, c_ulong, CString};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

// ---------------------------------------------------------------------------
// Standard errno values (Linux asm-generic)
// ---------------------------------------------------------------------------

pub const EPERM: i32 = 1;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
pub const EOPNOTSUPP: i32 = 95;

// ---------------------------------------------------------------------------
// open(2) flags (Linux x86_64 & aarch64)
// ---------------------------------------------------------------------------

pub const O_CLOEXEC: c_int = 0o2000000;
pub const O_PATH: c_int = 0o10000000;

// ---------------------------------------------------------------------------
// prctl(2) options
// ---------------------------------------------------------------------------

pub const PR_GET_DUMPABLE: c_int = 3;
pub const PR_SET_DUMPABLE: c_int = 4;
pub const PR_GET_SECCOMP: c_int = 21;
pub const PR_SET_SECCOMP: c_int = 22;
pub const PR_CAPBSET_DROP: c_int = 24;
pub const PR_SET_NO_NEW_PRIVS: c_int = 38;
pub const PR_GET_NO_NEW_PRIVS: c_int = 39;
pub const PR_CAP_AMBIENT: c_int = 47;
pub const PR_CAP_AMBIENT_CLEAR_ALL: c_ulong = 4;

// ---------------------------------------------------------------------------
// Socket address families
// ---------------------------------------------------------------------------

pub const AF_UNIX: u32 = 1;
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const AF_NETLINK: u32 = 16;
pub const AF_PACKET: u32 = 17;
pub const AF_VSOCK: u32 = 40;

// ---------------------------------------------------------------------------
// Architecture-specific syscall numbers and audit architecture tags
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
pub mod nr {
    use std::ffi::c_long;

    /// AUDIT_ARCH_X86_64 = EM_X86_64 (62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
    pub const AUDIT_ARCH: u32 = 0xC000_003E;
    /// __X32_SYSCALL_BIT: set on x32 ABI syscalls sharing AUDIT_ARCH_X86_64.
    pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

    pub const SYS_IOCTL: u32 = 16;
    pub const SYS_SOCKET: u32 = 41;
    pub const SYS_SOCKETPAIR: u32 = 53;
    pub const SYS_CLONE: u32 = 56;
    pub const SYS_PTRACE: u32 = 101;
    pub const SYS_SYSLOG: u32 = 103;
    pub const SYS_CAPSET: c_long = 126;
    pub const SYS_PERSONALITY: u32 = 135;
    pub const SYS_MODIFY_LDT: u32 = 154;
    pub const SYS_PIVOT_ROOT: u32 = 155;
    pub const SYS_CHROOT: u32 = 161;
    pub const SYS_ACCT: u32 = 163;
    pub const SYS_MOUNT: u32 = 165;
    pub const SYS_UMOUNT2: u32 = 166;
    pub const SYS_SWAPON: u32 = 167;
    pub const SYS_SWAPOFF: u32 = 168;
    pub const SYS_REBOOT: u32 = 169;
    pub const SYS_INIT_MODULE: u32 = 175;
    pub const SYS_DELETE_MODULE: u32 = 176;
    pub const SYS_QUOTACTL: u32 = 179;
    pub const SYS_KEXEC_LOAD: u32 = 246;
    pub const SYS_ADD_KEY: u32 = 248;
    pub const SYS_REQUEST_KEY: u32 = 249;
    pub const SYS_KEYCTL: u32 = 250;
    pub const SYS_UNSHARE: u32 = 272;
    pub const SYS_PERF_EVENT_OPEN: u32 = 298;
    pub const SYS_OPEN_BY_HANDLE_AT: u32 = 304;
    pub const SYS_SETNS: u32 = 308;
    pub const SYS_PROCESS_VM_READV: u32 = 310;
    pub const SYS_PROCESS_VM_WRITEV: u32 = 311;
    pub const SYS_KCMP: u32 = 312;
    pub const SYS_FINIT_MODULE: u32 = 313;
    pub const SYS_KEXEC_FILE_LOAD: u32 = 320;
    pub const SYS_BPF: u32 = 321;
    pub const SYS_USERFAULTFD: u32 = 323;
    pub const SYS_IO_URING_SETUP: u32 = 425;
    pub const SYS_IO_URING_ENTER: u32 = 426;
    pub const SYS_IO_URING_REGISTER: u32 = 427;
    pub const SYS_OPEN_TREE: u32 = 428;
    pub const SYS_MOVE_MOUNT: u32 = 429;
    pub const SYS_FSOPEN: u32 = 430;
    pub const SYS_FSCONFIG: u32 = 431;
    pub const SYS_FSMOUNT: u32 = 432;
    pub const SYS_FSPICK: u32 = 433;
    pub const SYS_PIDFD_OPEN: u32 = 434;
    pub const SYS_CLONE3: u32 = 435;
    pub const SYS_PIDFD_GETFD: u32 = 438;
    pub const SYS_MOUNT_SETATTR: u32 = 442;
    pub const SYS_QUOTACTL_FD: u32 = 443;

    pub const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    pub const SYS_LANDLOCK_ADD_RULE: c_long = 445;
    pub const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
}

#[cfg(target_arch = "aarch64")]
pub mod nr {
    use std::ffi::c_long;

    /// AUDIT_ARCH_AARCH64 = EM_AARCH64 (183) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
    pub const AUDIT_ARCH: u32 = 0xC000_00B7;

    pub const SYS_IOCTL: u32 = 29;
    pub const SYS_UMOUNT2: u32 = 39;
    pub const SYS_MOUNT: u32 = 40;
    pub const SYS_PIVOT_ROOT: u32 = 41;
    pub const SYS_CHROOT: u32 = 51;
    pub const SYS_QUOTACTL: u32 = 60;
    pub const SYS_ACCT: u32 = 89;
    pub const SYS_CAPSET: c_long = 91;
    pub const SYS_PERSONALITY: u32 = 92;
    pub const SYS_UNSHARE: u32 = 97;
    pub const SYS_KEXEC_LOAD: u32 = 104;
    pub const SYS_INIT_MODULE: u32 = 105;
    pub const SYS_DELETE_MODULE: u32 = 106;
    pub const SYS_SYSLOG: u32 = 116;
    pub const SYS_PTRACE: u32 = 117;
    pub const SYS_REBOOT: u32 = 142;
    pub const SYS_SOCKET: u32 = 198;
    pub const SYS_SOCKETPAIR: u32 = 199;
    pub const SYS_ADD_KEY: u32 = 217;
    pub const SYS_REQUEST_KEY: u32 = 218;
    pub const SYS_KEYCTL: u32 = 219;
    pub const SYS_CLONE: u32 = 220;
    pub const SYS_SWAPON: u32 = 224;
    pub const SYS_SWAPOFF: u32 = 225;
    pub const SYS_PERF_EVENT_OPEN: u32 = 241;
    pub const SYS_OPEN_BY_HANDLE_AT: u32 = 265;
    pub const SYS_SETNS: u32 = 268;
    pub const SYS_PROCESS_VM_READV: u32 = 270;
    pub const SYS_PROCESS_VM_WRITEV: u32 = 271;
    pub const SYS_KCMP: u32 = 272;
    pub const SYS_FINIT_MODULE: u32 = 273;
    pub const SYS_BPF: u32 = 280;
    pub const SYS_USERFAULTFD: u32 = 282;
    pub const SYS_KEXEC_FILE_LOAD: u32 = 294;
    pub const SYS_IO_URING_SETUP: u32 = 425;
    pub const SYS_IO_URING_ENTER: u32 = 426;
    pub const SYS_IO_URING_REGISTER: u32 = 427;
    pub const SYS_OPEN_TREE: u32 = 428;
    pub const SYS_MOVE_MOUNT: u32 = 429;
    pub const SYS_FSOPEN: u32 = 430;
    pub const SYS_FSCONFIG: u32 = 431;
    pub const SYS_FSMOUNT: u32 = 432;
    pub const SYS_FSPICK: u32 = 433;
    pub const SYS_PIDFD_OPEN: u32 = 434;
    pub const SYS_CLONE3: u32 = 435;
    pub const SYS_PIDFD_GETFD: u32 = 438;
    pub const SYS_MOUNT_SETATTR: u32 = 442;
    pub const SYS_QUOTACTL_FD: u32 = 443;

    pub const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    pub const SYS_LANDLOCK_ADD_RULE: c_long = 445;
    pub const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("locksh-shim only supports x86_64 and aarch64 Linux targets");

// ---------------------------------------------------------------------------
// Raw libc FFI bindings
// ---------------------------------------------------------------------------

extern "C" {
    pub fn syscall(num: c_long, ...) -> c_long;
    pub fn prctl(
        option: c_int,
        arg2: c_ulong,
        arg3: c_ulong,
        arg4: c_ulong,
        arg5: c_ulong,
    ) -> c_int;
    pub fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
}

/// Returns the current thread's `errno` via `std::io::Error::last_os_error`.
pub fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Opens a filesystem path with `O_PATH | O_CLOEXEC` and returns an RAII `OwnedFd`.
pub fn open_path(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path contains interior NUL byte: {}", path.display()),
        )
    })?;

    let fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` succeeded and returned a fresh, valid, owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
