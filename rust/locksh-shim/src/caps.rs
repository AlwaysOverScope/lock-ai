//! Linux privilege and capability hardening:
//! - `PR_SET_NO_NEW_PRIVS` (always applied before exec)
//! - Dropping ambient, bounding (best-effort), effective, permitted, and inheritable capabilities.

use std::ffi::c_ulong;
use std::io;

use crate::syscalls::{
    last_errno, nr, prctl, syscall, EINVAL, EPERM, PR_CAPBSET_DROP, PR_CAP_AMBIENT,
    PR_CAP_AMBIENT_CLEAR_ALL, PR_GET_NO_NEW_PRIVS, PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS,
};

/// `_LINUX_CAPABILITY_VERSION_3` (64-bit capability sets, 2x `CapUserData`).
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Probes whether the host kernel supports `PR_GET_NO_NEW_PRIVS` / `PR_SET_NO_NEW_PRIVS`
/// without mutating process state.
pub fn probe_no_new_privs() -> bool {
    let rc = unsafe { prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    rc >= 0
}

/// Sets `PR_SET_NO_NEW_PRIVS` so that `execve` cannot grant new privileges
/// (e.g. via setuid/setgid binaries or file capabilities). Required for
/// unprivileged Landlock and seccomp filter installation.
pub fn set_no_new_privs() -> io::Result<()> {
    let rc = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clears `PR_SET_DUMPABLE` (0 = SUID_DUMP_DISABLE) so sandboxed processes
/// cannot be dumped or inspected via `/proc/<pid>/mem`.
pub fn clear_dumpable() -> io::Result<()> {
    let rc = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Drops all Linux capabilities from the current process:
/// 1. Clears all ambient capabilities via `PR_CAP_AMBIENT_CLEAR_ALL`.
/// 2. Best-effort drops all bounding set capabilities via `PR_CAPBSET_DROP`
///    (succeeds if the caller holds `CAP_SETPCAP`; harmlessly stops on `EPERM`/`EINVAL`).
/// 3. Zeroes effective, permitted, and inheritable capability sets via `SYS_capset`.
pub fn drop_all_caps() -> io::Result<()> {
    // 1. Clear ambient capability set.
    let rc = unsafe { prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if rc != 0 {
        let err = last_errno();
        // Kernels before 4.3 return EINVAL for PR_CAP_AMBIENT; treat as already empty.
        if err != EINVAL {
            return Err(io::Error::from_raw_os_error(err));
        }
    }

    // 2. Best-effort drop bounding set while we may still hold CAP_SETPCAP.
    for cap in 0..64u64 {
        let rc = unsafe { prctl(PR_CAPBSET_DROP, cap as c_ulong, 0, 0, 0) };
        if rc != 0 {
            let err = last_errno();
            if err == EINVAL || err == EPERM {
                break;
            }
        }
    }

    // 3. Zero effective, permitted, and inheritable sets via SYS_capset (v3 = 2 structs).
    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0, // calling thread
    };
    let data = [
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        };
        2
    ];

    let rc = unsafe { syscall(nr::SYS_CAPSET, &mut header as *mut CapUserHeader, data.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_no_new_privs() {
        // Any modern Linux kernel (>= 3.5) supports PR_GET_NO_NEW_PRIVS.
        assert!(probe_no_new_privs());
    }

    #[test]
    fn test_cap_struct_sizes() {
        assert_eq!(std::mem::size_of::<CapUserHeader>(), 8);
        assert_eq!(std::mem::size_of::<CapUserData>(), 12);
    }
}
