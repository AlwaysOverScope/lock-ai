//! Linux Landlock LSM ruleset probing and filesystem restriction.
//!
//! Uses direct `SYS_landlock_create_ruleset`, `SYS_landlock_add_rule`, and
//! `SYS_landlock_restrict_self` syscalls with ABI-version-aware access masks.

use std::ffi::{c_int, c_uint};
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::ptr;

use crate::syscalls::{nr, open_path, syscall};

// ---------------------------------------------------------------------------
// Landlock ABI constants (<linux/landlock.h>)
// ---------------------------------------------------------------------------

const LANDLOCK_CREATE_RULESET_VERSION: c_uint = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: c_uint = 1;

// ABI v1 filesystem access rights
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

// ABI v2
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
// ABI v3
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
// ABI v4 network access rights
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
// ABI v5
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
// ABI v6 IPC scope restrictions
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// Returns the exact ABI-compatible size of `LandlockRulesetAttr` to pass to
/// `SYS_landlock_create_ruleset`: 8 bytes for ABI 1..=3, 16 bytes for ABI 4..=5,
/// and 24 bytes for ABI >= 6.
pub fn ruleset_attr_size_for_abi(abi: i32) -> usize {
    if abi >= 6 {
        24
    } else if abi >= 4 {
        16
    } else {
        8
    }
}

/// Builds a `LandlockRulesetAttr` populated according to kernel ABI and `deny_net`.
fn build_ruleset_attr(abi: i32, deny_net: bool) -> LandlockRulesetAttr {
    let handled_access_net = if abi >= 4 && deny_net {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };
    let scoped = if abi >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    };
    LandlockRulesetAttr {
        handled_access_fs: handled_access_for_abi(abi),
        handled_access_net,
        scoped,
    }
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Returns the full set of filesystem access flags supported by `abi`.
pub fn handled_access_for_abi(abi: i32) -> u64 {
    if abi <= 0 {
        return 0;
    }
    let mut flags = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;

    if abi >= 2 {
        flags |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        flags |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        flags |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    flags
}

/// Access flags that Landlock permits on a non-directory (regular file / device) fd.
/// Passing directory-only flags on a file fd causes `landlock_add_rule` to fail with `EINVAL`.
fn file_valid_access_mask(abi: i32) -> u64 {
    let mut mask =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

/// Read-only access flags (includes execute so binaries/shared libraries under `--ro` run).
fn ro_access_for_abi(abi: i32, is_dir: bool) -> u64 {
    let base = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR;
    if is_dir {
        base & handled_access_for_abi(abi)
    } else {
        base & file_valid_access_mask(abi)
    }
}

/// Read-write access flags.
fn rw_access_for_abi(abi: i32, is_dir: bool) -> u64 {
    let all = handled_access_for_abi(abi);
    if is_dir {
        all
    } else {
        all & file_valid_access_mask(abi)
    }
}

/// Probes the host kernel's highest supported Landlock ABI version.
/// Returns `0` if Landlock is disabled or unsupported by the running kernel.
pub fn probe_abi() -> i32 {
    let rc = unsafe {
        syscall(
            nr::SYS_LANDLOCK_CREATE_RULESET,
            ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        0
    } else {
        rc as i32
    }
}

fn add_path_rule(
    ruleset_fd: c_int,
    path: &Path,
    abi: i32,
    writable: bool,
    optional: bool,
) -> Result<(), String> {
    let fd = match open_path(path) {
        Ok(fd) => fd,
        Err(e) if optional && e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("landlock: cannot open '{}': {}", path.display(), e)),
    };

    // Use fstat on the already-opened O_PATH file descriptor (via File::metadata)
    // to eliminate any path-based TOCTOU race between metadata check and open.
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| format!("landlock: cannot fstat '{}': {}", path.display(), e))?;
    let is_dir = meta.is_dir();

    let allowed_access = if writable {
        rw_access_for_abi(abi, is_dir)
    } else {
        ro_access_for_abi(abi, is_dir)
    };

    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: file.as_raw_fd(),
    };

    let rc = unsafe {
        syscall(
            nr::SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if rc < 0 {
        return Err(format!(
            "landlock_add_rule failed for '{}': {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Applies a Landlock filesystem ruleset allowing only `ro_paths` (read/exec, strict),
/// `ro_optional_paths` (read/exec, skipping `ENOENT`), and `rw_paths` (read/write/exec).
///
/// Requires `PR_SET_NO_NEW_PRIVS` to already be set on the calling thread.
/// If the kernel does not support Landlock (`abi == 0`), logs a warning to
/// stderr and returns `Ok(())` unless `strict` is `true`.
pub fn apply(
    ro_paths: &[PathBuf],
    ro_optional_paths: &[PathBuf],
    rw_paths: &[PathBuf],
    strict: bool,
    deny_net: bool,
) -> Result<(), String> {
    let abi = probe_abi();
    if abi <= 0 {
        if strict {
            return Err(
                "Landlock LSM is unavailable on this kernel (--strict-landlock enabled)"
                    .to_string(),
            );
        }
        eprintln!(
            "locksh-shim: warning: Landlock LSM unavailable on this kernel; continuing without Landlock"
        );
        return Ok(());
    }

    let attr = build_ruleset_attr(abi, deny_net);
    let attr_size = ruleset_attr_size_for_abi(abi);
    debug_assert!(attr_size <= size_of::<LandlockRulesetAttr>());

    let raw_fd = unsafe {
        syscall(
            nr::SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `landlock_create_ruleset` returned a valid owned fd.
    let ruleset_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as c_int) };

    for path in ro_paths {
        add_path_rule(ruleset_fd.as_raw_fd(), path, abi, false, false)?;
    }
    for path in ro_optional_paths {
        add_path_rule(ruleset_fd.as_raw_fd(), path, abi, false, true)?;
    }
    for path in rw_paths {
        add_path_rule(ruleset_fd.as_raw_fd(), path, abi, true, false)?;
    }

    let rc = unsafe { syscall(nr::SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd.as_raw_fd(), 0u32) };
    if rc < 0 {
        return Err(format!(
            "landlock_restrict_self failed: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_struct_abi_sizes() {
        assert_eq!(size_of::<LandlockRulesetAttr>(), 24);
        assert_eq!(size_of::<LandlockPathBeneathAttr>(), 12);
        assert_eq!(ruleset_attr_size_for_abi(1), 8);
        assert_eq!(ruleset_attr_size_for_abi(3), 8);
        assert_eq!(ruleset_attr_size_for_abi(4), 16);
        assert_eq!(ruleset_attr_size_for_abi(5), 16);
        assert_eq!(ruleset_attr_size_for_abi(6), 24);
        assert_eq!(ruleset_attr_size_for_abi(7), 24);
    }

    #[test]
    fn test_ruleset_attr_net_and_scope_by_abi() {
        let a3 = build_ruleset_attr(3, true);
        assert_eq!(a3.handled_access_net, 0);
        assert_eq!(a3.scoped, 0);

        let a4_net = build_ruleset_attr(4, true);
        assert_eq!(a4_net.handled_access_net, 0x3);
        assert_eq!(a4_net.scoped, 0);

        let a4_nonet = build_ruleset_attr(4, false);
        assert_eq!(a4_nonet.handled_access_net, 0);
        assert_eq!(a4_nonet.scoped, 0);

        let a6 = build_ruleset_attr(6, true);
        assert_eq!(a6.handled_access_net, 0x3);
        assert_eq!(
            a6.scoped,
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        );
    }

    #[test]
    fn test_access_masks_by_abi() {
        assert_eq!(handled_access_for_abi(0), 0);
        assert_eq!(handled_access_for_abi(1), (1u64 << 13) - 1);
        assert_eq!(handled_access_for_abi(2), (1u64 << 14) - 1);
        assert_eq!(handled_access_for_abi(3), (1u64 << 15) - 1);
        assert_eq!(handled_access_for_abi(4), (1u64 << 15) - 1);
        assert_eq!(handled_access_for_abi(5), (1u64 << 16) - 1);

        // Files must never receive READ_DIR or MAKE_REG flags.
        let file_ro = ro_access_for_abi(3, false);
        assert_eq!(file_ro & LANDLOCK_ACCESS_FS_READ_DIR, 0);
        assert_ne!(file_ro & LANDLOCK_ACCESS_FS_READ_FILE, 0);
        assert_ne!(file_ro & LANDLOCK_ACCESS_FS_EXECUTE, 0);

        let file_rw = rw_access_for_abi(3, false);
        assert_eq!(file_rw & LANDLOCK_ACCESS_FS_MAKE_REG, 0);
        assert_ne!(file_rw & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(file_rw & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
    }

    #[test]
    fn test_probe_abi_non_negative() {
        let abi = probe_abi();
        assert!(abi >= 0);
    }
}
