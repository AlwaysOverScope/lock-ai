//! Linux resource limits (`getrlimit`/`setrlimit`) enforced immediately before
//! seccomp and `execve` to defend against disk-fill bombs, fork bombs, FD
//! exhaustion, and runaway CPU/memory usage.

#![allow(dead_code)]

use std::ffi::c_int;
use std::io;

// Linux asm-generic RLIMIT_* resource constants (identical on x86_64 and aarch64).
/// Maximum CPU time in seconds.
pub const RLIMIT_CPU: c_int = 0;
/// Maximum size in bytes of any single file created/extended by the process.
pub const RLIMIT_FSIZE: c_int = 1;
/// Maximum size in bytes of the process data/heap segment (safe for Go/Node/Python runtimes).
pub const RLIMIT_DATA: c_int = 2;
/// Maximum size in bytes of a core dump file (always set to 0 to prevent secret/token leaks).
pub const RLIMIT_CORE: c_int = 4;
/// Maximum number of processes/threads for the real user ID.
pub const RLIMIT_NPROC: c_int = 6;
/// Maximum number of open file descriptors.
pub const RLIMIT_NOFILE: c_int = 7;
/// Maximum virtual address space in bytes (use only when explicitly requested).
pub const RLIMIT_AS: c_int = 9;

/// `RLIM_INFINITY` on 64-bit Linux (`x86_64` and `aarch64`).
pub const RLIM_INFINITY: u64 = u64::MAX;

/// Matches `struct rlimit` on 64-bit Linux (`rlim_t` = `unsigned long` = `u64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

extern "C" {
    fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;
    fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
}

/// Optional per-process resource limits to apply before `seccomp::install` and `execve`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_fsize_bytes: Option<u64>,
    pub max_data_bytes: Option<u64>,
    pub max_procs: Option<u64>,
    pub max_cpu_sec: Option<u64>,
    pub max_nofile: Option<u64>,
    pub max_as_bytes: Option<u64>,
}

impl ResourceLimits {
    /// Returns `true` if no resource limits are configured.
    pub fn is_empty(&self) -> bool {
        self.max_fsize_bytes.is_none()
            && self.max_data_bytes.is_none()
            && self.max_procs.is_none()
            && self.max_cpu_sec.is_none()
            && self.max_nofile.is_none()
            && self.max_as_bytes.is_none()
    }

    /// Applies all configured resource limits, clamping each against the current
    /// kernel hard limit so unprivileged callers never hit `EPERM`.
    pub fn apply(&self) -> Result<(), String> {
        let entries: [(c_int, &str, Option<u64>); 6] = [
            (RLIMIT_FSIZE, "RLIMIT_FSIZE", self.max_fsize_bytes),
            (RLIMIT_DATA, "RLIMIT_DATA", self.max_data_bytes),
            (RLIMIT_NPROC, "RLIMIT_NPROC", self.max_procs),
            (RLIMIT_CPU, "RLIMIT_CPU", self.max_cpu_sec),
            (RLIMIT_NOFILE, "RLIMIT_NOFILE", self.max_nofile),
            (RLIMIT_AS, "RLIMIT_AS", self.max_as_bytes),
        ];

        for (resource, name, maybe_val) in entries {
            if let Some(requested) = maybe_val {
                apply_limit(resource, requested)
                    .map_err(|e| format!("failed to set {} ({}): {}", name, requested, e))?;
            }
        }
        Ok(())
    }
}

/// Queries the current soft and hard limits for `resource` via `getrlimit(2)`.
pub fn get_limit(resource: c_int) -> io::Result<Rlimit> {
    let mut current = Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { getrlimit(resource, &mut current as *mut Rlimit) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(current)
}

/// Clamps `requested` against `current.rlim_max` so both soft and hard limits
/// never exceed the current hard limit (preventing `EPERM` for unprivileged
/// callers while preventing sandboxed children from raising the soft limit).
pub fn clamp_limit(requested: u64, current: Rlimit) -> Rlimit {
    let capped = requested.min(current.rlim_max);
    Rlimit {
        rlim_cur: capped,
        rlim_max: capped,
    }
}

/// Clamps `requested` against the current hard limit and applies it via `setrlimit(2)`.
pub fn apply_limit(resource: c_int, requested: u64) -> io::Result<Rlimit> {
    let current = get_limit(resource)?;
    let target = clamp_limit(requested, current);
    let rc = unsafe { setrlimit(resource, &target as *const Rlimit) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(target)
}

/// Unconditionally disables core dumps (`RLIMIT_CORE = {0, 0}`) so crashed
/// sandboxed processes can never leak session tokens or process memory to disk.
pub fn disable_core_dumps() -> io::Result<Rlimit> {
    apply_limit(RLIMIT_CORE, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rlimit_struct_size() {
        assert_eq!(std::mem::size_of::<Rlimit>(), 16);
    }

    #[test]
    fn test_clamp_limit_respects_current_hard() {
        let cur = Rlimit {
            rlim_cur: 1024,
            rlim_max: 4096,
        };
        assert_eq!(
            clamp_limit(64, cur),
            Rlimit {
                rlim_cur: 64,
                rlim_max: 64,
            }
        );
        // Raising above current hard limit clamps down to current hard limit.
        assert_eq!(
            clamp_limit(999_999, cur),
            Rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            }
        );
        // Raising above current soft but below current hard is allowed.
        assert_eq!(
            clamp_limit(2048, cur),
            Rlimit {
                rlim_cur: 2048,
                rlim_max: 2048,
            }
        );
        // Unlimited hard limit accepts any finite requested value.
        let unlimited = Rlimit {
            rlim_cur: RLIM_INFINITY,
            rlim_max: RLIM_INFINITY,
        };
        assert_eq!(
            clamp_limit(1024 * 1024, unlimited),
            Rlimit {
                rlim_cur: 1024 * 1024,
                rlim_max: 1024 * 1024,
            }
        );
    }

    #[test]
    fn test_get_limit_nofile_succeeds() {
        let lim = get_limit(RLIMIT_NOFILE).expect("getrlimit(RLIMIT_NOFILE) failed");
        assert!(lim.rlim_cur <= lim.rlim_max);
        assert!(lim.rlim_max > 0);
    }

    #[test]
    fn test_resource_limits_empty_apply_is_noop() {
        let empty = ResourceLimits::default();
        assert!(empty.is_empty());
        assert!(empty.apply().is_ok());
    }

    #[test]
    fn test_disable_core_dumps_zeroes_rlimit_core() {
        let applied = disable_core_dumps().expect("disable_core_dumps failed");
        assert_eq!(applied.rlim_cur, 0);
        assert_eq!(applied.rlim_max, 0);
        let cur = get_limit(RLIMIT_CORE).expect("get_limit(RLIMIT_CORE) failed");
        assert_eq!(cur.rlim_cur, 0);
        assert_eq!(cur.rlim_max, 0);
    }
}
