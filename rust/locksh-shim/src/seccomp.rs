//! Classic BPF (cBPF) seccomp filter builder and installer.
//!
//! Enforces:
//! - Strict `AUDIT_ARCH` check (`SECCOMP_RET_KILL_PROCESS` on foreign/compat ABI)
//! - Rejection of x86_64 x32 ABI syscalls (`nr & 0x4000_0000 != 0` -> `SECCOMP_RET_KILL_PROCESS`)
//! - `EPERM` on high-risk host-tamper / container-escape syscalls (including io_uring,
//!   namespace/mount APIs, ptrace, bpf, kexec, modules, keyrings, etc.)
//! - Optional `--deny-net` strict allowlist on `socket()` and `socketpair()`: permits ONLY
//!   `AF_UNIX` (1) by default (plus `AF_VSOCK` (40) only when `--allow-vsock` is explicitly set
//!   for MicroVM guest->host IPC); rejects ALL other address families (`AF_INET`, `AF_INET6`,
//!   `AF_NETLINK`, `AF_PACKET`, `AF_BLUETOOTH`, ...) with `EPERM`.

use std::ffi::c_ulong;
use std::io;

use crate::syscalls::{
    nr, prctl, AF_UNIX, AF_VSOCK, EPERM, PR_GET_SECCOMP, PR_SET_SECCOMP,
};

// ---------------------------------------------------------------------------
// seccomp & cBPF constants (<linux/seccomp.h>, <linux/filter.h>)
// ---------------------------------------------------------------------------

const SECCOMP_MODE_FILTER: c_ulong = 2;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_EPERM: u32 = SECCOMP_RET_ERRNO | (EPERM as u32);
pub const SECCOMP_RET_ENOSYS: u32 = SECCOMP_RET_ERRNO | 38; // Linux ENOSYS on x86_64 & aarch64

// BPF instruction opcodes
const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;

const BPF_LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
const BPF_JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
const BPF_JMP_JSET_K: u16 = BPF_JMP | BPF_JSET | BPF_K;
const BPF_RET_K: u16 = BPF_RET | BPF_K;

// Byte offsets inside `struct seccomp_data` (little-endian x86_64 & aarch64)
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LOW: u32 = 16;
const OFFSET_ARG1_LOW: u32 = 24;

/// Bitmask of all Linux namespace-creation flags passed to `clone(2)`:
/// `CLONE_NEWTIME | CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`.
pub const CLONE_NEW_MASK: u32 = 0x7E02_0080;

/// Dangerous terminal injection ioctl requests (`TIOCSTI` and `TIOCLINUX`).
pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541C;

/// High-risk container-escape / kernel-tamper syscalls denied with `EPERM`.
pub const BLOCKED_SYSCALLS: &[u32] = &[
    nr::SYS_PTRACE,
    nr::SYS_KEXEC_LOAD,
    nr::SYS_KEXEC_FILE_LOAD,
    nr::SYS_INIT_MODULE,
    nr::SYS_FINIT_MODULE,
    nr::SYS_DELETE_MODULE,
    nr::SYS_BPF,
    nr::SYS_MOUNT,
    nr::SYS_UMOUNT2,
    nr::SYS_PIVOT_ROOT,
    nr::SYS_REBOOT,
    nr::SYS_SWAPON,
    nr::SYS_SWAPOFF,
    nr::SYS_USERFAULTFD,
    nr::SYS_PERF_EVENT_OPEN,
    nr::SYS_KEYCTL,
    nr::SYS_ADD_KEY,
    nr::SYS_REQUEST_KEY,
    // io_uring (bypasses syscall-level auditing/seccomp on submitted ops)
    nr::SYS_IO_URING_SETUP,
    nr::SYS_IO_URING_ENTER,
    nr::SYS_IO_URING_REGISTER,
    // Namespace / userns escape primitives (clone3 returns ENOSYS separately so glibc pthread_create falls back to clone)
    nr::SYS_UNSHARE,
    nr::SYS_SETNS,
    // File handle, cross-process memory/fd theft, chroot, personality, kernel info/admin
    nr::SYS_OPEN_BY_HANDLE_AT,
    nr::SYS_PROCESS_VM_READV,
    nr::SYS_PROCESS_VM_WRITEV,
    nr::SYS_PIDFD_OPEN,
    nr::SYS_PIDFD_GETFD,
    nr::SYS_CHROOT,
    nr::SYS_PERSONALITY,
    nr::SYS_KCMP,
    nr::SYS_ACCT,
    nr::SYS_SYSLOG,
    nr::SYS_QUOTACTL,
    nr::SYS_QUOTACTL_FD,
    #[cfg(target_arch = "x86_64")]
    nr::SYS_MODIFY_LDT,
    // New Linux mount API
    nr::SYS_FSOPEN,
    nr::SYS_FSCONFIG,
    nr::SYS_FSMOUNT,
    nr::SYS_FSPICK,
    nr::SYS_MOVE_MOUNT,
    nr::SYS_OPEN_TREE,
    nr::SYS_MOUNT_SETATTR,
];

/// C ABI `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// C ABI `struct sock_fprog`.
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

impl SockFilter {
    const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

/// Probes whether the host kernel has seccomp enabled without installing a filter.
pub fn probe_seccomp() -> bool {
    let rc = unsafe { prctl(PR_GET_SECCOMP, 0, 0, 0, 0) };
    rc >= 0
}

/// Builds the cBPF seccomp program for the requested policy.
pub fn build_filter(block_dangerous: bool, deny_net: bool, allow_vsock: bool) -> Vec<SockFilter> {
    let mut prog = Vec::with_capacity(80);

    // 0: Load seccomp_data.arch
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, OFFSET_ARCH));
    // 1: Verify native 64-bit architecture; kill process on mismatch (blocks compat ABI bypass)
    prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::AUDIT_ARCH, 1, 0));
    // 2: Foreign architecture -> KILL_PROCESS
    prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    // 3: Load seccomp_data.nr
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, OFFSET_NR));

    // Reject x86_64 x32 ABI syscalls (bit 30 / __X32_SYSCALL_BIT = 0x4000_0000).
    // x32 shares AUDIT_ARCH_X86_64, so without this check a process could invoke
    // blocked syscalls via `0x4000_0000 | nr`.
    #[cfg(target_arch = "x86_64")]
    {
        // If (nr & 0x4000_0000) != 0 -> fall through to KILL_PROCESS (jt=0); else skip 1 (jf=1).
        prog.push(SockFilter::jump(BPF_JMP_JSET_K, nr::X32_SYSCALL_BIT, 0, 1));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    }

    // Optional --deny-net: strict allowlist on BOTH `socket()` and `socketpair()`.
    // By default ONLY AF_UNIX (1) is allowed; AF_VSOCK (40) is permitted only when
    // `--allow-vsock` is explicitly passed (used inside MicroVMs for guest->host IPC).
    if deny_net {
        if allow_vsock {
            // If nr == SYS_SOCKET: jump +1 to LD arg0; else fall through to check SYS_SOCKETPAIR.
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_SOCKET, 1, 0));
            // If nr == SYS_SOCKETPAIR: fall through to LD arg0 (jt=0); else skip the 5-insn block (jf=5).
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_SOCKETPAIR, 0, 5));
            // Load args[0] low 32 bits (`int domain` on little-endian x86_64/aarch64)
            prog.push(SockFilter::stmt(BPF_LD_W_ABS, OFFSET_ARG0_LOW));
            // If domain == AF_UNIX -> jump +2 to RET ALLOW
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_UNIX, 2, 0));
            // If domain == AF_VSOCK -> jump +1 to RET ALLOW
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_VSOCK, 1, 0));
            // All other socket families -> EPERM
            prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_EPERM));
            // AF_UNIX / AF_VSOCK -> ALLOW
            prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        } else {
            // If nr == SYS_SOCKET: jump +1 to LD arg0; else fall through to check SYS_SOCKETPAIR.
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_SOCKET, 1, 0));
            // If nr == SYS_SOCKETPAIR: fall through to LD arg0 (jt=0); else skip the 4-insn block (jf=4).
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_SOCKETPAIR, 0, 4));
            // Load args[0] low 32 bits (`int domain` on little-endian x86_64/aarch64)
            prog.push(SockFilter::stmt(BPF_LD_W_ABS, OFFSET_ARG0_LOW));
            // If domain == AF_UNIX -> jump +1 to RET ALLOW
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_UNIX, 1, 0));
            // All other socket families (including AF_VSOCK) -> EPERM
            prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_EPERM));
            // AF_UNIX -> ALLOW
            prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        }
    }

    // Optional --seccomp: return ENOSYS for clone3 (standard container seccomp rule so
    // glibc >= 2.34 pthread_create falls back cleanly to clone()), block namespace-creating
    // clone() flags, block terminal injection ioctls (TIOCSTI/TIOCLINUX), and return EPERM
    // for high-risk syscalls.
    if block_dangerous {
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_CLONE3, 0, 1));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ENOSYS));

        // Block clone(2) when any namespace-creation flag in CLONE_NEW_MASK is set.
        // Normal fork()/pthread_create() calls without CLONE_NEW* bits are allowed.
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_CLONE, 0, 4));
        prog.push(SockFilter::stmt(BPF_LD_W_ABS, OFFSET_ARG0_LOW));
        prog.push(SockFilter::jump(BPF_JMP_JSET_K, CLONE_NEW_MASK, 1, 0));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        // Block terminal input-injection ioctls (TIOCSTI / TIOCLINUX).
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr::SYS_IOCTL, 0, 5));
        prog.push(SockFilter::stmt(BPF_LD_W_ABS, OFFSET_ARG1_LOW));
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, TIOCSTI, 2, 0));
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, TIOCLINUX, 1, 0));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        let count = BLOCKED_SYSCALLS.len();
        debug_assert!(count < 250, "cBPF u8 jump offset limit");
        for (idx, &sysno) in BLOCKED_SYSCALLS.iter().enumerate() {
            // Remaining checks after this one, plus skipping the final RET_ALLOW instruction.
            let jump_to_deny = ((count - 1 - idx) + 1) as u8;
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, sysno, jump_to_deny, 0));
        }
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_EPERM));
    } else {
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    }

    prog
}

/// Installs the seccomp-bpf filter on the calling thread via `prctl(PR_SET_SECCOMP, ...)`.
///
/// Requires `PR_SET_NO_NEW_PRIVS` to already be set on the calling thread.
pub fn install(block_dangerous: bool, deny_net: bool, allow_vsock: bool) -> io::Result<()> {
    if !block_dangerous && !deny_net {
        return Ok(());
    }

    let filter = build_filter(block_dangerous, deny_net, allow_vsock);
    let len = u16::try_from(filter.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seccomp filter too large"))?;

    let fprog = SockFprog {
        len,
        filter: filter.as_ptr(),
    };

    let rc = unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&fprog as *const SockFprog) as c_ulong,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::{AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_UNIX, AF_VSOCK};

    /// Minimal cBPF interpreter matching the subset of instructions emitted by `build_filter`.
    fn eval_bpf_args(prog: &[SockFilter], arch: u32, sysno: u32, arg0: u64, arg1: u64) -> u32 {
        let mut pc: usize = 0;
        let mut acc: u32 = 0;

        loop {
            let insn = prog[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        OFFSET_NR => sysno,
                        OFFSET_ARCH => arch,
                        OFFSET_ARG0_LOW => (arg0 & 0xffff_ffff) as u32,
                        OFFSET_ARG1_LOW => (arg1 & 0xffff_ffff) as u32,
                        other => panic!("unexpected seccomp_data offset {}", other),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let delta = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                    pc += 1 + delta;
                }
                BPF_JMP_JSET_K => {
                    let delta = if (acc & insn.k) != 0 {
                        insn.jt
                    } else {
                        insn.jf
                    } as usize;
                    pc += 1 + delta;
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected BPF opcode 0x{:x}", other),
            }
        }
    }

    fn eval_bpf(prog: &[SockFilter], arch: u32, sysno: u32, arg0: u64) -> u32 {
        eval_bpf_args(prog, arch, sysno, arg0, 0)
    }

    #[test]
    fn test_struct_sizes() {
        assert_eq!(std::mem::size_of::<SockFilter>(), 8);
    }

    #[test]
    fn test_probe_seccomp() {
        assert!(probe_seccomp());
    }

    #[test]
    fn test_filter_blocks_foreign_arch() {
        let prog = build_filter(true, true, false);
        let audit_arch_i386: u32 = 0x4000_0003;
        assert_eq!(
            eval_bpf(&prog, audit_arch_i386, 1, 0),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_filter_kills_x32_abi_syscalls() {
        for &(block_dangerous, deny_net, allow_vsock) in &[
            (true, true, false),
            (true, true, true),
            (true, false, false),
            (false, true, false),
        ] {
            let prog = build_filter(block_dangerous, deny_net, allow_vsock);
            assert_eq!(
                eval_bpf(
                    &prog,
                    nr::AUDIT_ARCH,
                    nr::X32_SYSCALL_BIT | nr::SYS_SOCKET,
                    AF_INET as u64
                ),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_bpf(&prog, nr::AUDIT_ARCH, nr::X32_SYSCALL_BIT | 1, 0),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }

    #[test]
    fn test_filter_blocks_all_dangerous_syscalls() {
        for &deny_net in &[false, true] {
            let prog = build_filter(true, deny_net, false);
            let expected_blocked = if cfg!(target_arch = "x86_64") { 43 } else { 42 };
            assert_eq!(BLOCKED_SYSCALLS.len(), expected_blocked);
            assert_eq!(
                eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_CLONE3, 0),
                SECCOMP_RET_ENOSYS,
                "expected ENOSYS for clone3 so glibc pthread_create falls back to clone"
            );
            for &sysno in BLOCKED_SYSCALLS {
                assert_eq!(
                    eval_bpf(&prog, nr::AUDIT_ARCH, sysno, 0),
                    SECCOMP_RET_EPERM,
                    "expected EPERM for syscall {} (deny_net={})",
                    sysno,
                    deny_net
                );
            }
            // pidfd_open and pidfd_getfd explicitly blocked
            assert_eq!(
                eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_PIDFD_OPEN, 0),
                SECCOMP_RET_EPERM
            );
            assert_eq!(
                eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_PIDFD_GETFD, 0),
                SECCOMP_RET_EPERM
            );
            // Normal syscall (e.g., write = 1 on x86_64, 64 on aarch64) is allowed.
            assert_eq!(eval_bpf(&prog, nr::AUDIT_ARCH, 1, 0), SECCOMP_RET_ALLOW);
        }
    }

    #[test]
    fn test_filter_blocks_clone_namespaces_and_allows_threads() {
        let prog = build_filter(true, true, false);
        // Every individual CLONE_NEW* bit must return EPERM.
        for &flag in &[
            0x0000_0080u64, // CLONE_NEWTIME
            0x0002_0000u64, // CLONE_NEWNS
            0x0200_0000u64, // CLONE_NEWCGROUP
            0x0400_0000u64, // CLONE_NEWUTS
            0x0800_0000u64, // CLONE_NEWIPC
            0x1000_0000u64, // CLONE_NEWUSER
            0x2000_0000u64, // CLONE_NEWPID
            0x4000_0000u64, // CLONE_NEWNET
        ] {
            assert_eq!(
                eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_CLONE, flag | 17),
                SECCOMP_RET_EPERM,
                "expected EPERM for clone(0x{:x})",
                flag
            );
        }
        // Standard fork (SIGCHLD = 17) and pthread_create flags (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD) allowed.
        assert_eq!(
            eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_CLONE, 17),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_CLONE, 0x003D_0F00),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn test_filter_blocks_terminal_injection_ioctls() {
        let prog = build_filter(true, true, false);
        assert_eq!(
            eval_bpf_args(&prog, nr::AUDIT_ARCH, nr::SYS_IOCTL, 0, TIOCSTI as u64),
            SECCOMP_RET_EPERM
        );
        assert_eq!(
            eval_bpf_args(&prog, nr::AUDIT_ARCH, nr::SYS_IOCTL, 0, TIOCLINUX as u64),
            SECCOMP_RET_EPERM
        );
        // Normal TTY ioctl (TIOCGWINSZ = 0x5413) remains allowed.
        assert_eq!(
            eval_bpf_args(&prog, nr::AUDIT_ARCH, nr::SYS_IOCTL, 0, 0x5413),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn test_filter_deny_net_strict_allowlist_and_vsock_opt_in() {
        for &block_dangerous in &[false, true] {
            // Default deny_net (allow_vsock=false): ONLY AF_UNIX allowed; AF_VSOCK is blocked!
            let prog_default = build_filter(block_dangerous, true, false);
            for &sock_sysno in &[nr::SYS_SOCKET, nr::SYS_SOCKETPAIR] {
                for &blocked_family in &[AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_VSOCK, 31, 99]
                {
                    assert_eq!(
                        eval_bpf(&prog_default, nr::AUDIT_ARCH, sock_sysno, blocked_family as u64),
                        SECCOMP_RET_EPERM,
                        "expected EPERM for sysno={} family={} (allow_vsock=false)",
                        sock_sysno,
                        blocked_family
                    );
                }

                // Upper-32-bit smuggling attempt also blocked
                assert_eq!(
                    eval_bpf(
                        &prog_default,
                        nr::AUDIT_ARCH,
                        sock_sysno,
                        0xDEAD_BEEF_0000_0000 | (AF_INET as u64)
                    ),
                    SECCOMP_RET_EPERM
                );

                // AF_UNIX remains allowed for host-broker IPC
                assert_eq!(
                    eval_bpf(&prog_default, nr::AUDIT_ARCH, sock_sysno, AF_UNIX as u64),
                    SECCOMP_RET_ALLOW
                );
            }

            // Explicit allow_vsock=true (MicroVM mode): AF_UNIX and AF_VSOCK allowed; all else EPERM.
            let prog_vsock = build_filter(block_dangerous, true, true);
            for &sock_sysno in &[nr::SYS_SOCKET, nr::SYS_SOCKETPAIR] {
                for &blocked_family in &[AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, 31, 99] {
                    assert_eq!(
                        eval_bpf(&prog_vsock, nr::AUDIT_ARCH, sock_sysno, blocked_family as u64),
                        SECCOMP_RET_EPERM
                    );
                }
                assert_eq!(
                    eval_bpf(&prog_vsock, nr::AUDIT_ARCH, sock_sysno, AF_UNIX as u64),
                    SECCOMP_RET_ALLOW
                );
                assert_eq!(
                    eval_bpf(&prog_vsock, nr::AUDIT_ARCH, sock_sysno, AF_VSOCK as u64),
                    SECCOMP_RET_ALLOW
                );
            }
        }
    }

    #[test]
    fn test_filter_without_deny_net_allows_inet() {
        let prog = build_filter(true, false, false);
        assert_eq!(
            eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_SOCKET, AF_INET as u64),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_SOCKET, AF_INET6 as u64),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&prog, nr::AUDIT_ARCH, nr::SYS_SOCKETPAIR, AF_INET as u64),
            SECCOMP_RET_ALLOW
        );
    }
}
