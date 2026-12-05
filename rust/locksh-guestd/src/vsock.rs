//! Native Linux `AF_VSOCK` (`40`) `SOCK_STREAM` listener and unified `--listen-unix` fallback.

use std::ffi::{c_int, c_void};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::ptr;

/// Linux address family for virtio-vsock (`AF_VSOCK`).
pub const AF_VSOCK: c_int = 40;
/// Stream socket type (`SOCK_STREAM`).
pub const SOCK_STREAM: c_int = 1;
/// Set close-on-exec atomically on created/accepted sockets (`SOCK_CLOEXEC`).
pub const SOCK_CLOEXEC: c_int = 0o2000000;
/// Wildcard CID accepting connections from any context (`VMADDR_CID_ANY`).
pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
/// Host hypervisor CID (`VMADDR_CID_HOST`). Only connections from CID 2 are trusted.
pub const VMADDR_CID_HOST: u32 = 2;
/// Default guest exec port matching `pkg/runtime/firecracker.go`'s `DefaultFirecrackerGuestExecPort`.
pub const DEFAULT_GUEST_EXEC_PORT: u32 = 7702;

const SOL_SOCKET: c_int = 1;
const SO_REUSEADDR: c_int = 2;
const SHUT_RD: c_int = 0;
const SHUT_WR: c_int = 1;
const SHUT_RDWR: c_int = 2;
const EINTR: i32 = 4;

/// Kernel `struct sockaddr_vm` layout (`<linux/vm_sockets.h>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockaddrVm {
    pub svm_family: u16,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
    pub svm_zero: [u8; 3],
}

impl SockaddrVm {
    pub const fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        }
    }
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(sockfd: c_int, backlog: c_int) -> c_int;
    fn accept4(sockfd: c_int, addr: *mut c_void, addrlen: *mut u32, flags: c_int) -> c_int;
    fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn shutdown(sockfd: c_int, how: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
}

/// Returns `true` only when the peer CID matches the trusted host hypervisor (`VMADDR_CID_HOST`).
pub const fn is_allowed_vsock_peer_cid(cid: u32) -> bool {
    cid == VMADDR_CID_HOST
}

/// Probes whether the kernel has `AF_VSOCK` support enabled.
pub fn probe_vsock() -> bool {
    let fd = unsafe { socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd >= 0 {
        unsafe {
            close(fd);
        }
        true
    } else {
        false
    }
}

/// Native Linux `AF_VSOCK` stream listener.
pub struct VsockListener {
    fd: OwnedFd,
}

impl VsockListener {
    /// Binds an `AF_VSOCK` `SOCK_STREAM` socket on `VMADDR_CID_ANY` and the given `port`.
    pub fn bind(port: u32) -> io::Result<Self> {
        let raw_fd = unsafe { socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `socket` returned a fresh valid fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let one: c_int = 1;
        let _ = unsafe {
            setsockopt(
                fd.as_raw_fd(),
                SOL_SOCKET,
                SO_REUSEADDR,
                (&one as *const c_int).cast::<c_void>(),
                std::mem::size_of::<c_int>() as u32,
            )
        };

        let addr = SockaddrVm::new(VMADDR_CID_ANY, port);
        let rc = unsafe {
            bind(
                fd.as_raw_fd(),
                (&addr as *const SockaddrVm).cast::<c_void>(),
                std::mem::size_of::<SockaddrVm>() as u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let rc = unsafe { listen(fd.as_raw_fd(), 128) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { fd })
    }

    /// Accepts an incoming `AF_VSOCK` connection with `SOCK_CLOEXEC` set.
    pub fn accept(&self) -> io::Result<VsockStream> {
        loop {
            let mut peer = SockaddrVm::new(0, 0);
            let mut peer_len = std::mem::size_of::<SockaddrVm>() as u32;
            let raw_fd = unsafe {
                accept4(
                    self.fd.as_raw_fd(),
                    (&mut peer as *mut SockaddrVm).cast::<c_void>(),
                    &mut peer_len as *mut u32,
                    SOCK_CLOEXEC,
                )
            };
            if raw_fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            // SAFETY: `accept4` returned a fresh valid fd.
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            if (peer_len as usize) < std::mem::size_of::<SockaddrVm>()
                || !is_allowed_vsock_peer_cid(peer.svm_cid)
            {
                eprintln!(
                    "locksh-guestd: rejecting AF_VSOCK connection from untrusted peer CID {} (expected host CID {})",
                    peer.svm_cid, VMADDR_CID_HOST
                );
                drop(fd);
                continue;
            }
            return Ok(VsockStream { fd });
        }
    }
}

impl AsRawFd for VsockListener {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Connected `AF_VSOCK` stream socket.
pub struct VsockStream {
    fd: OwnedFd,
}

impl VsockStream {
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            fd: self.fd.try_clone()?,
        })
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let flag = match how {
            Shutdown::Read => SHUT_RD,
            Shutdown::Write => SHUT_WR,
            Shutdown::Both => SHUT_RDWR,
        };
        let rc = unsafe { shutdown(self.fd.as_raw_fd(), flag) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl AsRawFd for VsockStream {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                write(
                    self.fd.as_raw_fd(),
                    buf.as_ptr().cast::<c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Unified listener supporting either native Linux `AF_VSOCK` or a Unix domain socket (`--listen-unix`).
pub enum GuestListener {
    Vsock(VsockListener),
    Unix {
        listener: UnixListener,
        path: PathBuf,
    },
}

impl GuestListener {
    pub fn bind_vsock(port: u32) -> io::Result<Self> {
        Ok(Self::Vsock(VsockListener::bind(port)?))
    }

    pub fn bind_unix(path: &Path) -> io::Result<Self> {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let listener = UnixListener::bind(path)?;
        Ok(Self::Unix {
            listener,
            path: path.to_path_buf(),
        })
    }

    pub fn accept(&self) -> io::Result<GuestStream> {
        match self {
            GuestListener::Vsock(l) => Ok(GuestStream::Vsock(l.accept()?)),
            GuestListener::Unix { listener, .. } => loop {
                match listener.accept() {
                    Ok((stream, _)) => return Ok(GuestStream::Unix(stream)),
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            },
        }
    }
}

impl Drop for GuestListener {
    fn drop(&mut self) {
        if let GuestListener::Unix { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl AsRawFd for GuestListener {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            GuestListener::Vsock(l) => l.as_raw_fd(),
            GuestListener::Unix { listener, .. } => listener.as_raw_fd(),
        }
    }
}

/// Unified connected host stream over `AF_VSOCK` or `AF_UNIX`.
pub enum GuestStream {
    Vsock(VsockStream),
    Unix(UnixStream),
}

impl GuestStream {
    pub fn try_clone(&self) -> io::Result<Self> {
        match self {
            GuestStream::Vsock(s) => Ok(GuestStream::Vsock(s.try_clone()?)),
            GuestStream::Unix(s) => Ok(GuestStream::Unix(s.try_clone()?)),
        }
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            GuestStream::Vsock(s) => s.shutdown(how),
            GuestStream::Unix(s) => s.shutdown(how),
        }
    }
}

impl AsRawFd for GuestStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            GuestStream::Vsock(s) => s.as_raw_fd(),
            GuestStream::Unix(s) => s.as_raw_fd(),
        }
    }
}

impl Read for GuestStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            GuestStream::Vsock(s) => s.read(buf),
            GuestStream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for GuestStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            GuestStream::Vsock(s) => s.write(buf),
            GuestStream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            GuestStream::Vsock(s) => s.flush(),
            GuestStream::Unix(s) => s.flush(),
        }
    }
}

/// Polls `fd` and an optional `wakeup_fd` until either becomes readable or interrupted.
/// Returns `Ok(true)` if `fd` is ready (or hung up), `Ok(false)` if `wakeup_fd` fired.
pub fn poll_readable_or_wakeup(fd: RawFd, wakeup_fd: Option<RawFd>) -> io::Result<bool> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }

    const POLLIN: i16 = 0x0001;
    const POLLERR: i16 = 0x0008;
    const POLLHUP: i16 = 0x0010;
    const POLLNVAL: i16 = 0x0020;

    extern "C" {
        fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
    }

    let mut fds = [
        PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        },
        PollFd {
            fd: wakeup_fd.unwrap_or(-1),
            events: POLLIN,
            revents: 0,
        },
    ];
    let nfds = if wakeup_fd.is_some() { 2 } else { 1 };

    loop {
        let rc = unsafe { poll(fds.as_mut_ptr(), nfds, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                return Ok(false);
            }
            return Err(err);
        }
        if nfds == 2 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
            return Ok(false);
        }
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
            return Ok(true);
        }
        // Defensive fallback if nothing matched (should not happen with timeout = -1).
        let _ = ptr::null::<u8>();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sockaddr_vm_layout() {
        assert_eq!(std::mem::size_of::<SockaddrVm>(), 16);
        let addr = SockaddrVm::new(VMADDR_CID_ANY, DEFAULT_GUEST_EXEC_PORT);
        assert_eq!(addr.svm_family, 40);
        assert_eq!(addr.svm_cid, 0xFFFF_FFFF);
        assert_eq!(addr.svm_port, 7702);
    }

    #[test]
    fn test_probe_vsock_does_not_panic() {
        let _ = probe_vsock();
    }

    #[test]
    fn test_vsock_peer_cid_host_only() {
        assert_eq!(VMADDR_CID_HOST, 2);
        assert!(is_allowed_vsock_peer_cid(VMADDR_CID_HOST));
        assert!(!is_allowed_vsock_peer_cid(0)); // hypervisor reserved
        assert!(!is_allowed_vsock_peer_cid(1)); // VMADDR_CID_LOCAL (guest loopback)
        assert!(!is_allowed_vsock_peer_cid(3)); // guest CID
        assert!(!is_allowed_vsock_peer_cid(42));
        assert!(!is_allowed_vsock_peer_cid(VMADDR_CID_ANY));
    }
}
