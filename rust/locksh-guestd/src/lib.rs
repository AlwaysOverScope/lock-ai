//! `locksh-guestd` — zero-dependency Rust MicroVM PID 1 and `AF_VSOCK` guest PTY exec daemon.

pub mod init;
pub mod proto;
pub mod pty;
pub mod vsock;
