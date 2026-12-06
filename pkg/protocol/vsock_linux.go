//go:build linux

package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Linux AF_VSOCK constants (avoiding external dependencies).
const (
	afVsock        = 40
	VsockCIDHost   = 2
	VsockCIDAny    = 0xFFFFFFFF
	DefaultVsockPt = 7701
)

// VsockAddr implements net.Addr for Linux AF_VSOCK endpoints.
type VsockAddr struct {
	CID  uint32
	Port uint32
}

// Network returns "vsock".
func (a *VsockAddr) Network() string { return "vsock" }

// String formats the address as "CID:PORT".
func (a *VsockAddr) String() string {
	if a == nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", a.CID, a.Port)
}

type vsockConn struct {
	file   *os.File
	local  *VsockAddr
	remote *VsockAddr
}

func (c *vsockConn) Read(b []byte) (int, error)         { return c.file.Read(b) }
func (c *vsockConn) Write(b []byte) (int, error)        { return c.file.Write(b) }
func (c *vsockConn) Close() error                       { return c.file.Close() }
func (c *vsockConn) LocalAddr() net.Addr                { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr               { return c.remote }
func (c *vsockConn) SetDeadline(t time.Time) error      { return c.file.SetDeadline(t) }
func (c *vsockConn) SetReadDeadline(t time.Time) error  { return c.file.SetReadDeadline(t) }
func (c *vsockConn) SetWriteDeadline(t time.Time) error { return c.file.SetWriteDeadline(t) }

type vsockListener struct {
	file            *os.File
	local           *VsockAddr
	expectedPeerCID uint32
	closed          atomic.Bool
}

func (l *vsockListener) Accept() (net.Conn, error) {
	rawConn, err := l.file.SyscallConn()
	if err != nil {
		if l.closed.Load() || errors.Is(err, os.ErrClosed) {
			return nil, net.ErrClosed
		}
		return nil, err
	}

	for {
		var (
			acceptedFD   = -1
			acceptedPeer sockaddrVM
			acceptErr    error
		)
		readErr := rawConn.Read(func(fd uintptr) bool {
			var peer sockaddrVM
			peerLen := uint32(unsafe.Sizeof(peer))
			nfd, _, errno := syscall.Syscall6(
				syscall.SYS_ACCEPT4,
				fd,
				uintptr(unsafe.Pointer(&peer)),
				uintptr(unsafe.Pointer(&peerLen)),
				uintptr(syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK),
				0,
				0,
			)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
				return false
			}
			if errno != 0 {
				acceptErr = errno
				return true
			}
			acceptedFD = int(nfd)
			acceptedPeer = peer
			return true
		})
		if readErr != nil {
			if l.closed.Load() || errors.Is(readErr, os.ErrClosed) {
				return nil, net.ErrClosed
			}
			return nil, readErr
		}
		if acceptErr != nil {
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			return nil, acceptErr
		}
		if acceptedFD < 0 {
			continue
		}

		// Enforce peer CID authentication before returning the connection to the broker
		// so unauthorized guest VMs cannot impersonate another sandbox or consume maxBrokerConns.
		if l.expectedPeerCID != 0 && l.expectedPeerCID != VsockCIDAny && acceptedPeer.CID != l.expectedPeerCID {
			_ = syscall.Close(acceptedFD)
			continue
		}

		cf := os.NewFile(uintptr(acceptedFD), fmt.Sprintf("vsock-conn-%d-%d", acceptedPeer.CID, acceptedPeer.Port))
		if cf == nil {
			_ = syscall.Close(acceptedFD)
			continue
		}
		return &vsockConn{
			file:   cf,
			local:  l.local,
			remote: &VsockAddr{CID: acceptedPeer.CID, Port: acceptedPeer.Port},
		}, nil
	}
}

func (l *vsockListener) Close() error {
	l.closed.Store(true)
	return l.file.Close()
}

func (l *vsockListener) Addr() net.Addr {
	return l.local
}

// sockaddrVM matches struct sockaddr_vm in <linux/vm_sockets.h>.
type sockaddrVM struct {
	Family    uint16
	Reserved1 uint16
	Port      uint32
	CID       uint32
	Flags     uint8
	Zero      [3]uint8
}

func parseVsockAddr(addr string) (uint32, uint32, error) {
	parts := strings.Split(addr, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid vsock address %q (expected CID:PORT)", addr)
	}
	cid, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid vsock CID %q: %w", parts[0], err)
	}
	port, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid vsock port %q: %w", parts[1], err)
	}
	return uint32(cid), uint32(port), nil
}

func dialVsock(addr string, _ time.Duration) (net.Conn, error) {
	cid, port, err := parseVsockAddr(addr)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock socket: %w", err)
	}
	sa := sockaddrVM{
		Family: afVsock,
		CID:    cid,
		Port:   port,
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_CONNECT,
		uintptr(fd),
		uintptr(unsafe.Pointer(&sa)),
		unsafe.Sizeof(sa),
	)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("vsock connect %d:%d: %w", cid, port, errno)
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("vsock-%d-%d", cid, port))
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("vsock FileConn: %w", err)
	}
	return conn, nil
}

// ListenVsock opens a native Linux AF_VSOCK stream listener for host <-> MicroVM communication.
func ListenVsock(cid, port uint32) (net.Listener, error) {
	return ListenVsockForCID(cid, port, 0)
}

// ListenVsockForCID opens a native Linux AF_VSOCK stream listener that enforces
// peer CID verification on every accepted connection: when expectedPeerCID is
// non-zero (and != VsockCIDAny), any connection whose peer.svm_cid does not
// match expectedPeerCID is immediately closed before being returned by Accept.
func ListenVsockForCID(cid, port, expectedPeerCID uint32) (net.Listener, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock listen socket: %w", err)
	}
	sa := sockaddrVM{
		Family: afVsock,
		CID:    cid,
		Port:   port,
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_BIND,
		uintptr(fd),
		uintptr(unsafe.Pointer(&sa)),
		unsafe.Sizeof(sa),
	)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("vsock bind %d:%d: %w", cid, port, errno)
	}
	if err := syscall.Listen(fd, 128); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("vsock listen: %w", err)
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("vsock-listen-%d-%d", cid, port))
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("vsock open file for %d:%d failed", cid, port)
	}
	return &vsockListener{
		file:            f,
		local:           &VsockAddr{CID: cid, Port: port},
		expectedPeerCID: expectedPeerCID,
	}, nil
}

// Ensure sockaddrVM endianness helper compiles cleanly on little-endian architectures.
var _ = binary.LittleEndian
