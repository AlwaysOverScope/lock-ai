//go:build linux

package protocol

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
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
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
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
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("vsock FileListener: %w", err)
	}
	return ln, nil
}

// Ensure sockaddrVM endianness helper compiles cleanly on little-endian architectures.
var _ = binary.LittleEndian
