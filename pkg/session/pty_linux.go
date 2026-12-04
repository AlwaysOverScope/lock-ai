//go:build linux

package session

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// Linux PTY and termios ioctl numbers (pure stdlib, zero external deps).
const (
	ioctlTIOCGPTN   = 0x80045430
	ioctlTIOCSPTLCK = 0x40045431
	ioctlTIOCSWINSZ = 0x5414
	ioctlTCGETS     = 0x5401
	ioctlTCSETS     = 0x5402
)

type winsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

// PTY wraps the master side of a Linux pseudo-terminal attached to a running child command.
type PTY struct {
	master    *os.File
	slavePath string

	mu     sync.Mutex
	closed bool
}

// StartPTY allocates a Linux PTY pair (/dev/ptmx + /dev/pts/N), sets its initial window size,
// attaches cmd's stdin/stdout/stderr to the slave PTY in a new session with controlling tty,
// and starts cmd.
func StartPTY(cmd *exec.Cmd, cols, rows uint16) (*PTY, error) {
	if cmd == nil {
		return nil, errors.New("cmd is nil")
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}

	// Open /dev/ptmx with O_NONBLOCK so os.NewFile integrates with Go's netpoller and
	// PTY.Close() reliably wakes/cancels any blocked Read() even if a descendant holds the slave fd.
	masterFD, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}

	// Perform initial setup ioctls on the raw fd BEFORE wrapping with os.NewFile
	// (calling master.Fd() later would switch the fd back to blocking mode and bypass netpoller).
	// Unlock slave PTY via TIOCSPTLCK (0 = unlock).
	var unlock int32 = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = syscall.Close(masterFD)
		return nil, fmt.Errorf("ioctl TIOCSPTLCK: %w", errno)
	}

	// Query assigned slave PTY number via TIOCGPTN.
	var ptyNum uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		_ = syscall.Close(masterFD)
		return nil, fmt.Errorf("ioctl TIOCGPTN: %w", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)

	// Set initial window dimensions before starting the process.
	ws := winsize{Rows: rows, Cols: cols}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), ioctlTIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))

	master := os.NewFile(uintptr(masterFD), "/dev/ptmx")

	slaveFD, err := syscall.Open(slavePath, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = master.Close()
		return nil, fmt.Errorf("open %s: %w", slavePath, err)
	}
	slave := os.NewFile(uintptr(slaveFD), slavePath)

	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = true
	cmd.SysProcAttr.Ctty = 0

	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		_ = master.Close()
		return nil, fmt.Errorf("start command on PTY: %w", err)
	}

	// Close slave fd in parent so master reads observe EOF/EIO cleanly once the child exits.
	_ = slave.Close()

	return &PTY{
		master:    master,
		slavePath: slavePath,
	}, nil
}

// Read reads output bytes produced by the process attached to the PTY.
func (p *PTY) Read(b []byte) (int, error) {
	return p.master.Read(b)
}

// Write writes input bytes (keystrokes or prompt text) to the PTY.
func (p *PTY) Write(b []byte) (int, error) {
	return p.master.Write(b)
}

// Resize updates the PTY window dimensions and triggers SIGWINCH in the attached process group.
func (p *PTY) Resize(cols, rows uint16) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("PTY is closed")
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	ws := winsize{Rows: rows, Cols: cols}
	rawConn, err := p.master.SyscallConn()
	if err != nil {
		return fmt.Errorf("pty syscall conn: %w", err)
	}
	var ioctlErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlTIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
		if errno != 0 {
			ioctlErr = fmt.Errorf("ioctl TIOCSWINSZ: %w", errno)
		}
	}); ctrlErr != nil {
		return ctrlErr
	}
	return ioctlErr
}

// Close closes the master PTY file descriptor. It is safe to call multiple times.
func (p *PTY) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	return p.master.Close()
}

// Fd returns the master PTY file descriptor.
func (p *PTY) Fd() uintptr {
	return p.master.Fd()
}

// Name returns the slave PTY device path (e.g. "/dev/pts/3").
func (p *PTY) Name() string {
	return p.slavePath
}

// MakeRaw puts the terminal file descriptor into raw mode using Linux TCGETS/TCSETS
// and returns an idempotent restore function that reverts the original terminal settings.
func MakeRaw(fd int) (func(), error) {
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTCGETS, uintptr(unsafe.Pointer(&orig))); errno != 0 {
		return nil, fmt.Errorf("ioctl TCGETS: %w", errno)
	}

	raw := orig
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTCSETS, uintptr(unsafe.Pointer(&raw))); errno != 0 {
		return nil, fmt.Errorf("ioctl TCSETS: %w", errno)
	}

	var once sync.Once
	restore := func() {
		once.Do(func() {
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTCSETS, uintptr(unsafe.Pointer(&orig)))
		})
	}
	return restore, nil
}
