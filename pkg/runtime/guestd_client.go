package runtime

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	// MaxGuestFrameLen is the maximum permitted locksh-guestd wire frame size (4 MiB),
	// matching MAX_FRAME_LEN in rust/locksh-guestd/src/proto.rs.
	MaxGuestFrameLen = 4 * 1024 * 1024

	// maxGuestStdinChunk caps raw bytes per stdin frame so base64 + JSON envelope stays
	// well under MaxGuestFrameLen.
	maxGuestStdinChunk = 64 * 1024

	// readBufShrinkThreshold drops oversized internal read buffers once fully drained.
	readBufShrinkThreshold = 256 * 1024

	// maxGuestReadBufBytes caps unread guest PTY stdout buffered in memory (4 MiB)
	// so a noisy guest cannot OOM the host daemon if a reader lags behind.
	maxGuestReadBufBytes = 4 * 1024 * 1024
)

// GuestExecRequest matches locksh-guestd's ExecRequest wire JSON schema byte-for-byte.
// Note that UseShim and UseLandlock omit `omitempty` so false is always serialized explicitly
// (locksh-guestd defaults an omitted `use_shim` field to true).
type GuestExecRequest struct {
	Cmd               []string          `json:"cmd"`
	Cwd               string            `json:"cwd,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	Cols              uint16            `json:"cols,omitempty"`
	Rows              uint16            `json:"rows,omitempty"`
	UseShim           bool              `json:"use_shim"`
	UseLandlock       bool              `json:"use_landlock"`
	ReadOnlyWorkspace bool              `json:"read_only_workspace"`
	MaxFsizeMB        uint64            `json:"max_fsize_mb,omitempty"`
	MaxProcs          uint64            `json:"max_procs,omitempty"`
	MaxCPUSec         uint64            `json:"max_cpu_sec,omitempty"`
}

type hostStdinFrame struct {
	Type    string `json:"type"`
	DataB64 string `json:"data_b64"`
}

type hostResizeFrame struct {
	Type string `json:"type"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

type hostSignalFrame struct {
	Type string `json:"type"`
	Sig  int    `json:"sig"`
}

type guestWireFrame struct {
	Type    string  `json:"type"`
	DataB64 *string `json:"data_b64,omitempty"`
	Code    *int    `json:"code,omitempty"`
	Message *string `json:"message,omitempty"`
}

// GuestPTYSession represents a bidirectional interactive PTY stream attached to a
// remote locksh-guestd instance over any net.Conn (Unix socket, Firecracker vsock
// UDS proxy, or native AF_VSOCK).
type GuestPTYSession struct {
	conn    net.Conn
	writeMu sync.Mutex

	readMu   sync.Mutex
	readCond *sync.Cond
	readBuf  bytes.Buffer
	readEOF  bool
	readErr  error

	done     chan struct{}
	exitCode int
	exitErr  error
	hasExit  bool

	closeOnce sync.Once
	closeErr  error
	closed    atomic.Bool
}

// StartGuestExec sends the initial framed ExecRequest to locksh-guestd over conn and
// launches a background reader goroutine that demultiplexes stdout, exit, and error frames.
func StartGuestExec(conn net.Conn, req GuestExecRequest) (*GuestPTYSession, error) {
	if conn == nil {
		return nil, errors.New("guestd client: nil connection")
	}
	if len(req.Cmd) == 0 || req.Cmd[0] == "" {
		return nil, errors.New("guestd client: cmd must be non-empty")
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("guestd client: marshal exec request: %w", err)
	}
	if err := writeGuestFrame(conn, payload); err != nil {
		return nil, fmt.Errorf("guestd client: send exec request: %w", err)
	}

	s := &GuestPTYSession{
		conn:     conn,
		done:     make(chan struct{}),
		exitCode: -1,
	}
	s.readCond = sync.NewCond(&s.readMu)

	go s.readLoop()
	return s, nil
}

// Read returns decoded guest PTY stdout bytes until the guest process exits (io.EOF)
// or the stream encounters an error.
func (s *GuestPTYSession) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	for s.readBuf.Len() == 0 && !s.readEOF {
		s.readCond.Wait()
	}

	if s.readBuf.Len() > 0 {
		n, err := s.readBuf.Read(p)
		if s.readBuf.Len() == 0 && s.readBuf.Cap() > readBufShrinkThreshold {
			s.readBuf = bytes.Buffer{}
		}
		return n, err
	}

	if s.readErr != nil {
		return 0, s.readErr
	}
	return 0, io.EOF
}

// Write sends raw input bytes to the guest PTY stdin as base64-encoded stdin frames.
func (s *GuestPTYSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	total := 0
	for total < len(p) {
		end := total + maxGuestStdinChunk
		if end > len(p) {
			end = len(p)
		}
		frame := hostStdinFrame{
			Type:    "stdin",
			DataB64: base64.StdEncoding.EncodeToString(p[total:end]),
		}
		if err := s.sendJSONFrame(frame); err != nil {
			return total, err
		}
		total = end
	}
	return total, nil
}

// Resize updates the guest PTY window dimensions (TIOCSWINSZ).
func (s *GuestPTYSession) Resize(cols, rows uint16) error {
	return s.sendJSONFrame(hostResizeFrame{
		Type: "resize",
		Cols: cols,
		Rows: rows,
	})
}

// Signal forwards a POSIX signal number to the guest child process group.
func (s *GuestPTYSession) Signal(sig int) error {
	return s.sendJSONFrame(hostSignalFrame{
		Type: "signal",
		Sig:  sig,
	})
}

// Wait blocks until the guest process exits or the connection terminates, returning
// the guest process exit code.
func (s *GuestPTYSession) Wait() (int, error) {
	<-s.done
	if s.exitErr != nil {
		return s.exitCode, s.exitErr
	}
	if !s.hasExit {
		return -1, io.ErrUnexpectedEOF
	}
	return s.exitCode, nil
}

// Close closes the underlying connection, causing locksh-guestd to SIGKILL the guest
// child process group if still running and unblocking any pending Read or Wait calls.
func (s *GuestPTYSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeErr = s.conn.Close()

		s.readMu.Lock()
		s.readEOF = true
		s.readCond.Broadcast()
		s.readMu.Unlock()
	})
	return s.closeErr
}

func (s *GuestPTYSession) sendJSONFrame(v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("guestd client: marshal host frame: %w", err)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return writeGuestFrame(s.conn, payload)
}

func (s *GuestPTYSession) finishRead(err error) {
	s.readMu.Lock()
	s.readEOF = true
	if s.readErr == nil && err != nil {
		s.readErr = err
	}
	s.readCond.Broadcast()
	s.readMu.Unlock()
}

func (s *GuestPTYSession) readLoop() {
	defer close(s.done)

	for {
		payload, err := readGuestFrame(s.conn)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if s.hasExit {
					s.finishRead(nil)
					return
				}
				if s.closed.Load() {
					s.exitErr = net.ErrClosed
					s.finishRead(nil)
					return
				}
				s.exitErr = io.ErrUnexpectedEOF
				s.finishRead(io.ErrUnexpectedEOF)
				return
			}
			if s.closed.Load() {
				s.exitErr = net.ErrClosed
				s.finishRead(nil)
				return
			}
			s.exitErr = err
			s.finishRead(err)
			return
		}

		var frame guestWireFrame
		if err := json.Unmarshal(payload, &frame); err != nil {
			parseErr := fmt.Errorf("guestd client: decode guest frame: %w", err)
			s.exitErr = parseErr
			s.finishRead(parseErr)
			return
		}

		switch frame.Type {
		case "stdout":
			if frame.DataB64 == nil {
				protoErr := errors.New("guestd client: stdout frame missing data_b64")
				s.exitErr = protoErr
				s.finishRead(protoErr)
				return
			}
			data, err := base64.StdEncoding.DecodeString(*frame.DataB64)
			if err != nil {
				protoErr := fmt.Errorf("guestd client: decode stdout base64: %w", err)
				s.exitErr = protoErr
				s.finishRead(protoErr)
				return
			}
			if len(data) > 0 {
				s.readMu.Lock()
				if len(data) >= maxGuestReadBufBytes {
					s.readBuf.Reset()
					_, _ = s.readBuf.Write(data[len(data)-maxGuestReadBufBytes:])
				} else {
					if overflow := s.readBuf.Len() + len(data) - maxGuestReadBufBytes; overflow > 0 {
						s.readBuf.Next(overflow)
					}
					_, _ = s.readBuf.Write(data)
				}
				if s.readBuf.Cap() > maxGuestReadBufBytes*2 {
					kept := append([]byte(nil), s.readBuf.Bytes()...)
					s.readBuf = *bytes.NewBuffer(kept)
				}
				s.readCond.Broadcast()
				s.readMu.Unlock()
			}

		case "exit":
			if frame.Code == nil {
				protoErr := errors.New("guestd client: exit frame missing code")
				s.exitErr = protoErr
				s.finishRead(protoErr)
				return
			}
			s.exitCode = *frame.Code
			s.hasExit = true
			s.finishRead(nil)
			return

		case "error":
			msg := "unknown guestd error"
			if frame.Message != nil && *frame.Message != "" {
				msg = *frame.Message
			}
			guestErr := fmt.Errorf("locksh-guestd: %s", msg)
			s.exitErr = guestErr
			s.finishRead(guestErr)
			return

		default:
			protoErr := fmt.Errorf("guestd client: unknown guest frame type %q", frame.Type)
			s.exitErr = protoErr
			s.finishRead(protoErr)
			return
		}
	}
}

func writeGuestFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return errors.New("guestd client: cannot write empty frame")
	}
	if len(payload) > MaxGuestFrameLen {
		return fmt.Errorf("guestd client: frame size %d exceeds max %d", len(payload), MaxGuestFrameLen)
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

func readGuestFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 {
		return nil, errors.New("guestd client: received empty frame (length 0)")
	}
	if length > MaxGuestFrameLen {
		return nil, fmt.Errorf("guestd client: frame size %d exceeds max %d", length, MaxGuestFrameLen)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// buildGuestExecRequest constructs a hardened, clean-environment GuestExecRequest
// for MicroVM drivers (Firecracker, QEMU) whose guest broker endpoint is reached
// over virtio-vsock at vsock://2:7701.
func buildGuestExecRequest(info *SandboxInfo, spec SandboxSpec, cmd CommandSpec, cols, rows uint16) GuestExecRequest {
	cmdArgs := make([]string, len(cmd.Args))
	copy(cmdArgs, cmd.Args)
	if len(cmdArgs) == 0 {
		cmdArgs = []string{"/bin/sh"}
	}
	workDir := cmd.WorkDir
	if workDir == "" {
		workDir = "/workspace"
	}

	brokerPort := spec.VsockPort
	if brokerPort == 0 {
		brokerPort = protocol.DefaultVsockPt
	}

	envMap := map[string]string{
		"HOME":              "/workspace",
		"PATH":              "/usr/local/bin:/usr/bin:/bin",
		"TERM":              "xterm-256color",
		"LOCKAI_SANDBOX_ID": info.ID,
		"LOCKAI_SESSION_ID": cmd.SessionID,
		"LOCKAI_AGENT_NAME": cmd.AgentName,
		"LOCKAI_BROKER":     fmt.Sprintf("vsock://%d:%d", protocol.VsockCIDHost, brokerPort),
	}
	if cmd.Role != "" {
		envMap["LOCKAI_ROLE"] = cmd.Role
	}
	if cmd.SessionToken != "" {
		envMap["LOCKAI_SESSION_TOKEN"] = cmd.SessionToken
	}
	useLandlock := spec.UseLandlock || cmd.ReadOnlyWorkspace
	if useLandlock {
		envMap["LOCKAI_LANDLOCK"] = "1"
	}
	for k, v := range spec.ExtraEnv {
		if isBlockedEnvEntry(k, v) {
			continue
		}
		envMap[k] = v
	}
	for k, v := range cmd.Env {
		if isBlockedEnvEntry(k, v) {
			continue
		}
		envMap[k] = v
	}

	var maxFsizeMB, maxProcs, maxCPUSec uint64
	if spec.MaxFileSizeMB > 0 {
		maxFsizeMB = uint64(spec.MaxFileSizeMB)
	}
	if spec.MaxProcesses >= 32 {
		maxProcs = uint64(spec.MaxProcesses)
	}
	if spec.MaxCPUSec > 0 {
		maxCPUSec = uint64(spec.MaxCPUSec)
	}

	return GuestExecRequest{
		Cmd:               cmdArgs,
		Cwd:               workDir,
		Env:               envMap,
		Cols:              cols,
		Rows:              rows,
		UseShim:           true,
		UseLandlock:       useLandlock,
		ReadOnlyWorkspace: cmd.ReadOnlyWorkspace,
		MaxFsizeMB:        maxFsizeMB,
		MaxProcs:          maxProcs,
		MaxCPUSec:         maxCPUSec,
	}
}
