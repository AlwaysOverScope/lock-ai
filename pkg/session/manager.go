package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultScrollbackBytes retains 256 KiB of terminal output history per session.
	DefaultScrollbackBytes = 256 * 1024

	// MaxSubscribersPerSession caps concurrent live output subscribers per session.
	MaxSubscribersPerSession = 32
)

// ErrTooManySubscribers is returned when a session has reached MaxSubscribersPerSession.
var ErrTooManySubscribers = errors.New("session reached maximum concurrent subscribers")

// SessionStatus represents the lifecycle state of an interactive agent session.
type SessionStatus string

const (
	StatusStarting SessionStatus = "starting"
	StatusRunning  SessionStatus = "running"
	StatusExited   SessionStatus = "exited"
)

// SessionInfo is a serializable snapshot of a session's metadata and status.
type SessionInfo struct {
	ID        string        `json:"id"`
	SandboxID string        `json:"sandbox_id"`
	Name      string        `json:"name"`
	Role      string        `json:"role,omitempty"`
	Command   []string      `json:"command"`
	Status    SessionStatus `json:"status"`
	ExitCode  int           `json:"exit_code"`
	StartedAt time.Time     `json:"started_at"`
	EndedAt   *time.Time    `json:"ended_at,omitempty"`
	Clients   int           `json:"clients"`
}

// ringBuffer is a fixed-capacity circular byte buffer for terminal scrollback.
type ringBuffer struct {
	buf   []byte
	start int
	size  int
}

func newRingBuffer(capacity int) *ringBuffer {
	if capacity <= 0 {
		capacity = DefaultScrollbackBytes
	}
	return &ringBuffer{
		buf: make([]byte, capacity),
	}
}

func (r *ringBuffer) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	capN := len(r.buf)
	if len(p) >= capN {
		copy(r.buf, p[len(p)-capN:])
		r.start = 0
		r.size = capN
		return
	}
	// Write at tail position = (start + size) % capN using at most two copy() calls.
	writePos := (r.start + r.size) % capN
	first := capN - writePos
	if first >= len(p) {
		copy(r.buf[writePos:], p)
	} else {
		copy(r.buf[writePos:], p[:first])
		copy(r.buf[0:], p[first:])
	}
	if r.size+len(p) <= capN {
		r.size += len(p)
	} else {
		overflow := r.size + len(p) - capN
		r.start = (r.start + overflow) % capN
		r.size = capN
	}
}

func (r *ringBuffer) Bytes() []byte {
	if r.size == 0 {
		return nil
	}
	out := make([]byte, r.size)
	capN := len(r.buf)
	first := capN - r.start
	if first >= r.size {
		copy(out, r.buf[r.start:r.start+r.size])
	} else {
		copy(out, r.buf[r.start:])
		copy(out[first:], r.buf[:r.size-first])
	}
	return out
}

// StreamTransport abstracts a remote interactive PTY stream (such as a MicroVM
// GuestPTYSession over AF_VSOCK) so stream-backed sessions share the exact same
// scrollback ring buffer, multi-client fan-out, Resize, Stop, and SSE streaming
// lifecycle as local Bubblewrap PTY sessions.
type StreamTransport interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(cols, rows uint16) error
	Wait() (int, error)
	Close() error
}

// Session represents a single interactive agent/shell process running inside a sandbox PTY
// (or remote StreamTransport), with 256 KiB scrollback history and multi-client fan-out streaming.
type Session struct {
	ID        string
	SandboxID string
	Name      string
	Role      string
	Command   []string

	pty    *PTY
	cmd    *exec.Cmd
	pid    int
	stream StreamTransport

	mu          sync.Mutex
	status      SessionStatus
	reaped      bool
	exitCode    int
	startedAt   time.Time
	endedAt     *time.Time
	scrollback  *ringBuffer
	nextSubID   uint64
	subscribers map[uint64]chan []byte
	closed      bool
	done        chan struct{}
}

// Info returns a thread-safe snapshot of the session's current state.
func (s *Session) Info() SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	var endedCopy *time.Time
	if s.endedAt != nil {
		t := *s.endedAt
		endedCopy = &t
	}
	cmdCopy := make([]string, len(s.Command))
	copy(cmdCopy, s.Command)

	return SessionInfo{
		ID:        s.ID,
		SandboxID: s.SandboxID,
		Name:      s.Name,
		Role:      s.Role,
		Command:   cmdCopy,
		Status:    s.status,
		ExitCode:  s.exitCode,
		StartedAt: s.startedAt,
		EndedAt:   endedCopy,
		Clients:   len(s.subscribers),
	}
}

// Done returns a channel that is closed once the session process has exited and all PTY output has drained.
func (s *Session) Done() <-chan struct{} {
	return s.done
}

// Scrollback returns a copy of the session's recent terminal output (up to 256 KiB).
func (s *Session) Scrollback() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scrollback.Bytes()
}

// WriteInput sends keystrokes or prompt text into the session's live PTY or stream transport.
func (s *Session) WriteInput(data []byte) error {
	s.mu.Lock()
	status := s.status
	pty := s.pty
	tr := s.stream
	s.mu.Unlock()

	if status == StatusExited || (pty == nil && tr == nil) {
		return fmt.Errorf("session %q is not running", s.Name)
	}
	if tr != nil {
		_, err := tr.Write(data)
		return err
	}
	_, err := pty.Write(data)
	return err
}

// Resize adjusts the session's PTY or stream transport window size.
func (s *Session) Resize(cols, rows uint16) error {
	s.mu.Lock()
	status := s.status
	pty := s.pty
	tr := s.stream
	s.mu.Unlock()

	if status == StatusExited || (pty == nil && tr == nil) {
		return fmt.Errorf("session %q is not running", s.Name)
	}
	if tr != nil {
		return tr.Resize(cols, rows)
	}
	return pty.Resize(cols, rows)
}

// Subscribe returns the current scrollback snapshot along with a live output channel
// and an unsubscribe function. Multiple UI windows and CLI attaches may subscribe concurrently
// up to MaxSubscribersPerSession; if the cap is exceeded, a closed channel is returned.
func (s *Session) Subscribe() ([]byte, <-chan []byte, func()) {
	history, ch, unsub, err := s.SubscribeChecked()
	if err != nil {
		closedCh := make(chan []byte)
		close(closedCh)
		return s.Scrollback(), closedCh, func() {}
	}
	return history, ch, unsub
}

// SubscribeChecked is like Subscribe, but returns ErrTooManySubscribers if the session
// already has MaxSubscribersPerSession active subscribers.
func (s *Session) SubscribeChecked() ([]byte, <-chan []byte, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	history := s.scrollback.Bytes()
	if s.closed {
		ch := make(chan []byte)
		close(ch)
		return history, ch, func() {}, nil
	}
	if len(s.subscribers) >= MaxSubscribersPerSession {
		return nil, nil, nil, fmt.Errorf("%w (%d)", ErrTooManySubscribers, MaxSubscribersPerSession)
	}

	s.nextSubID++
	subID := s.nextSubID
	ch := make(chan []byte, 128)
	s.subscribers[subID] = ch

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if existing, ok := s.subscribers[subID]; ok {
				delete(s.subscribers, subID)
				close(existing)
			}
		})
	}
	return history, ch, unsub, nil
}

// Stop gracefully terminates the session process group (SIGHUP/SIGTERM -> SIGKILL fallback)
// and closes its PTY (or remote StreamTransport). PID signaling is guarded by `reaped` under
// mutex so a recycled PID can never be signaled after cmd.Wait() completes.
func (s *Session) Stop() error {
	s.mu.Lock()
	if s.reaped || s.status == StatusExited {
		s.mu.Unlock()
		<-s.done
		return nil
	}
	pid := s.pid
	pty := s.pty
	tr := s.stream
	if pid > 0 {
		// Hang up and terminate the PTY session process group (interactive shells honor SIGHUP immediately).
		_ = syscall.Kill(-pid, syscall.SIGHUP)
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	s.mu.Unlock()

	if tr != nil {
		_ = tr.Close()
		select {
		case <-s.done:
		case <-time.After(2 * time.Second):
		}
		return nil
	}

	if pid > 0 {
		select {
		case <-s.done:
			return nil
		case <-time.After(1500 * time.Millisecond):
			s.mu.Lock()
			if !s.reaped && s.pid > 0 {
				_ = syscall.Kill(-s.pid, syscall.SIGKILL)
				_ = syscall.Kill(s.pid, syscall.SIGKILL)
			}
			s.mu.Unlock()
		}
	}

	if pty != nil {
		_ = pty.Close()
	}

	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

func (s *Session) runLoops() {
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, err := s.pty.Read(buf)
			if n > 0 {
				s.broadcast(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	waitErr := s.cmd.Wait()
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	// Mark process as reaped under mutex so Stop() can never signal a recycled PID,
	// and forcefully terminate any surviving orphans in the session's process group
	// (e.g., background children that trapped SIGTERM).
	s.mu.Lock()
	s.reaped = true
	pid := s.pid
	s.mu.Unlock()
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}

	// Wait briefly for PTY reader to drain trailing bytes after child exit, then close master PTY.
	select {
	case <-readDone:
	case <-time.After(250 * time.Millisecond):
		_ = s.pty.Close()
		<-readDone
	}
	_ = s.pty.Close()

	now := time.Now().UTC()
	s.mu.Lock()
	s.status = StatusExited
	s.exitCode = exitCode
	s.endedAt = &now
	s.closed = true
	for id, ch := range s.subscribers {
		delete(s.subscribers, id)
		close(ch)
	}
	s.mu.Unlock()

	close(s.done)
}

func (s *Session) runStreamLoops() {
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, err := s.stream.Read(buf)
			if n > 0 {
				s.broadcast(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	exitCode, waitErr := s.stream.Wait()
	if waitErr != nil && exitCode == 0 {
		exitCode = -1
	}

	s.mu.Lock()
	s.reaped = true
	s.mu.Unlock()

	// Wait briefly for the stream reader to drain trailing bytes after remote exit, then close transport.
	select {
	case <-readDone:
	case <-time.After(250 * time.Millisecond):
		_ = s.stream.Close()
		<-readDone
	}
	_ = s.stream.Close()

	now := time.Now().UTC()
	s.mu.Lock()
	s.status = StatusExited
	s.exitCode = exitCode
	s.endedAt = &now
	s.closed = true
	for id, ch := range s.subscribers {
		delete(s.subscribers, id)
		close(ch)
	}
	s.mu.Unlock()

	close(s.done)
}

func (s *Session) broadcast(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.scrollback.Write(data)
	// Skip heap allocation completely when no live subscribers are attached.
	if len(s.subscribers) == 0 {
		return
	}

	chunk := make([]byte, len(data))
	copy(chunk, data)
	for _, ch := range s.subscribers {
		select {
		case ch <- chunk:
		default:
			// Evict oldest unread chunk for a slow subscriber so agent output never blocks.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- chunk:
			default:
			}
		}
	}
}

// Manager coordinates multiple concurrent interactive agent sessions across sandboxes.
type Manager struct {
	bus *Bus

	mu       sync.RWMutex
	sessions map[string]map[string]*Session // sandboxID -> sessionID -> *Session
}

// NewManager creates a session Manager wired to the provided internal agent Bus.
func NewManager(bus *Bus) *Manager {
	if bus == nil {
		bus = NewBus(DefaultBusRingSize)
	}
	return &Manager{
		bus:      bus,
		sessions: make(map[string]map[string]*Session),
	}
}

// Bus returns the Manager's internal agent collaboration bus.
func (m *Manager) Bus() *Bus {
	return m.bus
}

// Spawn starts cmd inside a fresh Linux PTY and registers it as an interactive session under sandboxID.
func (m *Manager) Spawn(ctx context.Context, sandboxID, name, role string, cmd *exec.Cmd, cols, rows uint16) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(sandboxID) == "" {
		return nil, errors.New("sandboxID must not be empty")
	}
	if cmd == nil {
		return nil, errors.New("cmd must not be nil")
	}

	sessionID := generateSessionID()
	name = strings.TrimSpace(name)

	m.mu.Lock()
	sbSessions := m.sessions[sandboxID]
	if sbSessions == nil {
		sbSessions = make(map[string]*Session)
		m.sessions[sandboxID] = sbSessions
	}
	if name == "" {
		name = fmt.Sprintf("agent-%d", len(sbSessions)+1)
	} else {
		// Reject duplicate active session names within the same sandbox.
		for _, existing := range sbSessions {
			if existing.Name == name && existing.Info().Status != StatusExited {
				m.mu.Unlock()
				return nil, fmt.Errorf("active session named %q already exists in sandbox %q", name, sandboxID)
			}
		}
	}
	m.mu.Unlock()

	cmdArgs := make([]string, len(cmd.Args))
	copy(cmdArgs, cmd.Args)

	pty, err := StartPTY(cmd, cols, rows)
	if err != nil {
		return nil, fmt.Errorf("spawn session %q: %w", name, err)
	}

	var pid int
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}

	sess := &Session{
		ID:          sessionID,
		SandboxID:   sandboxID,
		Name:        name,
		Role:        role,
		Command:     cmdArgs,
		pty:         pty,
		cmd:         cmd,
		pid:         pid,
		status:      StatusRunning,
		startedAt:   time.Now().UTC(),
		scrollback:  newRingBuffer(DefaultScrollbackBytes),
		subscribers: make(map[uint64]chan []byte),
		done:        make(chan struct{}),
	}

	m.mu.Lock()
	if m.sessions[sandboxID] == nil {
		m.sessions[sandboxID] = make(map[string]*Session)
	}
	m.sessions[sandboxID][sessionID] = sess
	m.mu.Unlock()

	go sess.runLoops()

	return sess, nil
}

// SpawnStream registers a stream-backed interactive session (such as a MicroVM GuestPTYSession
// over AF_VSOCK) under sandboxID, reusing the full scrollback, multi-subscriber fan-out,
// WriteInput, Resize, Stop, and SSE streaming lifecycle.
func (m *Manager) SpawnStream(sandboxID, name, role string, cmdDisplay []string, tr StreamTransport) (*Session, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return nil, errors.New("sandboxID must not be empty")
	}
	if tr == nil {
		return nil, errors.New("stream transport must not be nil")
	}

	sessionID := generateSessionID()
	name = strings.TrimSpace(name)

	cmdArgs := make([]string, len(cmdDisplay))
	copy(cmdArgs, cmdDisplay)

	m.mu.Lock()
	sbSessions := m.sessions[sandboxID]
	if sbSessions == nil {
		sbSessions = make(map[string]*Session)
		m.sessions[sandboxID] = sbSessions
	}
	if name == "" {
		name = fmt.Sprintf("agent-%d", len(sbSessions)+1)
	} else {
		for _, existing := range sbSessions {
			if existing.Name == name && existing.Info().Status != StatusExited {
				m.mu.Unlock()
				return nil, fmt.Errorf("active session named %q already exists in sandbox %q", name, sandboxID)
			}
		}
	}

	sess := &Session{
		ID:          sessionID,
		SandboxID:   sandboxID,
		Name:        name,
		Role:        role,
		Command:     cmdArgs,
		stream:      tr,
		status:      StatusRunning,
		startedAt:   time.Now().UTC(),
		scrollback:  newRingBuffer(DefaultScrollbackBytes),
		subscribers: make(map[uint64]chan []byte),
		done:        make(chan struct{}),
	}
	sbSessions[sessionID] = sess
	m.mu.Unlock()

	go sess.runStreamLoops()

	return sess, nil
}

// Get looks up a session inside sandboxID by either its exact session ID or its friendly Name.
// If multiple historical sessions share a name, active (running) sessions take precedence,
// followed by the most recently started session.
func (m *Manager) Get(sandboxID, sessionIDOrName string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sbSessions := m.sessions[sandboxID]
	if sbSessions == nil {
		return nil, false
	}
	if sess, ok := sbSessions[sessionIDOrName]; ok {
		return sess, true
	}

	var best *Session
	var bestStarted time.Time
	bestRunning := false
	for _, sess := range sbSessions {
		if sess.Name != sessionIDOrName {
			continue
		}
		info := sess.Info()
		running := info.Status != StatusExited
		if best == nil || (running && !bestRunning) || (running == bestRunning && info.StartedAt.After(bestStarted)) {
			best = sess
			bestStarted = info.StartedAt
			bestRunning = running
		}
	}
	return best, best != nil
}

// List returns metadata snapshots for all sessions belonging to sandboxID (or all sandboxes if sandboxID == "").
func (m *Manager) List(sandboxID string) []SessionInfo {
	m.mu.RLock()
	var list []*Session
	if sandboxID == "" {
		for _, sbSessions := range m.sessions {
			for _, sess := range sbSessions {
				list = append(list, sess)
			}
		}
	} else {
		for _, sess := range m.sessions[sandboxID] {
			list = append(list, sess)
		}
	}
	m.mu.RUnlock()

	out := make([]SessionInfo, 0, len(list))
	for _, sess := range list {
		out = append(out, sess.Info())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].StartedAt.Before(out[j].StartedAt)
	})
	return out
}

// WriteInput sends keystrokes or prompt text into the specified session's PTY.
func (m *Manager) WriteInput(sandboxID, sessionIDOrName string, data []byte) error {
	sess, ok := m.Get(sandboxID, sessionIDOrName)
	if !ok {
		return fmt.Errorf("session %q not found in sandbox %q", sessionIDOrName, sandboxID)
	}
	return sess.WriteInput(data)
}

// Resize updates the specified session's PTY terminal dimensions.
func (m *Manager) Resize(sandboxID, sessionIDOrName string, cols, rows uint16) error {
	sess, ok := m.Get(sandboxID, sessionIDOrName)
	if !ok {
		return fmt.Errorf("session %q not found in sandbox %q", sessionIDOrName, sandboxID)
	}
	return sess.Resize(cols, rows)
}

// Subscribe attaches to a session's scrollback history and live output stream.
func (m *Manager) Subscribe(sandboxID, sessionIDOrName string) ([]byte, <-chan []byte, func(), error) {
	sess, ok := m.Get(sandboxID, sessionIDOrName)
	if !ok {
		return nil, nil, nil, fmt.Errorf("session %q not found in sandbox %q", sessionIDOrName, sandboxID)
	}
	return sess.SubscribeChecked()
}

// Stop terminates a single session inside sandboxID.
func (m *Manager) Stop(sandboxID, sessionIDOrName string) error {
	sess, ok := m.Get(sandboxID, sessionIDOrName)
	if !ok {
		return fmt.Errorf("session %q not found in sandbox %q", sessionIDOrName, sandboxID)
	}
	return sess.Stop()
}

// StopAllForSandbox stops every running session in sandboxID and clears its bus state.
func (m *Manager) StopAllForSandbox(sandboxID string) {
	m.mu.Lock()
	sbSessions := m.sessions[sandboxID]
	delete(m.sessions, sandboxID)
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, sess := range sbSessions {
		wg.Add(1)
		go func(s *Session) {
			defer wg.Done()
			_ = s.Stop()
		}(sess)
	}
	wg.Wait()

	if m.bus != nil {
		m.bus.ClearSandbox(sandboxID)
	}
}

func generateSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("sess-%d", time.Now().UnixNano())
	}
	return "sess-" + hex.EncodeToString(b[:])
}
