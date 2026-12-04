package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestBusMultiSessionAndSandboxIsolation(t *testing.T) {
	bus := NewBus(5)

	subA, unsubA := bus.Subscribe("sandbox-A", "")
	defer unsubA()
	subAReview, unsubAReview := bus.Subscribe("sandbox-A", "review")
	defer unsubAReview()
	subB, unsubB := bus.Subscribe("sandbox-B", "")
	defer unsubB()

	m1 := bus.Publish("sandbox-A", "general", "coder", "chat", "implemented auth handler", json.RawMessage(`{"files":["auth.go"]}`))
	m2 := bus.Publish("sandbox-A", "review", "coder", "handoff", "please review auth.go", nil)
	m3 := bus.Publish("sandbox-A", "@reviewer", "coder", "chat", "ping reviewer", nil)
	mB := bus.Publish("sandbox-B", "general", "other-agent", "chat", "secret from sandbox-B", nil)

	if m1.ID != 1 || m2.ID != 2 || m3.ID != 3 {
		t.Fatalf("expected sequential IDs 1,2,3 in sandbox-A, got %d,%d,%d", m1.ID, m2.ID, m3.ID)
	}
	if mB.ID != 1 {
		t.Fatalf("expected sandbox-B ID sequence to be independent (1), got %d", mB.ID)
	}

	// Verify live subscribers only receive messages from their own sandbox and channel filter.
	for _, wantBody := range []string{"implemented auth handler", "please review auth.go", "ping reviewer"} {
		select {
		case got := <-subA:
			if got.Body != wantBody {
				t.Fatalf("subA got %q, want %q", got.Body, wantBody)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for subA message %q", wantBody)
		}
	}

	select {
	case got := <-subAReview:
		if got.Channel != "review" || got.Body != "please review auth.go" {
			t.Fatalf("subAReview got unexpected message: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subAReview")
	}

	// subB must ONLY receive mB, never anything from sandbox-A.
	select {
	case got := <-subB:
		if got.SandboxID != "sandbox-B" || got.Body != "secret from sandbox-B" {
			t.Fatalf("subB received unexpected message: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subB")
	}
	select {
	case leak := <-subB:
		t.Fatalf("cross-sandbox leak into sandbox-B subscriber: %+v", leak)
	case <-time.After(50 * time.Millisecond):
	}

	// Poll sandbox-A with pagination & channel filter.
	allA := bus.Poll("sandbox-A", "", 0, 10)
	if len(allA.Messages) != 3 || allA.LastID != 3 {
		t.Fatalf("expected 3 messages in sandbox-A, got %+v", allA)
	}
	for _, msg := range allA.Messages {
		if msg.SandboxID != "sandbox-A" {
			t.Fatalf("sandbox-A poll leaked message from %q", msg.SandboxID)
		}
	}

	after1 := bus.Poll("sandbox-A", "", 1, 10)
	if len(after1.Messages) != 2 || after1.Messages[0].ID != 2 || after1.LastID != 3 {
		t.Fatalf("unexpected afterID=1 poll result: %+v", after1)
	}

	onlyReview := bus.Poll("sandbox-A", "review", 0, 10)
	if len(onlyReview.Messages) != 1 || onlyReview.Messages[0].ID != 2 {
		t.Fatalf("unexpected review channel poll result: %+v", onlyReview)
	}

	// Poll sandbox-B must never return sandbox-A messages.
	allB := bus.Poll("sandbox-B", "", 0, 10)
	if len(allB.Messages) != 1 || allB.Messages[0].Body != "secret from sandbox-B" {
		t.Fatalf("unexpected sandbox-B poll result: %+v", allB)
	}

	// Channels list is strictly per-sandbox.
	chA := bus.Channels("sandbox-A")
	if !slices.Equal(chA, []string{"@reviewer", "general", "review"}) {
		t.Fatalf("unexpected sandbox-A channels: %v", chA)
	}
	chB := bus.Channels("sandbox-B")
	if !slices.Equal(chB, []string{"general"}) {
		t.Fatalf("unexpected sandbox-B channels: %v", chB)
	}

	// Verify bounded ring buffer eviction (capacity=5).
	for i := 0; i < 6; i++ {
		bus.Publish("sandbox-A", "general", "coder", "status", "tick", nil)
	}
	ring := bus.Poll("sandbox-A", "", 0, 100)
	if len(ring.Messages) != 5 {
		t.Fatalf("expected bounded ring buffer of 5 messages, got %d", len(ring.Messages))
	}
	if ring.Messages[0].ID != 5 || ring.Messages[4].ID != 9 {
		t.Fatalf("unexpected ring buffer ID range: first=%d last=%d", ring.Messages[0].ID, ring.Messages[4].ID)
	}
}

func TestPTYAndManagerInteractiveSessions(t *testing.T) {
	ctx := context.Background()
	bus := NewBus(100)
	mgr := NewManager(bus)

	// Spawn two concurrent interactive shell sessions inside the same sandbox.
	cmd1 := exec.Command("/bin/sh")
	s1, err := mgr.Spawn(ctx, "sb-1", "coder", "builder", cmd1, 100, 30)
	if err != nil {
		t.Fatalf("Spawn coder failed: %v", err)
	}
	defer mgr.StopAllForSandbox("sb-1")

	cmd2 := exec.Command("/bin/sh")
	s2, err := mgr.Spawn(ctx, "sb-1", "reviewer", "auditor", cmd2, 100, 30)
	if err != nil {
		t.Fatalf("Spawn reviewer failed: %v", err)
	}

	// Duplicate active session name in the same sandbox should be rejected.
	if _, err := mgr.Spawn(ctx, "sb-1", "coder", "dup", exec.Command("/bin/sh"), 80, 24); err == nil {
		t.Fatal("expected error when spawning duplicate active session name")
	}

	// Subscribe two independent clients to coder simultaneously (multi-client fan-out).
	_, ch1, unsub1, err := mgr.Subscribe("sb-1", "coder")
	if err != nil {
		t.Fatalf("Subscribe client 1 failed: %v", err)
	}
	defer unsub1()

	_, ch2, unsub2, err := mgr.Subscribe("sb-1", s1.ID)
	if err != nil {
		t.Fatalf("Subscribe client 2 failed: %v", err)
	}
	defer unsub2()

	// Verify List reports both sessions and 2 clients on coder.
	listed := mgr.List("sb-1")
	if len(listed) != 2 {
		t.Fatalf("expected 2 sessions in sb-1, got %d", len(listed))
	}
	for _, info := range listed {
		if info.Name == "coder" && info.Clients != 2 {
			t.Fatalf("expected 2 clients attached to coder, got %d", info.Clients)
		}
	}

	// Resize PTY cleanly.
	if err := mgr.Resize("sb-1", "coder", 120, 40); err != nil {
		t.Fatalf("Resize failed: %v", err)
	}

	// Send interactive commands via WriteInput to both sessions.
	if err := mgr.WriteInput("sb-1", "coder", []byte("echo LOCKAI_CODER_OK_777\n")); err != nil {
		t.Fatalf("WriteInput coder failed: %v", err)
	}
	if err := mgr.WriteInput("sb-1", "reviewer", []byte("echo LOCKAI_REVIEWER_OK_888\n")); err != nil {
		t.Fatalf("WriteInput reviewer failed: %v", err)
	}

	// Verify BOTH fan-out subscribers receive the live output from coder.
	waitForOutput := func(label string, ch <-chan []byte, needle string) {
		t.Helper()
		var buf bytes.Buffer
		deadline := time.After(5 * time.Second)
		for {
			select {
			case chunk, ok := <-ch:
				if !ok {
					t.Fatalf("%s channel closed before seeing %q; got %q", label, needle, buf.String())
				}
				buf.Write(chunk)
				if strings.Contains(buf.String(), needle) {
					return
				}
			case <-deadline:
				t.Fatalf("%s timed out waiting for %q; got %q", label, needle, buf.String())
			}
		}
	}

	waitForOutput("client-1", ch1, "LOCKAI_CODER_OK_777")
	waitForOutput("client-2", ch2, "LOCKAI_CODER_OK_777")

	// Verify a late subscriber immediately gets recent history via the scrollback buffer.
	scrollback, chLate, unsubLate, err := mgr.Subscribe("sb-1", "coder")
	if err != nil {
		t.Fatalf("late Subscribe failed: %v", err)
	}
	defer unsubLate()
	_ = chLate
	if !strings.Contains(string(scrollback), "LOCKAI_CODER_OK_777") {
		t.Fatalf("expected late subscriber scrollback to contain LOCKAI_CODER_OK_777, got %q", string(scrollback))
	}

	// Verify reviewer also produced its output in its own scrollback.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(string(s2.Scrollback()), "LOCKAI_REVIEWER_OK_888") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(string(s2.Scrollback()), "LOCKAI_REVIEWER_OK_888") {
		t.Fatalf("expected reviewer scrollback to contain LOCKAI_REVIEWER_OK_888, got %q", string(s2.Scrollback()))
	}

	// Exit coder cleanly via shell exit command and verify exit code is captured.
	if err := mgr.WriteInput("sb-1", "coder", []byte("exit 0\n")); err != nil {
		t.Fatalf("WriteInput exit failed: %v", err)
	}
	select {
	case <-s1.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for coder session to exit")
	}
	if info := s1.Info(); info.Status != StatusExited || info.ExitCode != 0 {
		t.Fatalf("expected coder exited with 0, got %+v", info)
	}

	// Stop reviewer via Manager.Stop.
	if err := mgr.Stop("sb-1", "reviewer"); err != nil {
		t.Fatalf("Stop reviewer failed: %v", err)
	}
	if info := s2.Info(); info.Status != StatusExited {
		t.Fatalf("expected reviewer status exited, got %+v", info)
	}
}

func TestMakeRawOnPTY(t *testing.T) {
	// Open a PTY master/slave pair to verify MakeRaw + restore against a real tty fd.
	cmd := exec.Command("/bin/sh", "-c", "sleep 2")
	pty, err := StartPTY(cmd, 80, 24)
	if err != nil {
		t.Fatalf("StartPTY failed: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = pty.Close()
	}()

	slaveFD, err := syscall.Open(pty.Name(), syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open slave PTY %s: %v", pty.Name(), err)
	}
	defer syscall.Close(slaveFD)

	restore, err := MakeRaw(slaveFD)
	if err != nil {
		t.Fatalf("MakeRaw failed: %v", err)
	}
	restore()
}

func TestRingBufferWraparoundAndSubscriberCap(t *testing.T) {
	rb := newRingBuffer(8)
	rb.Write([]byte("abcd"))
	if got := string(rb.Bytes()); got != "abcd" {
		t.Fatalf("got %q, want abcd", got)
	}
	rb.Write([]byte("efghij"))
	if got := string(rb.Bytes()); got != "cdefghij" {
		t.Fatalf("got %q, want cdefghij", got)
	}
	rb.Write([]byte("klm"))
	if got := string(rb.Bytes()); got != "fghijklm" {
		t.Fatalf("got %q, want fghijklm", got)
	}
	rb.Write([]byte("0123456789"))
	if got := string(rb.Bytes()); got != "23456789" {
		t.Fatalf("got %q, want 23456789", got)
	}

	// Verify MaxSubscribersPerSession = 32 cap.
	ctx := context.Background()
	mgr := NewManager(nil)
	s, err := mgr.Spawn(ctx, "sb-subcap", "shell", "tester", exec.Command("/bin/sh", "-c", "sleep 30"), 80, 24)
	if err != nil {
		t.Fatalf("Spawn failed: %v", err)
	}
	defer mgr.StopAllForSandbox("sb-subcap")

	unsubs := make([]func(), 0, MaxSubscribersPerSession)
	for i := 0; i < MaxSubscribersPerSession; i++ {
		_, _, unsub, err := mgr.Subscribe("sb-subcap", s.ID)
		if err != nil {
			t.Fatalf("Subscribe %d failed unexpectedly: %v", i, err)
		}
		unsubs = append(unsubs, unsub)
	}
	defer func() {
		for _, u := range unsubs {
			u()
		}
	}()

	// 33rd concurrent subscriber must fail with ErrTooManySubscribers.
	if _, _, _, err := mgr.Subscribe("sb-subcap", s.ID); !errors.Is(err, ErrTooManySubscribers) {
		t.Fatalf("expected ErrTooManySubscribers on 33rd subscriber, got %v", err)
	}
}

func TestPTYFloodStressSlowSubscriberAndScrollbackCap(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(nil)

	// Emit ~6 MiB rapidly through PTY followed by a trailing marker.
	cmd := exec.Command("python3", "-c",
		"import sys\n"+
			"block = ('A' * 65535) + '\\n'\n"+
			"for _ in range(96):\n"+
			"    sys.stdout.write(block)\n"+
			"sys.stdout.write('FLOOD_COMPLETE_MARKER\\n')\n"+
			"sys.stdout.flush()\n")

	sess, err := mgr.Spawn(ctx, "sb-flood", "flooder", "stress", cmd, 80, 24)
	if err != nil {
		t.Fatalf("Spawn flooder failed: %v", err)
	}
	defer mgr.StopAllForSandbox("sb-flood")

	// Attach a slow subscriber that NEVER reads from its channel.
	_, slowCh, unsubSlow, err := mgr.Subscribe("sb-flood", sess.ID)
	if err != nil {
		t.Fatalf("Subscribe slow failed: %v", err)
	}
	defer unsubSlow()
	_ = slowCh

	select {
	case <-sess.Done():
	case <-time.After(15 * time.Second):
		t.Fatal("PTY flood stress test timed out (slow subscriber stalled reader?)")
	}

	if info := sess.Info(); info.Status != StatusExited || info.ExitCode != 0 {
		t.Fatalf("expected flooder exited 0, got %+v", info)
	}

	scrollback := sess.Scrollback()
	if len(scrollback) != DefaultScrollbackBytes {
		t.Fatalf("expected scrollback capped at exactly %d bytes, got %d", DefaultScrollbackBytes, len(scrollback))
	}
	if !strings.Contains(string(scrollback), "FLOOD_COMPLETE_MARKER") {
		t.Fatalf("expected scrollback tail to contain FLOOD_COMPLETE_MARKER")
	}
}

func TestOrphanChildTrappingSIGTERMIsKilledOnStop(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(nil)

	// Spawn a shell that launches a background child trapping SIGTERM and holding the PTY open,
	// prints its PID, and waits.
	script := `trap '' TERM; (trap '' TERM; exec sleep 60) & child=$!; echo "CHILD_PID=$child"; wait`
	cmd := exec.Command("/bin/sh", "-c", script)

	sess, err := mgr.Spawn(ctx, "sb-orphan", "orphan-test", "stress", cmd, 80, 24)
	if err != nil {
		t.Fatalf("Spawn orphan-test failed: %v", err)
	}
	defer mgr.StopAllForSandbox("sb-orphan")

	// Wait until CHILD_PID=<pid> appears in scrollback.
	var childPID int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sb := string(sess.Scrollback())
		if idx := strings.Index(sb, "CHILD_PID="); idx >= 0 {
			rest := sb[idx+len("CHILD_PID="):]
			end := strings.IndexAny(rest, "\r\n ")
			if end > 0 {
				if p, err := strconv.Atoi(strings.TrimSpace(rest[:end])); err == nil && p > 0 {
					childPID = p
					break
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatalf("failed to observe CHILD_PID in scrollback: %q", string(sess.Scrollback()))
	}

	// Verify child is currently alive.
	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("expected child PID %d to be alive before Stop, got %v", childPID, err)
	}

	stopStart := time.Now()
	if err := sess.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	t.Logf("Stop completed in %s", time.Since(stopStart))

	// Wait briefly for kernel process table cleanup, then verify child is completely dead (ESRCH).
	dead := false
	checkDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(checkDeadline) {
		err := syscall.Kill(childPID, 0)
		if errors.Is(err, syscall.ESRCH) {
			dead = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !dead {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("orphan child PID %d survived Stop()!", childPID)
	}

	// Calling Stop() again after exit/reap must be an instant no-op.
	if err := sess.Stop(); err != nil {
		t.Fatalf("second Stop() failed: %v", err)
	}
}

func TestBusDoSBounds(t *testing.T) {
	bus := NewBus(2000)

	// 1. Oversized Body (>64 KiB), Data (>256 KiB), and Channel/From/Kind (>128 B).
	hugeBody := strings.Repeat("B", MaxBusBodyBytes+10_000)
	hugeData := json.RawMessage(`"` + strings.Repeat("D", MaxBusDataBytes+10_000) + `"`)
	hugeField := strings.Repeat("F", MaxBusFieldBytes+50)

	msg := bus.Publish("sb-dos", hugeField, hugeField, hugeField, hugeBody, hugeData)
	if len(msg.Body) > MaxBusBodyBytes {
		t.Fatalf("Body exceeded MaxBusBodyBytes: %d > %d", len(msg.Body), MaxBusBodyBytes)
	}
	if len(msg.Data) > MaxBusDataBytes {
		t.Fatalf("Data exceeded MaxBusDataBytes: %d > %d", len(msg.Data), MaxBusDataBytes)
	}
	if len(msg.Channel) > MaxBusFieldBytes || len(msg.From) > MaxBusFieldBytes || len(msg.Kind) > MaxBusFieldBytes {
		t.Fatalf("metadata fields exceeded %d bytes: ch=%d from=%d kind=%d",
			MaxBusFieldBytes, len(msg.Channel), len(msg.From), len(msg.Kind))
	}

	// 2. Flood >256 distinct channels -> channel set strictly capped at MaxBusChannelsPerSandbox (256).
	for i := 0; i < 400; i++ {
		bus.Publish("sb-chan-flood", fmt.Sprintf("chan-%04d", i), "agent", "chat", "hi", nil)
	}
	channels := bus.Channels("sb-chan-flood")
	if len(channels) > MaxBusChannelsPerSandbox {
		t.Fatalf("channels exceeded cap %d: got %d", MaxBusChannelsPerSandbox, len(channels))
	}

	// 3. Enforce 16 MiB total buffered bytes cap per sandbox by flooding 256 KiB messages.
	// 100 messages * 256 KiB = 25 MiB > 16 MiB cap, even though count (100) < maxMessages (2000).
	chunkData := json.RawMessage(`"` + strings.Repeat("X", 200*1024) + `"`)
	chunkBody := strings.Repeat("Y", 60*1024)
	for i := 0; i < 100; i++ {
		bus.Publish("sb-mem-flood", "general", "agent", "blob", chunkBody, chunkData)
	}
	polled := bus.Poll("sb-mem-flood", "", 0, 500)
	totalBuffered := 0
	for _, m := range polled.Messages {
		totalBuffered += busMessageSize(m)
	}
	if totalBuffered > MaxBusSandboxBytes {
		t.Fatalf("buffered bytes %d exceeded MaxBusSandboxBytes %d", totalBuffered, MaxBusSandboxBytes)
	}
	if len(polled.Messages) == 100 {
		t.Fatalf("expected oldest messages to be evicted under 16 MiB byte cap, but all 100 remained")
	}

	// 4. Poll limit capped at MaxBusPollLimit (500).
	for i := 0; i < 650; i++ {
		bus.Publish("sb-poll-cap", "general", "agent", "tick", "x", nil)
	}
	capped := bus.Poll("sb-poll-cap", "", 0, 5000)
	if len(capped.Messages) != MaxBusPollLimit {
		t.Fatalf("expected Poll limit capped at %d, got %d", MaxBusPollLimit, len(capped.Messages))
	}
}

type mockStreamTransport struct {
	outR *io.PipeReader
	outW *io.PipeWriter

	mu       sync.Mutex
	written  bytes.Buffer
	resizes  [][2]uint16
	closed   bool
	exitCode int
	exitErr  error
	waitCh   chan struct{}
	once     sync.Once
}

func newMockStreamTransport() *mockStreamTransport {
	r, w := io.Pipe()
	return &mockStreamTransport{
		outR:   r,
		outW:   w,
		waitCh: make(chan struct{}),
	}
}

func (m *mockStreamTransport) Read(p []byte) (int, error) {
	return m.outR.Read(p)
}

func (m *mockStreamTransport) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	return m.written.Write(p)
}

func (m *mockStreamTransport) Resize(cols, rows uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return io.ErrClosedPipe
	}
	m.resizes = append(m.resizes, [2]uint16{cols, rows})
	return nil
}

func (m *mockStreamTransport) Wait() (int, error) {
	<-m.waitCh
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exitCode, m.exitErr
}

func (m *mockStreamTransport) Close() error {
	m.once.Do(func() {
		m.mu.Lock()
		m.closed = true
		if m.exitCode == 0 && m.exitErr == nil {
			m.exitCode = 143
		}
		m.mu.Unlock()
		_ = m.outW.Close()
		_ = m.outR.Close()
		close(m.waitCh)
	})
	return nil
}

func (m *mockStreamTransport) EmitOutput(s string) {
	_, _ = m.outW.Write([]byte(s))
}

func (m *mockStreamTransport) Finish(code int, err error) {
	m.once.Do(func() {
		m.mu.Lock()
		m.exitCode = code
		m.exitErr = err
		m.mu.Unlock()
		_ = m.outW.Close()
		close(m.waitCh)
	})
}

func TestSpawnStreamLifecycleMultiSubscriberAndStop(t *testing.T) {
	mgr := NewManager(NewBus(64))

	tr1 := newMockStreamTransport()
	s1, err := mgr.SpawnStream("sb-vm", "vm-coder", "coder", []string{"/bin/sh", "-i"}, tr1)
	if err != nil {
		t.Fatalf("SpawnStream vm-coder failed: %v", err)
	}
	defer mgr.StopAllForSandbox("sb-vm")

	// Reject duplicate active session name in the same sandbox.
	if _, err := mgr.SpawnStream("sb-vm", "vm-coder", "dup", []string{"/bin/sh"}, newMockStreamTransport()); err == nil {
		t.Fatal("expected error for duplicate active stream session name")
	}

	// Attach two live subscribers concurrently.
	_, ch1, unsub1, err := mgr.Subscribe("sb-vm", "vm-coder")
	if err != nil {
		t.Fatalf("Subscribe 1 failed: %v", err)
	}
	defer unsub1()

	_, ch2, unsub2, err := mgr.Subscribe("sb-vm", s1.ID)
	if err != nil {
		t.Fatalf("Subscribe 2 failed: %v", err)
	}
	defer unsub2()

	if info := s1.Info(); info.Status != StatusRunning || info.Clients != 2 {
		t.Fatalf("unexpected running stream session info: %+v", info)
	}

	// Bidirectional WriteInput -> mock transport.
	if err := mgr.WriteInput("sb-vm", "vm-coder", []byte("uname -a\n")); err != nil {
		t.Fatalf("WriteInput failed: %v", err)
	}
	tr1.mu.Lock()
	gotIn := tr1.written.String()
	tr1.mu.Unlock()
	if gotIn != "uname -a\n" {
		t.Fatalf("transport received %q, want %q", gotIn, "uname -a\n")
	}

	// Resize -> mock transport.
	if err := mgr.Resize("sb-vm", "vm-coder", 132, 42); err != nil {
		t.Fatalf("Resize failed: %v", err)
	}
	tr1.mu.Lock()
	gotResizes := append([][2]uint16(nil), tr1.resizes...)
	tr1.mu.Unlock()
	if len(gotResizes) != 1 || gotResizes[0] != [2]uint16{132, 42} {
		t.Fatalf("unexpected resizes recorded: %+v", gotResizes)
	}

	// Emit remote output and confirm both live subscribers receive it.
	tr1.EmitOutput("Linux lockai-microvm 6.12\r\n")

	waitChunk := func(label string, ch <-chan []byte, want string) {
		t.Helper()
		var buf bytes.Buffer
		deadline := time.After(3 * time.Second)
		for {
			select {
			case c, ok := <-ch:
				if !ok {
					t.Fatalf("%s closed before %q; got %q", label, want, buf.String())
				}
				buf.Write(c)
				if strings.Contains(buf.String(), want) {
					return
				}
			case <-deadline:
				t.Fatalf("%s timed out waiting for %q; got %q", label, want, buf.String())
			}
		}
	}
	waitChunk("sub1", ch1, "Linux lockai-microvm 6.12")
	waitChunk("sub2", ch2, "Linux lockai-microvm 6.12")

	// Late subscriber immediately receives scrollback history.
	hist, _, unsubLate, err := mgr.Subscribe("sb-vm", "vm-coder")
	if err != nil {
		t.Fatalf("late Subscribe failed: %v", err)
	}
	defer unsubLate()
	if !strings.Contains(string(hist), "Linux lockai-microvm 6.12") {
		t.Fatalf("late subscriber scrollback missing output: %q", string(hist))
	}

	// Finish with a specific non-zero exit code and trailing output.
	tr1.EmitOutput("EXIT_TRAILER\r\n")
	tr1.Finish(7, nil)

	select {
	case <-s1.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stream session exit")
	}

	info1 := s1.Info()
	if info1.Status != StatusExited || info1.ExitCode != 7 || info1.EndedAt == nil {
		t.Fatalf("expected exited stream session with exit code 7, got %+v", info1)
	}
	if !strings.Contains(string(s1.Scrollback()), "EXIT_TRAILER") {
		t.Fatalf("expected trailing output drained into scrollback, got %q", string(s1.Scrollback()))
	}
	if err := mgr.WriteInput("sb-vm", s1.ID, []byte("after-exit")); err == nil {
		t.Fatal("expected WriteInput after exit to fail")
	}

	// Spawn a second stream session and terminate it explicitly via Manager.Stop.
	tr2 := newMockStreamTransport()
	s2, err := mgr.SpawnStream("sb-vm", "vm-idle", "worker", []string{"/bin/sh"}, tr2)
	if err != nil {
		t.Fatalf("SpawnStream vm-idle failed: %v", err)
	}
	if err := mgr.Stop("sb-vm", "vm-idle"); err != nil {
		t.Fatalf("Stop vm-idle failed: %v", err)
	}
	select {
	case <-s2.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stopped stream session")
	}
	if info2 := s2.Info(); info2.Status != StatusExited {
		t.Fatalf("expected vm-idle exited after Stop, got %+v", info2)
	}
	// Second Stop must be a clean idempotent no-op.
	if err := s2.Stop(); err != nil {
		t.Fatalf("second Stop failed: %v", err)
	}
}
