package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func repoBinPath(t *testing.T, name string) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", "bin", name))
	if err != nil {
		t.Fatalf("resolve %s path: %v", name, err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("required compiled binary %s missing at %s: %v", name, abs, err)
	}
	return abs
}

func startTestGuestd(t *testing.T) (string, func()) {
	t.Helper()
	guestdBin := repoBinPath(t, "locksh-guestd")
	shimBin := repoBinPath(t, "locksh-shim")

	// Keep Unix socket path short to stay well under the 108-byte sun_path limit.
	sockDir, err := os.MkdirTemp("", "locksh-gd-*")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	sockPath := filepath.Join(sockDir, "g.sock")

	var stderr bytes.Buffer
	cmd := exec.Command(guestdBin, "--listen-unix", sockPath, "--shim", shimBin)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(sockDir)
		t.Fatalf("start locksh-guestd: %v", err)
	}

	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		_ = os.RemoveAll(sockDir)
	}

	// Wait until locksh-guestd binds and starts listening on the Unix socket.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			return sockPath, cleanup
		}
		time.Sleep(20 * time.Millisecond)
	}

	cleanup()
	t.Fatalf("timed out waiting for locksh-guestd socket %s (stderr: %s)", sockPath, stderr.String())
	return "", nil
}

func TestGuestdClientValidationAndErrorFrame(t *testing.T) {
	if _, err := StartGuestExec(nil, GuestExecRequest{Cmd: []string{"/bin/sh"}}); err == nil {
		t.Fatal("expected error for nil connection")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	if _, err := StartGuestExec(c1, GuestExecRequest{}); err == nil {
		t.Fatal("expected error for empty cmd")
	}

	// Verify ExecRequest serializes use_shim=false explicitly and handles guest error frames.
	errCh := make(chan error, 1)
	go func() {
		raw, err := readGuestFrame(c2)
		if err != nil {
			errCh <- err
			return
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			errCh <- err
			return
		}
		if v, ok := m["use_shim"].(bool); !ok || v {
			errCh <- errors.New("expected explicit use_shim=false in JSON payload")
			return
		}
		errCh <- writeGuestFrame(c2, []byte(`{"type":"error","message":"spawn failed: ENOENT"}`))
	}()

	sess, err := StartGuestExec(c1, GuestExecRequest{
		Cmd:     []string{"/nonexistent"},
		UseShim: false,
	})
	if err != nil {
		t.Fatalf("StartGuestExec failed: %v", err)
	}
	defer sess.Close()

	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("mock server error: %v", srvErr)
	}

	code, waitErr := sess.Wait()
	if waitErr == nil || !strings.Contains(waitErr.Error(), "spawn failed: ENOENT") {
		t.Fatalf("expected guestd error from Wait(), got code=%d err=%v", code, waitErr)
	}
}

func TestGuestdLiveCrossLanguagePTY(t *testing.T) {
	sockPath, cleanup := startTestGuestd(t)
	defer cleanup()

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial locksh-guestd unix socket %s: %v", sockPath, err)
	}

	sess, err := StartGuestExec(conn, GuestExecRequest{
		Cmd:     []string{"/bin/sh"},
		Cols:    80,
		Rows:    24,
		UseShim: true,
	})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("StartGuestExec: %v", err)
	}
	defer sess.Close()

	type readResult struct {
		out string
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		data, rerr := io.ReadAll(sess)
		readDone <- readResult{out: string(data), err: rerr}
	}()

	if err := sess.Resize(100, 30); err != nil {
		t.Fatalf("Resize(100, 30) failed: %v", err)
	}

	script := strings.Join([]string{
		"echo CROSS_LANG_OK",
		`python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)" || echo GUEST_NET_BLOCKED`,
		"exit 9",
		"",
	}, "\n")
	n, err := sess.Write([]byte(script))
	if err != nil {
		t.Fatalf("Write commands failed: %v", err)
	}
	if n != len(script) {
		t.Fatalf("short Write: got %d, want %d", n, len(script))
	}

	type waitResult struct {
		code int
		err  error
	}
	waitDone := make(chan waitResult, 1)
	go func() {
		c, werr := sess.Wait()
		waitDone <- waitResult{code: c, err: werr}
	}()

	var wr waitResult
	select {
	case wr = <-waitDone:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for guest session exit")
	}

	if wr.err != nil {
		t.Fatalf("Wait() returned error: %v", wr.err)
	}
	if wr.code != 9 {
		t.Fatalf("Wait() exit code = %d, want 9", wr.code)
	}

	var rr readResult
	select {
	case rr = <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stdout EOF")
	}
	if rr.err != nil {
		t.Fatalf("ReadAll() returned error: %v", rr.err)
	}

	out := rr.out
	if !strings.Contains(out, "CROSS_LANG_OK") {
		t.Fatalf("expected stdout to contain CROSS_LANG_OK, got:\n%s", out)
	}
	if !strings.Contains(out, "GUEST_NET_BLOCKED") {
		t.Fatalf("expected stdout to contain GUEST_NET_BLOCKED, got:\n%s", out)
	}
	if !strings.Contains(out, "PermissionError") {
		t.Fatalf("expected python3 AF_INET socket to fail with PermissionError under locksh-shim --deny-net, got:\n%s", out)
	}

	// Confirm the markers appeared as actual command output lines (not just PTY input echo).
	hasCrossLine := false
	hasNetBlockedLine := false
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "$# "))
		if trimmed == "CROSS_LANG_OK" {
			hasCrossLine = true
		}
		if trimmed == "GUEST_NET_BLOCKED" {
			hasNetBlockedLine = true
		}
	}
	if !hasCrossLine || !hasNetBlockedLine {
		t.Fatalf("expected command output lines CROSS_LANG_OK (%v) and GUEST_NET_BLOCKED (%v), got:\n%s",
			hasCrossLine, hasNetBlockedLine, out)
	}
}

func TestGuestdLiveSignalAndClose(t *testing.T) {
	sockPath, cleanup := startTestGuestd(t)
	defer cleanup()

	// 1. Verify Signal(SIGTERM) terminates a long-running guest process promptly.
	conn1, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial locksh-guestd: %v", err)
	}
	sess1, err := StartGuestExec(conn1, GuestExecRequest{
		Cmd:     []string{"/bin/sleep", "30"},
		UseShim: true,
	})
	if err != nil {
		_ = conn1.Close()
		t.Fatalf("StartGuestExec(sleep): %v", err)
	}
	defer sess1.Close()

	// Give the child a moment to spawn before signaling.
	time.Sleep(100 * time.Millisecond)
	if err := sess1.Signal(int(syscall.SIGTERM)); err != nil {
		t.Fatalf("Signal(SIGTERM) failed: %v", err)
	}

	waitDone1 := make(chan struct {
		code int
		err  error
	}, 1)
	go func() {
		c, e := sess1.Wait()
		waitDone1 <- struct {
			code int
			err  error
		}{c, e}
	}()

	select {
	case res := <-waitDone1:
		if res.err != nil {
			t.Fatalf("Wait() after SIGTERM returned error: %v", res.err)
		}
		if res.code == 0 {
			t.Fatalf("expected non-zero exit code after SIGTERM, got 0")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for signaled guest process to exit")
	}

	// 2. Verify Close() unblocks Wait() and Read() cleanly and kills the guest process group.
	conn2, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial locksh-guestd (2): %v", err)
	}
	sess2, err := StartGuestExec(conn2, GuestExecRequest{
		Cmd:     []string{"/bin/sleep", "30"},
		UseShim: true,
	})
	if err != nil {
		_ = conn2.Close()
		t.Fatalf("StartGuestExec(sleep 2): %v", err)
	}

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rerr := sess2.Read(buf)
		readDone <- rerr
	}()

	time.Sleep(100 * time.Millisecond)
	if err := sess2.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}

	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Read() did not unblock after Close()")
	}

	waitDone2 := make(chan error, 1)
	go func() {
		_, werr := sess2.Wait()
		waitDone2 <- werr
	}()
	select {
	case <-waitDone2:
	case <-time.After(3 * time.Second):
		t.Fatal("Wait() did not unblock after Close()")
	}
}

func TestFirecrackerBrokerSocketPath(t *testing.T) {
	got := FirecrackerBrokerSocketPath("/var/lib/lockai", "sb-microvm-1")
	want := filepath.Join("/var/lib/lockai", "sb-microvm-1", "vsock.sock_7701")
	if got != want {
		t.Fatalf("FirecrackerBrokerSocketPath = %q, want %q", got, want)
	}
}

func TestBuildGuestExecRequestEnvProtection(t *testing.T) {
	info := &SandboxInfo{ID: "sb-vm-env"}
	spec := SandboxSpec{
		ID:          "sb-vm-env",
		UseLandlock: true,
		ExtraEnv: map[string]string{
			"SAFE_EXTRA":           "ok-extra",
			"LOCKAI_SANDBOX_ID":    "spoofed-sb",
			"LOCKAI_BROKER":        "unix:///evil.sock",
			"LOCKAI_SESSION_TOKEN": "spoofed-token-extra",
			"HOME":                 "/root",
		},
	}
	cmd := CommandSpec{
		Args:         nil, // defaults to /bin/sh
		WorkDir:      "",  // defaults to /workspace
		SessionID:    "sess-42",
		AgentName:    "coder",
		Role:         "developer",
		SessionToken: "real-secret-token",
		Env: map[string]string{
			"SAFE_CMD":             "ok-cmd",
			"LOCKAI_SESSION_TOKEN": "spoofed-token-cmd",
			"LOCKAI_BROKER":        "vsock://99:1",
		},
	}

	req := buildGuestExecRequest(info, spec, cmd, 100, 32)
	if len(req.Cmd) != 1 || req.Cmd[0] != "/bin/sh" {
		t.Fatalf("unexpected default cmd: %v", req.Cmd)
	}
	if req.Cwd != "/workspace" {
		t.Fatalf("expected default cwd /workspace, got %q", req.Cwd)
	}
	if req.Cols != 100 || req.Rows != 32 {
		t.Fatalf("expected cols=100 rows=32, got %dx%d", req.Cols, req.Rows)
	}
	if !req.UseShim || !req.UseLandlock {
		t.Fatalf("expected UseShim=true UseLandlock=true, got shim=%v landlock=%v", req.UseShim, req.UseLandlock)
	}

	checks := map[string]string{
		"LOCKAI_SANDBOX_ID":    "sb-vm-env",
		"LOCKAI_SESSION_ID":    "sess-42",
		"LOCKAI_AGENT_NAME":    "coder",
		"LOCKAI_ROLE":          "developer",
		"LOCKAI_SESSION_TOKEN": "real-secret-token",
		"LOCKAI_BROKER":        "vsock://2:7701",
		"HOME":                 "/workspace",
		"TERM":                 "xterm-256color",
		"LOCKAI_LANDLOCK":      "1",
		"SAFE_EXTRA":           "ok-extra",
		"SAFE_CMD":             "ok-cmd",
	}
	for k, want := range checks {
		if got := req.Env[k]; got != want {
			t.Errorf("env[%q] = %q, want %q", k, got, want)
		}
	}
}

func TestFirecrackerOpenSessionStreamOverVsockMux(t *testing.T) {
	guestdSock, cleanupGuestd := startTestGuestd(t)
	defer cleanupGuestd()

	// Create a short stateDir containing <stateDir>/<sbID>/vsock.sock acting as a
	// Firecracker host vsock UDS mux ("CONNECT 7702\n" -> "OK 10000\n") forwarding to locksh-guestd.
	stateDir, err := os.MkdirTemp("", "fc-mux-*")
	if err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	defer os.RemoveAll(stateDir)

	const sbID = "sb-fc-1"
	sbDir := filepath.Join(stateDir, sbID)
	if err := os.MkdirAll(sbDir, 0o700); err != nil {
		t.Fatalf("mkdir sbDir: %v", err)
	}
	vsockUDS := filepath.Join(sbDir, "vsock.sock")

	muxLn, err := net.Listen("unix", vsockUDS)
	if err != nil {
		t.Fatalf("listen mock firecracker vsock uds: %v", err)
	}
	defer muxLn.Close()

	go func() {
		for {
			clientConn, err := muxLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				wantConnect := fmt.Sprintf("CONNECT %d\n", DefaultFirecrackerGuestExecPort)
				if line != wantConnect {
					_, _ = fmt.Fprintf(c, "ERR unexpected %q\n", strings.TrimSpace(line))
					return
				}
				backend, err := net.DialTimeout("unix", guestdSock, 3*time.Second)
				if err != nil {
					_, _ = fmt.Fprintf(c, "ERR dial backend: %v\n", err)
					return
				}
				defer backend.Close()
				if _, err := io.WriteString(c, "OK 10000\n"); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(backend, br)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(c, backend)
					done <- struct{}{}
				}()
				<-done
			}(clientConn)
		}
	}()

	drv := NewFirecrackerDriver()
	info := &SandboxInfo{ID: sbID, Driver: DriverFirecracker}
	spec := SandboxSpec{
		ID:       sbID,
		StateDir: stateDir,
		ExtraEnv: map[string]string{
			"CUSTOM_VAR":    "fc-value",
			"LOCKAI_BROKER": "evil-override",
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Use /tmp as Cwd since /workspace may not exist on the host during unit tests.
	sess, err := drv.OpenSessionStream(ctx, info, spec, CommandSpec{
		Args:         []string{"/bin/sh"},
		WorkDir:      "/tmp",
		SessionID:    "fc-sess-1",
		AgentName:    "fc-agent",
		Role:         "coder",
		SessionToken: "fc-tok-abc",
	}, 90, 28)
	if err != nil {
		t.Fatalf("FirecrackerDriver.OpenSessionStream failed: %v", err)
	}
	defer sess.Close()

	outCh := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(sess)
		outCh <- string(data)
	}()

	script := "printf 'FC_ENV|%s|%s|%s|%s|%s\\n' \"$LOCKAI_SANDBOX_ID\" \"$LOCKAI_BROKER\" \"$LOCKAI_SESSION_TOKEN\" \"$LOCKAI_ROLE\" \"$CUSTOM_VAR\"\nexit 7\n"
	if _, err := sess.Write([]byte(script)); err != nil {
		t.Fatalf("Write to Firecracker guest session failed: %v", err)
	}

	code, err := sess.Wait()
	if err != nil {
		t.Fatalf("Wait() failed: %v", err)
	}
	if code != 7 {
		t.Fatalf("Wait() exit code = %d, want 7", code)
	}

	out := <-outCh
	wantLine := "FC_ENV|sb-fc-1|vsock://2:7701|fc-tok-abc|coder|fc-value"
	if !strings.Contains(out, wantLine) {
		t.Fatalf("expected output to contain %q, got:\n%s", wantLine, out)
	}
}

func TestQemuOpenSessionStreamValidation(t *testing.T) {
	drv := NewQemuDriver()

	if _, err := drv.OpenSessionStream(context.Background(), nil, SandboxSpec{}, CommandSpec{}, 80, 24); err == nil {
		t.Fatal("expected error for nil SandboxInfo")
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := drv.OpenSessionStream(cancelledCtx, &SandboxInfo{ID: "sb-q", VsockCID: 5}, SandboxSpec{}, CommandSpec{}, 80, 24); err == nil {
		t.Fatal("expected error for cancelled context")
	}

	if _, err := drv.OpenSessionStream(context.Background(), &SandboxInfo{ID: "sb-q", VsockCID: 2}, SandboxSpec{}, CommandSpec{}, 80, 24); err == nil {
		t.Fatal("expected error for invalid guest vsock CID < 3")
	}
}

func TestSecurityRound2GuestExecRequestReadOnlyAndEnvFiltering(t *testing.T) {
	info := &SandboxInfo{ID: "sb-vm", VsockCID: 5}
	spec := SandboxSpec{
		ID:          "sb-vm",
		UseLandlock: false,
		ExtraEnv: map[string]string{
			"LD_PRELOAD":        "/workspace/evil.so",
			"GCONV_PATH":        "/workspace/gconv",
			"TMPDIR":            "/etc",
			"LOCKAI_ROLE":       "forged-role",
			"LOCKAI_SESSION_ID": "forged-session",
			"SAFE_KEY":          "ok",
		},
	}
	cmd := CommandSpec{
		Args:              []string{"/bin/sh"},
		SessionID:         "sess-ro",
		AgentName:         "reviewer",
		Role:              "reviewer",
		ReadOnlyWorkspace: true,
		Env: map[string]string{
			"LD_LIBRARY_PATH": "/workspace/lib",
			"BASH_ENV":        "/workspace/rc",
		},
	}
	req := buildGuestExecRequest(info, spec, cmd, 80, 24)
	if !req.ReadOnlyWorkspace {
		t.Fatalf("expected ReadOnlyWorkspace=true propagated to GuestExecRequest")
	}
	if !req.UseLandlock {
		t.Fatalf("expected UseLandlock enabled when ReadOnlyWorkspace=true")
	}
	for _, blockedKey := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "GCONV_PATH", "BASH_ENV", "TMPDIR"} {
		if v, exists := req.Env[blockedKey]; exists {
			t.Fatalf("forbidden env key %s=%q leaked into GuestExecRequest: %v", blockedKey, v, req.Env)
		}
	}
	if req.Env["LOCKAI_ROLE"] != "reviewer" {
		t.Fatalf("expected LOCKAI_ROLE=reviewer (not forged), got %q", req.Env["LOCKAI_ROLE"])
	}
	if req.Env["LOCKAI_SESSION_ID"] != "sess-ro" {
		t.Fatalf("expected LOCKAI_SESSION_ID=sess-ro (not forged), got %q", req.Env["LOCKAI_SESSION_ID"])
	}
	if req.Env["SAFE_KEY"] != "ok" {
		t.Fatalf("expected SAFE_KEY=ok preserved in GuestExecRequest.Env: %v", req.Env)
	}

	// Round-3 M14 & H8: verify rlimits and custom VsockPort propagation.
	specWithLimits := SandboxSpec{
		ID:            "sb-vm",
		VsockPort:     7709,
		MaxFileSizeMB: 256,
		MaxProcesses:  64,
		MaxCPUSec:     300,
	}
	reqLimits := buildGuestExecRequest(info, specWithLimits, cmd, 80, 24)
	if reqLimits.MaxFsizeMB != 256 || reqLimits.MaxProcs != 64 || reqLimits.MaxCPUSec != 300 {
		t.Fatalf("expected rlimits forwarded in GuestExecRequest, got %+v", reqLimits)
	}
	if reqLimits.Env["LOCKAI_BROKER"] != "vsock://2:7709" {
		t.Fatalf("expected custom VsockPort 7709 in LOCKAI_BROKER, got %q", reqLimits.Env["LOCKAI_BROKER"])
	}
}

func TestGuestPTYSessionReadBufBounded(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Blast > 5 MiB of stdout frames before any Read() call, then send exit=0.
	const chunkBytes = 512 * 1024
	const totalChunks = 11 // 5.5 MiB > maxGuestReadBufBytes (4 MiB)
	errCh := make(chan error, 1)
	go func() {
		if _, err := readGuestFrame(c2); err != nil {
			errCh <- err
			return
		}
		for i := 0; i < totalChunks; i++ {
			chunk := bytes.Repeat([]byte{byte('A' + i)}, chunkBytes)
			frame, err := json.Marshal(map[string]string{
				"type":     "stdout",
				"data_b64": base64.StdEncoding.EncodeToString(chunk),
			})
			if err != nil {
				errCh <- err
				return
			}
			if err := writeGuestFrame(c2, frame); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- writeGuestFrame(c2, []byte(`{"type":"exit","code":0}`))
	}()

	sess, err := StartGuestExec(c1, GuestExecRequest{Cmd: []string{"/bin/sh"}, UseShim: false})
	if err != nil {
		t.Fatalf("StartGuestExec: %v", err)
	}
	defer sess.Close()

	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("mock guestd write error: %v", srvErr)
	}
	code, err := sess.Wait()
	if err != nil || code != 0 {
		t.Fatalf("Wait() = (%d, %v), want (0, nil)", code, err)
	}

	got, err := io.ReadAll(sess)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != maxGuestReadBufBytes {
		t.Fatalf("expected bounded readBuf length %d, got %d", maxGuestReadBufBytes, len(got))
	}
	// Newest bytes ('K' = 'A'+10) must be preserved at the tail of the bounded buffer.
	if got[len(got)-1] != byte('A'+totalChunks-1) {
		t.Fatalf("expected tail byte %q, got %q", byte('A'+totalChunks-1), got[len(got)-1])
	}
}
