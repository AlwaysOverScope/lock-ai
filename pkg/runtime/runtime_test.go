package runtime

import (
	"archive/tar"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestWorkspaceLifecycleAndHostImmutability(t *testing.T) {
	tmp := t.TempDir()
	seedDir := filepath.Join(tmp, "host-project")
	stateDir := filepath.Join(tmp, "state")

	// Prepare host seed directory including .git metadata and an executable .git/hooks script.
	if err := os.MkdirAll(filepath.Join(seedDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(seedDir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "README.md"), []byte("hello host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "src", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, ".git", "hooks", "pre-commit"), []byte("#!/bin/sh\necho pwn\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	wm := NewWorkspaceManager(stateDir, "sb-ws-1")
	if err := wm.SeedFrom(seedDir); err != nil {
		t.Fatalf("SeedFrom failed: %v", err)
	}

	// Verify .git/HEAD was preserved while .git/hooks was excluded.
	if _, err := os.Stat(filepath.Join(wm.WorkspaceDir, ".git", "HEAD")); err != nil {
		t.Fatalf("expected .git/HEAD to be preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wm.WorkspaceDir, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf("expected .git/hooks/pre-commit to be excluded from seeded workspace")
	}

	// Clean diff right after seed.
	diff, err := wm.DiffFiles()
	if err != nil {
		t.Fatalf("DiffFiles failed: %v", err)
	}
	if len(diff) != 0 {
		t.Fatalf("expected 0 diff files after clean seed, got %+v", diff)
	}

	// Modify, add, and delete files inside workspace.
	if err := os.WriteFile(filepath.Join(wm.WorkspaceDir, "README.md"), []byte("modified in sandbox\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wm.WorkspaceDir, "new.txt"), []byte("agent output\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(wm.WorkspaceDir, "src", "main.go")); err != nil {
		t.Fatal(err)
	}

	diff, err = wm.DiffFiles()
	if err != nil {
		t.Fatalf("DiffFiles after edits failed: %v", err)
	}
	gotStatus := map[string]string{}
	for _, c := range diff {
		gotStatus[c.Path] = c.Status
	}
	if gotStatus["README.md"] != "modified" || gotStatus["new.txt"] != "added" || gotStatus["src/main.go"] != "deleted" {
		t.Fatalf("unexpected diff statuses: %+v", gotStatus)
	}

	// Verify host seed directory was NEVER mutated.
	hostReadme, err := os.ReadFile(filepath.Join(seedDir, "README.md"))
	if err != nil || string(hostReadme) != "hello host\n" {
		t.Fatalf("host seed README.md mutated: %q (err=%v)", string(hostReadme), err)
	}
	if _, err := os.Stat(filepath.Join(seedDir, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("host seed unexpectedly contains new.txt")
	}
	if _, err := os.Stat(filepath.Join(seedDir, "src", "main.go")); err != nil {
		t.Fatalf("host seed src/main.go missing: %v", err)
	}

	// Checkpoint the modified state.
	ckptName, err := wm.Checkpoint("snap-v1")
	if err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}
	if ckptName != "snap-v1" {
		t.Fatalf("expected checkpoint name snap-v1, got %q", ckptName)
	}
	ckpts, err := wm.ListCheckpoints()
	if err != nil || !slices.Contains(ckpts, "snap-v1") {
		t.Fatalf("expected snap-v1 in checkpoints %v (err=%v)", ckpts, err)
	}

	// Reset back to clean seed.
	if err := wm.Reset(seedDir); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(wm.WorkspaceDir, "README.md"))
	if err != nil || string(data) != "hello host\n" {
		t.Fatalf("expected README.md reset to clean seed, got %q (err=%v)", string(data), err)
	}
	if _, err := os.Stat(filepath.Join(wm.WorkspaceDir, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected new.txt removed after Reset")
	}
	if _, err := os.Stat(filepath.Join(wm.WorkspaceDir, "src", "main.go")); err != nil {
		t.Fatalf("expected src/main.go restored after Reset: %v", err)
	}

	// Restore checkpoint snap-v1.
	if err := wm.Restore("snap-v1"); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	data, err = os.ReadFile(filepath.Join(wm.WorkspaceDir, "README.md"))
	if err != nil || string(data) != "modified in sandbox\n" {
		t.Fatalf("expected restored README.md, got %q (err=%v)", string(data), err)
	}
	data, err = os.ReadFile(filepath.Join(wm.WorkspaceDir, "new.txt"))
	if err != nil || string(data) != "agent output\n" {
		t.Fatalf("expected restored new.txt, got %q (err=%v)", string(data), err)
	}
	if _, err := os.Stat(filepath.Join(wm.WorkspaceDir, "src", "main.go")); !os.IsNotExist(err) {
		t.Fatalf("expected src/main.go absent after restoring snap-v1")
	}

	// Destroy cleans up completely.
	if err := wm.Destroy(); err != nil {
		t.Fatalf("Destroy failed: %v", err)
	}
	if _, err := os.Stat(wm.RootDir); !os.IsNotExist(err) {
		t.Fatalf("expected sandbox root removed after Destroy")
	}
}

func TestLandlockAvailable(t *testing.T) {
	ok, abi := LandlockAvailable()
	t.Logf("Landlock available=%v abi=%d", ok, abi)
	if ok && abi < 1 {
		t.Fatalf("expected abi >= 1 when landlock is available, got %d", abi)
	}
	if !ok && abi != 0 {
		t.Fatalf("expected abi == 0 when landlock is unavailable, got %d", abi)
	}
}

func TestLandlockRestrictSelfSubprocess(t *testing.T) {
	if os.Getenv("LOCKAI_TEST_LANDLOCK_HELPER") == "1" {
		roDir := os.Getenv("LOCKAI_LL_RO")
		rwDir := os.Getenv("LOCKAI_LL_RW")
		deniedDir := os.Getenv("LOCKAI_LL_DENIED")

		if err := RestrictSelf([]string{roDir}, []string{rwDir}); err != nil {
			t.Fatalf("RestrictSelf failed: %v", err)
		}
		if _, err := os.ReadFile(filepath.Join(roDir, "ok.txt")); err != nil {
			t.Fatalf("expected RO read to succeed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(rwDir, "out.txt"), []byte("ok"), 0o644); err != nil {
			t.Fatalf("expected RW write to succeed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(roDir, "blocked.txt"), []byte("nope"), 0o644); err == nil {
			t.Fatalf("expected write inside RO dir to be denied by Landlock")
		}
		if _, err := os.ReadFile(filepath.Join(deniedDir, "secret.txt")); err == nil {
			t.Fatalf("expected read outside allowed dirs to be denied by Landlock")
		}
		return
	}

	ok, _ := LandlockAvailable()
	if !ok {
		t.Skip("Landlock LSM not available on this kernel")
	}

	tmp := t.TempDir()
	roDir := filepath.Join(tmp, "ro")
	rwDir := filepath.Join(tmp, "rw")
	deniedDir := filepath.Join(tmp, "denied")
	for _, d := range []string{roDir, rwDir, deniedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(roDir, "ok.txt"), []byte("read-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deniedDir, "secret.txt"), []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestLandlockRestrictSelfSubprocess$")
	cmd.Env = append(os.Environ(),
		"LOCKAI_TEST_LANDLOCK_HELPER=1",
		"LOCKAI_LL_RO="+roDir,
		"LOCKAI_LL_RW="+rwDir,
		"LOCKAI_LL_DENIED="+deniedDir,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Landlock subprocess test failed: %v\n%s", err, string(out))
	}
}

func TestFirecrackerAndQemuConfigAndAvailability(t *testing.T) {
	tmp := t.TempDir()
	spec := SandboxSpec{
		ID:         "sb-vm-42",
		Name:       "proxmox-sandbox",
		StateDir:   tmp,
		CPUs:       4,
		MemoryMB:   1024,
		VsockCID:   42,
		KernelPath: "/var/lib/lockai/vmlinux",
		RootfsPath: "/var/lib/lockai/rootfs.ext4",
	}

	fc := NewFirecrackerDriver()
	ok, reason := fc.Available()
	t.Logf("Firecracker Available=%v (%s)", ok, reason)
	if reason == "" {
		t.Fatalf("expected non-empty availability reason for Firecracker")
	}

	fcCfg := fc.BuildVMConfig(spec, filepath.Join(tmp, "sb-vm-42", "workspace.ext4"))
	if fcCfg.MachineConfig.VCPUCount != 4 || fcCfg.MachineConfig.MemSizeMiB != 1024 {
		t.Fatalf("unexpected firecracker machine config: %+v", fcCfg.MachineConfig)
	}
	if fcCfg.Vsock.GuestCID != 42 {
		t.Fatalf("expected vsock guest CID 42, got %d", fcCfg.Vsock.GuestCID)
	}
	if !fcCfg.RootfsDrive.IsReadOnly || !fcCfg.RootfsDrive.IsRootDevice {
		t.Fatalf("expected read-only rootfs drive: %+v", fcCfg.RootfsDrive)
	}
	if fcCfg.WorkspaceDrv == nil || fcCfg.WorkspaceDrv.IsReadOnly {
		t.Fatalf("expected read-write workspace drive: %+v", fcCfg.WorkspaceDrv)
	}
	if !strings.Contains(fcCfg.BootSource.BootArgs, "lockai.broker=vsock://2:7701") {
		t.Fatalf("expected vsock broker boot arg, got %q", fcCfg.BootSource.BootArgs)
	}

	qm := NewQemuDriver()
	qOk, qReason := qm.Available()
	t.Logf("QEMU Available=%v (%s)", qOk, qReason)
	if qReason == "" {
		t.Fatalf("expected non-empty availability reason for QEMU")
	}

	qArgs := qm.BuildArgs(spec, filepath.Join(tmp, "sb-vm-42", "workspace"))
	joined := strings.Join(qArgs, " ")
	for _, mustContain := range []string{
		"-enable-kvm",
		"-cpu host",
		"-nographic",
		"-net none",
		"vhost-vsock-pci,guest-cid=42",
		"virtio-9p-pci,fsdev=ws0,mount_tag=workspace",
	} {
		if !strings.Contains(joined, mustContain) {
			t.Fatalf("expected QEMU args %q to contain %q", joined, mustContain)
		}
	}
}

func TestBwrapLiveIsolationAndSharedWorkspace(t *testing.T) {
	drv := NewBwrapDriver()
	ok, reason := drv.Available()
	if !ok {
		t.Skipf("bwrap not available on this host: %s", reason)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	seedDir := filepath.Join(tmp, "seed")
	stateDir := filepath.Join(tmp, "state")
	runDir := filepath.Join(stateDir, "sb-live-1", "run")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "seed.txt"), []byte("seed-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create a dummy lockctl executable on host to verify RO mount at /usr/local/bin/lockctl.
	lockctlPath := filepath.Join(tmp, "lockctl")
	if err := os.WriteFile(lockctlPath, []byte("#!/bin/sh\necho lockctl-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a real host Unix socket to verify broker bridging into /run/lockai/broker.sock.
	brokerSock := filepath.Join(runDir, "broker.sock")
	ln, err := net.Listen("unix", brokerSock)
	if err != nil {
		t.Fatalf("listen broker unix socket: %v", err)
	}
	defer ln.Close()

	spec := SandboxSpec{
		ID:            "sb-live-1",
		Name:          "live-test",
		Driver:        DriverBwrap,
		SeedDir:       seedDir,
		StateDir:      stateDir,
		BrokerSocket:  brokerSock,
		LockctlBinary: lockctlPath,
	}

	info, err := drv.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer drv.Destroy(ctx, info)
	t.Logf("bwrap sandbox booted in %dms", info.BootDurationMs)

	// 1. Verify workspace RW, LOCKAI_* env vars, lockctl RO mount, and /run/lockai/broker.sock presence.
	cmd1, err := drv.PrepareCommand(ctx, info, spec, CommandSpec{
		Args: []string{"/bin/sh", "-c", `
			set -e
			test "$(cat /workspace/seed.txt)" = "seed-content"
			echo "from-session-1" > /workspace/session1.txt
			echo "SB=$LOCKAI_SANDBOX_ID"
			echo "SID=$LOCKAI_SESSION_ID"
			echo "AGENT=$LOCKAI_AGENT_NAME"
			echo "BROKER=$LOCKAI_BROKER"
			echo "HOME=$HOME"
			test -S /run/lockai/broker.sock
			/usr/local/bin/lockctl
			if touch /usr/local/bin/evil 2>/dev/null; then
				echo "ERR_WRITABLE_LOCKCTL_DIR"
				exit 1
			fi
		`},
		SessionID: "sess-1",
		AgentName: "coder",
	})
	if err != nil {
		t.Fatalf("PrepareCommand 1 failed: %v", err)
	}
	out1, err := cmd1.CombinedOutput()
	if err != nil {
		t.Fatalf("sandbox command 1 failed: %v\noutput:\n%s", err, string(out1))
	}
	s1 := string(out1)
	for _, want := range []string{
		"SB=sb-live-1",
		"SID=sess-1",
		"AGENT=coder",
		"BROKER=/run/lockai/broker.sock",
		"HOME=/workspace",
		"lockctl-ok",
	} {
		if !strings.Contains(s1, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, s1)
		}
	}

	// 2. Verify host $HOME is NOT visible inside sandbox.
	hostHome, err := os.UserHomeDir()
	if err == nil && hostHome != "" && hostHome != "/workspace" {
		cmdHome, err := drv.PrepareCommand(ctx, info, spec, CommandSpec{
			Args: []string{"/bin/sh", "-c", `test ! -e "$1"` , "--", hostHome},
		})
		if err != nil {
			t.Fatalf("PrepareCommand hostHome check failed: %v", err)
		}
		if out, err := cmdHome.CombinedOutput(); err != nil {
			t.Fatalf("host HOME %q appears visible inside sandbox: %v (%s)", hostHome, err, string(out))
		}
	}

	// 3. Verify outbound network is completely isolated (--unshare-net).
	// Inside an isolated network namespace with no external interfaces, /proc/net/route has no routes
	// and an attempted outbound TCP connection fails immediately.
	cmdNet, err := drv.PrepareCommand(ctx, info, spec, CommandSpec{
		Args: []string{"/bin/sh", "-c", `
			routes=$(awk 'NR>1 {count++} END {print count+0}' /proc/net/route)
			echo "ROUTES=$routes"
			test "$routes" -eq 0
			if [ -x /bin/bash ]; then
				if /bin/bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; then
					echo "ERR_OUTBOUND_NET_REACHABLE"
					exit 1
				fi
			fi
		`},
	})
	if err != nil {
		t.Fatalf("PrepareCommand net check failed: %v", err)
	}
	outNet, err := cmdNet.CombinedOutput()
	if err != nil {
		t.Fatalf("expected zero network routes inside --unshare-net sandbox: %v\noutput:\n%s", err, string(outNet))
	}

	// 4. Verify two concurrent commands inside the SAME sandbox see each other's files in /workspace.
	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		c, err := drv.PrepareCommand(ctx, info, spec, CommandSpec{
			Args: []string{"/bin/sh", "-c", `
				echo "hello-from-A" > /workspace/from_a.txt
				i=0
				while [ ! -f /workspace/from_b.txt ] && [ $i -lt 50 ]; do
					sleep 0.05
					i=$((i+1))
				done
				test "$(cat /workspace/from_b.txt)" = "hello-from-B"
			`},
			SessionID: "sess-a",
			AgentName: "agent-a",
		})
		if err != nil {
			errCh <- err
			return
		}
		if out, err := c.CombinedOutput(); err != nil {
			errCh <- &execErr{label: "agent-a", err: err, out: string(out)}
		}
	}()

	go func() {
		defer wg.Done()
		c, err := drv.PrepareCommand(ctx, info, spec, CommandSpec{
			Args: []string{"/bin/sh", "-c", `
				echo "hello-from-B" > /workspace/from_b.txt
				i=0
				while [ ! -f /workspace/from_a.txt ] && [ $i -lt 50 ]; do
					sleep 0.05
					i=$((i+1))
				done
				test "$(cat /workspace/from_a.txt)" = "hello-from-A"
			`},
			SessionID: "sess-b",
			AgentName: "agent-b",
		})
		if err != nil {
			errCh <- err
			return
		}
		if out, err := c.CombinedOutput(); err != nil {
			errCh <- &execErr{label: "agent-b", err: err, out: string(out)}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent shared-workspace check failed: %v", err)
	}

	// Verify host seed directory remained untouched.
	if _, err := os.Stat(filepath.Join(seedDir, "from_a.txt")); !os.IsNotExist(err) {
		t.Fatalf("host seed directory was unexpectedly modified")
	}

	// Verify SelectDriver auto-selects bwrap cleanly on this host.
	selected, err := SelectDriver("")
	if err != nil {
		t.Fatalf("SelectDriver auto failed: %v", err)
	}
	if selected.Kind() != DriverBwrap {
		t.Logf("auto-selected driver: %s", selected.Kind())
	}
}

type execErr struct {
	label string
	err   error
	out   string
}

func (e *execErr) Error() string {
	return e.label + ": " + e.err.Error() + " output=" + e.out
}

func TestWorkspaceChainedRelativeSymlinkEscapeBlocked(t *testing.T) {
	tmp := t.TempDir()
	seedDir := filepath.Join(tmp, "seed")
	stateDir := filepath.Join(tmp, "state")

	// 1. SeedFrom: d/b -> .., d/e1 -> b/.. (escapes root via chained relative symlink)
	// plus a harmless internal symlink d/safe -> ../good.txt.
	if err := os.MkdirAll(filepath.Join(seedDir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "good.txt"), []byte("good"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(seedDir, "d", "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b/..", filepath.Join(seedDir, "d", "e1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../good.txt", filepath.Join(seedDir, "d", "safe")); err != nil {
		t.Fatal(err)
	}

	wm := NewWorkspaceManager(stateDir, "sb-symlink-1")
	if err := wm.SeedFrom(seedDir); err != nil {
		t.Fatalf("SeedFrom failed: %v", err)
	}

	// Escaping chained symlink d/e1 MUST NOT exist in workspace.
	if _, err := os.Lstat(filepath.Join(wm.WorkspaceDir, "d", "e1")); !os.IsNotExist(err) {
		t.Fatalf("expected chained escaping symlink d/e1 to be blocked in SeedFrom, got err=%v", err)
	}
	// Safe internal symlink d/safe MUST still work.
	if data, err := os.ReadFile(filepath.Join(wm.WorkspaceDir, "d", "safe")); err != nil || string(data) != "good" {
		t.Fatalf("expected safe internal symlink d/safe to resolve to good.txt, got %q err=%v", string(data), err)
	}

	// 2. Checkpoint: simulate a rogue agent creating d/e1 -> b/.. and a FIFO inside /workspace.
	if err := os.Symlink("b/..", filepath.Join(wm.WorkspaceDir, "d", "e1")); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(wm.WorkspaceDir, "rogue.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}

	// DiffFiles must skip FIFO cleanly without hanging.
	if _, err := wm.DiffFiles(); err != nil {
		t.Fatalf("DiffFiles failed with FIFO present: %v", err)
	}

	ckptName, err := wm.Checkpoint("with-chained")
	if err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}

	// Verify neither d/e1 nor rogue.fifo made it into the checkpoint tar.
	tarFile, err := os.Open(filepath.Join(wm.CheckpointsDir, ckptName+".tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer tarFile.Close()
	tr := tar.NewReader(tarFile)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == "d/e1" {
			t.Fatalf("chained escaping symlink d/e1 was unexpectedly archived in Checkpoint")
		}
		if hdr.Name == "rogue.fifo" {
			t.Fatalf("FIFO rogue.fifo was unexpectedly archived in Checkpoint")
		}
	}

	// 3. Restore: craft a malicious checkpoint tar containing d/b -> .. and d/e1 -> b/..
	// Restore MUST reject it AND leave existing workspace files intact (never wipe before validation).
	if err := os.WriteFile(filepath.Join(wm.WorkspaceDir, "precious.txt"), []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}

	maliciousPath := filepath.Join(wm.CheckpointsDir, "evil.tar")
	mf, err := os.Create(maliciousPath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(mf)
	for _, hdr := range []*tar.Header{
		{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "d/b", Typeflag: tar.TypeSymlink, Linkname: "..", Mode: 0o777},
		{Name: "d/e1", Typeflag: tar.TypeSymlink, Linkname: "b/..", Mode: 0o777},
	} {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := mf.Close(); err != nil {
		t.Fatal(err)
	}

	if err := wm.Restore("evil"); err == nil {
		t.Fatalf("expected Restore to reject chained relative symlink escape tar")
	}
	// Precious workspace file must still exist because archive validation runs before clearDirContents.
	got, err := os.ReadFile(filepath.Join(wm.WorkspaceDir, "precious.txt"))
	if err != nil || string(got) != "keep-me" {
		t.Fatalf("expected existing workspace preserved after rejected Restore, got %q err=%v", string(got), err)
	}
}

func TestBwrapFailClosedAndPathValidation(t *testing.T) {
	drv := NewBwrapDriver()
	if drv.binaryPath() == "" {
		drv.Binary = "/bin/true"
	}

	tmp := t.TempDir()
	info := &SandboxInfo{
		ID:           "sb-val-1",
		WorkspaceDir: filepath.Join(tmp, "ws"),
	}

	// 1. Fail-closed when UseSeccomp=true and ShimBinary is missing.
	_, err := drv.PrepareCommand(context.Background(), info, SandboxSpec{
		ID:         "sb-val-1",
		StateDir:   tmp,
		UseSeccomp: true,
		ShimBinary: filepath.Join(tmp, "nonexistent-locksh-shim"),
	}, CommandSpec{Args: []string{"/bin/true"}})
	if err == nil {
		t.Fatalf("expected fail-closed error when UseSeccomp=true and ShimBinary is missing")
	}

	// Also fail-closed in Create when UseLandlock=true and ShimBinary is empty.
	_, err = drv.Create(context.Background(), SandboxSpec{
		ID:          "sb-val-2",
		StateDir:    tmp,
		UseLandlock: true,
		ShimBinary:  "",
	})
	if err == nil {
		t.Fatalf("expected fail-closed error in Create when UseLandlock=true and ShimBinary is empty")
	}

	// 2. Reject invalid WorkDir (relative, leading dash, control chars).
	for _, badWorkDir := range []string{"relative/dir", "-evil", "/workspace/bad\x00dir", "/workspace/bad\ndir"} {
		_, err := drv.PrepareCommand(context.Background(), info, SandboxSpec{
			ID:       "sb-val-1",
			StateDir: tmp,
		}, CommandSpec{
			Args:    []string{"/bin/true"},
			WorkDir: badWorkDir,
		})
		if err == nil {
			t.Fatalf("expected error for invalid WorkDir %q", badWorkDir)
		}
	}

	// 3. Reject ReadOnlyMounts targeting reserved paths.
	for _, reserved := range []string{"/usr/local/bin", "/usr/local/bin/evil", "/run/lockai", "/run/lockai/broker.sock", "/proc", "/dev", "/workspace", "/"} {
		_, err := drv.PrepareCommand(context.Background(), info, SandboxSpec{
			ID:       "sb-val-1",
			StateDir: tmp,
			ReadOnlyMounts: []Mount{
				{Source: tmp, Target: reserved, ReadOnly: true},
			},
		}, CommandSpec{Args: []string{"/bin/true"}})
		if err == nil {
			t.Fatalf("expected error for reserved ReadOnlyMount target %q", reserved)
		}
	}
}

func TestBwrapLiveHardenedWithShimAndReadOnlyBrokerDir(t *testing.T) {
	drv := NewBwrapDriver()
	ok, reason := drv.Available()
	if !ok {
		t.Skipf("bwrap not available on this host: %s", reason)
	}

	// Locate compiled locksh-shim binary.
	shimCandidates := []string{
		filepath.Join("..", "..", "bin", "locksh-shim"),
		filepath.Join("..", "..", "rust", "locksh-shim", "target", "release", "locksh-shim"),
	}
	var shimBin string
	for _, c := range shimCandidates {
		if abs, err := filepath.Abs(c); err == nil && fileExists(abs) {
			shimBin = abs
			break
		}
	}
	if shimBin == "" {
		t.Skip("locksh-shim binary not built")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	runDir := filepath.Join(stateDir, "sb-hardened-1", "run")
	extraRODir := filepath.Join(tmp, "extra-ro")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(extraRODir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extraRODir, "data.txt"), []byte("ro-mount-ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Start a real AF_UNIX server on broker.sock that replies "PONG" when a sandboxed client connects.
	brokerSock := filepath.Join(runDir, "broker.sock")
	ln, err := net.Listen("unix", brokerSock)
	if err != nil {
		t.Fatalf("listen broker.sock: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("PONG"))
			_ = conn.Close()
		}
	}()

	llOK, _ := LandlockAvailable()
	spec := SandboxSpec{
		ID:           "sb-hardened-1",
		Name:         "hardened-live",
		Driver:       DriverBwrap,
		StateDir:     stateDir,
		BrokerSocket: brokerSock,
		ShimBinary:   shimBin,
		UseSeccomp:   true,
		UseLandlock:  llOK,
		ReadOnlyMounts: []Mount{
			{Source: extraRODir, Target: "/mnt/extra", ReadOnly: true},
		},
	}

	info, err := drv.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create hardened sandbox failed: %v", err)
	}
	defer drv.Destroy(ctx, info)

	// Verify inside live bwrap + locksh-shim:
	// 1. /run/lockai is read-only: creating a file AND unlinking broker.sock BOTH fail with EROFS!
	// 2. AF_UNIX connect to /run/lockai/broker.sock SUCCEEDS and receives "PONG"!
	// 3. AF_INET and AF_NETLINK sockets fail with EPERM!
	// 4. unshare(CLONE_NEWUSER) fails with EPERM!
	// 5. Dynamic --ro ReadOnlyMount (/mnt/extra/data.txt) is readable under Landlock!
	pyCheck := `
import ctypes, errno, os, socket

# 1. Verify /run/lockai is read-only (EROFS on create and unlink)
try:
    with open('/run/lockai/stash.txt', 'w') as f:
        f.write('evil')
    raise AssertionError('unexpectedly created file in /run/lockai')
except OSError as e:
    assert e.errno == errno.EROFS, f'expected EROFS creating file in /run/lockai, got {e}'

try:
    os.unlink('/run/lockai/broker.sock')
    raise AssertionError('unexpectedly unlinked /run/lockai/broker.sock')
except OSError as e:
    assert e.errno == errno.EROFS, f'expected EROFS unlinking broker.sock, got {e}'

# 2. Verify AF_UNIX connect to /run/lockai/broker.sock SUCCEEDS on --ro-bind!
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/run/lockai/broker.sock')
reply = s.recv(16)
s.close()
assert reply == b'PONG', f'unexpected broker reply: {reply!r}'

# 3. Verify AF_INET and AF_NETLINK fail with EPERM
for fam, stype, name in [
    (socket.AF_INET, socket.SOCK_STREAM, 'AF_INET'),
    (socket.AF_NETLINK, socket.SOCK_RAW, 'AF_NETLINK'),
]:
    try:
        socket.socket(fam, stype)
        raise AssertionError(f'{name} unexpectedly succeeded')
    except PermissionError as e:
        assert e.errno == errno.EPERM, f'{name} errno={e.errno}'

# 4. Verify unshare(CLONE_NEWUSER) fails with EPERM
libc = ctypes.CDLL('libc.so.6', use_errno=True)
rc = libc.unshare(0x10000000)
err = ctypes.get_errno()
assert rc == -1 and err == errno.EPERM, f'unshare rc={rc}, err={err}'

# 5. Verify dynamic ReadOnlyMount is readable
with open('/mnt/extra/data.txt', 'r') as f:
    assert f.read() == 'ro-mount-ok'

print('HARDENED_BWRAP_OK')
`
	cmd, err := drv.PrepareCommand(ctx, info, spec, CommandSpec{
		Args:      []string{"python3", "-c", pyCheck},
		SessionID: "sess-hardened",
		AgentName: "adversary",
	})
	if err != nil {
		t.Fatalf("PrepareCommand hardened failed: %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hardened bwrap+shim adversarial test failed: %v\noutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "HARDENED_BWRAP_OK") {
		t.Fatalf("expected HARDENED_BWRAP_OK, got:\n%s", string(out))
	}
}

func TestBwrapSessionTokenInjectionAndProtection(t *testing.T) {
	const secretTok = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

	specCmd := CommandSpec{
		Args:         []string{"/bin/true"},
		SessionID:    "sess-1",
		AgentName:    "coder",
		Role:         "coder",
		SessionToken: secretTok,
		Env: map[string]string{
			"LOCKAI_SESSION_TOKEN": "attacker-override-cmd",
		},
	}

	// 1. SessionToken MUST NEVER serialize to JSON!
	raw, err := json.Marshal(specCmd)
	if err != nil {
		t.Fatalf("json.Marshal(CommandSpec): %v", err)
	}
	if strings.Contains(string(raw), secretTok) {
		t.Fatalf("CRITICAL: CommandSpec.SessionToken leaked into JSON: %s", string(raw))
	}

	// 2. BuildArgs injects --setenv LOCKAI_SESSION_TOKEN <secretTok> and blocks ExtraEnv/cmd.Env overrides!
	drv := NewBwrapDriver()
	if drv.binaryPath() == "" {
		drv.Binary = "/bin/true"
	}
	args := drv.BuildArgs(
		&SandboxInfo{ID: "sb-tok", WorkspaceDir: t.TempDir()},
		SandboxSpec{
			ID:       "sb-tok",
			StateDir: t.TempDir(),
			ExtraEnv: map[string]string{
				"LOCKAI_SESSION_TOKEN": "attacker-override-extra",
			},
		},
		specCmd,
	)

	foundTok := ""
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--setenv" && args[i+1] == "LOCKAI_SESSION_TOKEN" {
			foundTok = args[i+2]
		}
	}
	if foundTok != secretTok {
		t.Fatalf("expected --setenv LOCKAI_SESSION_TOKEN %q, got %q", secretTok, foundTok)
	}
}

func TestBwrapBuildArgsResourceLimits(t *testing.T) {
	drv := NewBwrapDriver()
	if drv.binaryPath() == "" {
		drv.Binary = "/bin/true"
	}

	tmp := t.TempDir()
	fakeShim := filepath.Join(tmp, "locksh-shim")
	if err := os.WriteFile(fakeShim, []byte("dummy-shim"), 0o644); err != nil {
		t.Fatal(err)
	}
	info := &SandboxInfo{ID: "sb-rlim", WorkspaceDir: filepath.Join(tmp, "ws")}

	// 1. All zero -> no resource limit flags emitted.
	argsZero := drv.BuildArgs(info, SandboxSpec{
		ID:         "sb-rlim",
		StateDir:   tmp,
		ShimBinary: fakeShim,
	}, CommandSpec{Args: []string{"/bin/true"}})
	joinedZero := strings.Join(argsZero, " ")
	for _, flag := range []string{"--max-fsize-mb", "--max-procs", "--max-cpu-sec"} {
		if strings.Contains(joinedZero, flag) {
			t.Fatalf("unexpected %s in args when unset: %s", flag, joinedZero)
		}
	}

	// 2. MaxProcesses < 32 is omitted so runtimes don't starve, while MaxFileSizeMB & MaxCPUSec are forwarded.
	argsLowProcs := drv.BuildArgs(info, SandboxSpec{
		ID:            "sb-rlim",
		StateDir:      tmp,
		ShimBinary:    fakeShim,
		MaxFileSizeMB: 512,
		MaxProcesses:  16,
		MaxCPUSec:     120,
	}, CommandSpec{Args: []string{"/bin/true"}})
	joinedLow := strings.Join(argsLowProcs, " ")
	if !strings.Contains(joinedLow, "--max-fsize-mb 512") {
		t.Fatalf("expected --max-fsize-mb 512 in %s", joinedLow)
	}
	if strings.Contains(joinedLow, "--max-procs") {
		t.Fatalf("expected --max-procs omitted when MaxProcesses < 32, got %s", joinedLow)
	}
	if !strings.Contains(joinedLow, "--max-cpu-sec 120") {
		t.Fatalf("expected --max-cpu-sec 120 in %s", joinedLow)
	}

	// 3. MaxProcesses >= 32 is forwarded cleanly.
	argsAll := drv.BuildArgs(info, SandboxSpec{
		ID:            "sb-rlim",
		StateDir:      tmp,
		ShimBinary:    fakeShim,
		MaxFileSizeMB: 1024,
		MaxProcesses:  256,
		MaxCPUSec:     300,
	}, CommandSpec{Args: []string{"/bin/true"}})
	joinedAll := strings.Join(argsAll, " ")
	for _, want := range []string{"--max-fsize-mb 1024", "--max-procs 256", "--max-cpu-sec 300"} {
		if !strings.Contains(joinedAll, want) {
			t.Fatalf("expected %q in args: %s", want, joinedAll)
		}
	}
}

func TestBwrapReadOnlyWorkspaceArg(t *testing.T) {
	drv := NewBwrapDriver()
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	fakeShim := filepath.Join(tmp, "locksh-shim")
	_ = os.WriteFile(fakeShim, []byte("#!/bin/sh\n"), 0o755)
	info := &SandboxInfo{ID: "sb-ro", WorkspaceDir: ws}
	spec := SandboxSpec{
		ID:          "sb-ro",
		StateDir:    tmp,
		ShimBinary:  fakeShim,
		UseLandlock: true,
	}

	roArgs := strings.Join(drv.BuildArgs(info, spec, CommandSpec{
		Args:              []string{"/bin/true"},
		ReadOnlyWorkspace: true,
	}), " ")
	if !strings.Contains(roArgs, "--ro-bind "+ws+" /workspace") {
		t.Fatalf("expected --ro-bind for ReadOnlyWorkspace=true, got: %s", roArgs)
	}
	if !strings.Contains(roArgs, "--ro /workspace") {
		t.Fatalf("expected Landlock --ro /workspace for ReadOnlyWorkspace=true, got: %s", roArgs)
	}

	rwArgs := strings.Join(drv.BuildArgs(info, spec, CommandSpec{
		Args:              []string{"/bin/true"},
		ReadOnlyWorkspace: false,
	}), " ")
	if !strings.Contains(rwArgs, "--bind "+ws+" /workspace") {
		t.Fatalf("expected --bind for ReadOnlyWorkspace=false, got: %s", rwArgs)
	}
	if !strings.Contains(rwArgs, "--rw /workspace") {
		t.Fatalf("expected Landlock --rw /workspace for ReadOnlyWorkspace=false, got: %s", rwArgs)
	}
}

func TestSecurityRound2BwrapMountAncestorsAndEnvFiltering(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. ReadOnlyMounts MUST reject reserved paths AND any ancestor of a reserved path.
	for _, badTarget := range []string{"/", "/usr", "/usr/local", "/usr/local/bin", "/etc", "/run", "/tmp", "/workspace"} {
		err := validateSpecAndCommand(SandboxSpec{
			ID:             "sb-mnt",
			ReadOnlyMounts: []Mount{{Source: srcDir, Target: badTarget, ReadOnly: true}},
		}, CommandSpec{Args: []string{"/bin/true"}})
		if err == nil {
			t.Fatalf("expected ReadOnlyMount target %q rejected", badTarget)
		}
	}
	// A safe non-reserved mount target like /data/ref is still permitted.
	if err := validateSpecAndCommand(SandboxSpec{
		ID:             "sb-mnt",
		ReadOnlyMounts: []Mount{{Source: srcDir, Target: "/data/ref", ReadOnly: true}},
	}, CommandSpec{Args: []string{"/bin/true"}}); err != nil {
		t.Fatalf("expected safe ReadOnlyMount /data/ref accepted, got %v", err)
	}

	// 2. Dynamic linker, glibc, shell injection, and protected LOCKAI_* env vars MUST be stripped.
	drv := NewBwrapDriver()
	ws := filepath.Join(tmp, "ws")
	info := &SandboxInfo{ID: "sb-env", WorkspaceDir: ws}
	args := drv.BuildArgs(info, SandboxSpec{
		ID:       "sb-env",
		StateDir: tmp,
		ExtraEnv: map[string]string{
			"LD_PRELOAD":       "/workspace/evil.so",
			"LD_LIBRARY_PATH":  "/workspace/lib",
			"GCONV_PATH":       "/workspace/gconv",
			"BASH_ENV":         "/workspace/pwn.sh",
			"TMPDIR":           "/etc",
			"LOCKAI_ROLE":      "admin",
			"LOCKAI_LANDLOCK":  "0",
			"SAFE_USER_OPTION": "hello",
		},
	}, CommandSpec{
		Args: []string{"/bin/true"},
		Env: map[string]string{
			"LD_AUDIT":          "/workspace/audit.so",
			"LOCKAI_SESSION_ID": "forged",
		},
		SessionID: "real-sess",
		Role:      "coder",
	})
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{
		"--setenv LD_PRELOAD",
		"--setenv LD_LIBRARY_PATH",
		"--setenv LD_AUDIT",
		"--setenv GCONV_PATH",
		"--setenv BASH_ENV",
		"--setenv TMPDIR /etc",
		"--setenv LOCKAI_ROLE admin",
		"--setenv LOCKAI_LANDLOCK",
		"--setenv LOCKAI_SESSION_ID forged",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("forbidden env injection %q present in bwrap args: %s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "--setenv SAFE_USER_OPTION hello") {
		t.Fatalf("expected SAFE_USER_OPTION preserved in bwrap args: %s", joined)
	}
}

func TestSecurityRound3StrictLandlockProxySkipVMMHardeningAndWorkspacePerms(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	runDir := filepath.Join(tmp, "sb-r3", "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	brokerSock := filepath.Join(runDir, "broker.sock")
	proxySock := filepath.Join(runDir, "proxy.sock")
	_ = os.WriteFile(brokerSock, []byte{}, 0o600)
	_ = os.WriteFile(proxySock, []byte{}, 0o600)
	fakeShim := filepath.Join(tmp, "locksh-shim")
	_ = os.WriteFile(fakeShim, []byte("#!/bin/sh\n"), 0o755)

	drv := NewBwrapDriver()
	info := &SandboxInfo{ID: "sb-r3", WorkspaceDir: ws}
	spec := SandboxSpec{
		ID:           "sb-r3",
		StateDir:     tmp,
		BrokerSocket: brokerSock,
		ProxySocket:  proxySock,
		ShimBinary:   fakeShim,
		UseLandlock:  true,
	}

	// 1. UseLandlock passes --strict-landlock, and DisableProxy skips mounting proxy.sock & LOCKAI_PROXY_SOCK.
	noProxyArgs := strings.Join(drv.BuildArgs(info, spec, CommandSpec{
		Args:         []string{"/bin/true"},
		DisableProxy: true,
	}), " ")
	if !strings.Contains(noProxyArgs, "--strict-landlock") {
		t.Fatalf("expected --strict-landlock when UseLandlock=true, got: %s", noProxyArgs)
	}
	if strings.Contains(noProxyArgs, "proxy.sock") || strings.Contains(noProxyArgs, "LOCKAI_PROXY_SOCK") {
		t.Fatalf("expected proxy.sock and LOCKAI_PROXY_SOCK omitted when DisableProxy=true, got: %s", noProxyArgs)
	}
	if strings.Contains(noProxyArgs, "--ro-bind "+runDir+" /run/lockai") {
		t.Fatalf("expected whole runDir NOT bind-mounted when proxy.sock is sibling and DisableProxy=true, got: %s", noProxyArgs)
	}

	// 2. QEMU and Firecracker reject invalid sandbox IDs and QEMU rejects comma/control-char paths.
	qm := NewQemuDriver()
	if _, err := qm.Create(context.Background(), SandboxSpec{ID: "bad id;rm", StateDir: tmp}); err == nil {
		t.Fatalf("expected QemuDriver.Create to reject invalid sandbox ID")
	}
	if _, err := qm.Create(context.Background(), SandboxSpec{
		ID:         "sb-ok-1",
		StateDir:   tmp,
		KernelPath: "/tmp/vmlinux,evil=1",
		RootfsPath: "/tmp/rootfs.ext4",
	}); err == nil {
		t.Fatalf("expected QemuDriver.Create to reject comma in KernelPath")
	}
	fc := NewFirecrackerDriver()
	if _, err := fc.Create(context.Background(), SandboxSpec{ID: "../escape", StateDir: tmp}); err == nil {
		t.Fatalf("expected FirecrackerDriver.Create to reject invalid sandbox ID")
	}

	// BuildArgs escapes commas and uses custom VsockPort.
	qArgs := strings.Join(qm.BuildArgs(SandboxSpec{
		ID:         "sb-ok-2",
		StateDir:   tmp,
		VsockCID:   5,
		VsockPort:  7705,
		KernelPath: "/tmp/vmlinux",
		RootfsPath: "/tmp/a,b.ext4",
	}, "/tmp/ws,dir"), " ")
	if !strings.Contains(qArgs, "lockai.broker=vsock://2:7705") {
		t.Fatalf("expected custom VsockPort 7705 in QEMU cmdline, got: %s", qArgs)
	}
	if !strings.Contains(qArgs, "file=/tmp/a,,b.ext4") || !strings.Contains(qArgs, "path=/tmp/ws,,dir") {
		t.Fatalf("expected commas escaped in QEMU BuildArgs, got: %s", qArgs)
	}

	// 3. WorkspaceManager.Init creates workspace and checkpoints dirs with 0700 permissions.
	wm := NewWorkspaceManager(tmp, "sb-perms")
	if err := wm.Init(); err != nil {
		t.Fatalf("wm.Init: %v", err)
	}
	for _, dir := range []string{wm.WorkspaceDir, wm.CheckpointsDir} {
		st, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if perm := st.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected 0700 permissions on %s, got %04o", dir, perm)
		}
	}
}

func TestSecurityRound4ConfiguredMissingShimFailsClosed(t *testing.T) {
	drv := NewBwrapDriver()
	if drv.binaryPath() == "" {
		drv.Binary = "/bin/true"
	}

	tmp := t.TempDir()
	info := &SandboxInfo{ID: "sb-r4-shim", WorkspaceDir: filepath.Join(tmp, "ws")}
	missingShim := filepath.Join(tmp, "missing-locksh-shim")

	// Configured ShimBinary that does not exist MUST fail closed even when UseSeccomp=false & UseLandlock=false.
	if _, err := drv.PrepareCommand(context.Background(), info, SandboxSpec{
		ID:         "sb-r4-shim",
		StateDir:   tmp,
		ShimBinary: missingShim,
	}, CommandSpec{Args: []string{"/bin/true"}}); err == nil {
		t.Fatalf("expected fail-closed error when configured ShimBinary does not exist and AllowNoShim=false")
	}

	// Explicit AllowNoShim=true permits unshimmed execution when neither UseSeccomp nor UseLandlock is requested.
	if _, err := drv.PrepareCommand(context.Background(), info, SandboxSpec{
		ID:          "sb-r4-shim",
		StateDir:    tmp,
		ShimBinary:  missingShim,
		AllowNoShim: true,
	}, CommandSpec{Args: []string{"/bin/true"}}); err != nil {
		t.Fatalf("expected AllowNoShim=true to permit unshimmed execution when UseSeccomp/UseLandlock are false, got %v", err)
	}

	// Even with AllowNoShim=true, requesting UseSeccomp=true or UseLandlock=true MUST still fail closed.
	if _, err := drv.PrepareCommand(context.Background(), info, SandboxSpec{
		ID:          "sb-r4-shim",
		StateDir:    tmp,
		ShimBinary:  missingShim,
		UseSeccomp:  true,
		AllowNoShim: true,
	}, CommandSpec{Args: []string{"/bin/true"}}); err == nil {
		t.Fatalf("expected fail-closed error when UseSeccomp=true even if AllowNoShim=true")
	}
}

func TestSecurityRound5WorkspaceFIFODoesNotHang(t *testing.T) {
	tmp := t.TempDir()
	seedDir := filepath.Join(tmp, "seed")
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(filepath.Join(seedDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "ok.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	wm := NewWorkspaceManager(stateDir, "sb-r5-fifo")
	if err := wm.SeedFrom(seedDir); err != nil {
		t.Fatalf("SeedFrom: %v", err)
	}

	// Place FIFOs at top-level and nested paths inside the workspace.
	topFIFO := filepath.Join(wm.WorkspaceDir, "evil.fifo")
	nestedFIFO := filepath.Join(wm.WorkspaceDir, "sub", "dir.fifo")
	if err := syscall.Mkfifo(topFIFO, 0o600); err != nil {
		t.Fatalf("Mkfifo top: %v", err)
	}
	if err := syscall.Mkfifo(nestedFIFO, 0o600); err != nil {
		t.Fatalf("Mkfifo nested: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wm.WorkspaceDir, "added.txt"), []byte("safe\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	runWithTimeout := func(name string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s failed: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("CRITICAL: %s hung on workspace FIFO", name)
		}
	}

	runWithTimeout("DiffFiles", func() error {
		changes, err := wm.DiffFiles()
		if err != nil {
			return err
		}
		foundAdded := false
		for _, c := range changes {
			if c.Path == "added.txt" && c.Status == "added" {
				foundAdded = true
			}
			if strings.HasSuffix(c.Path, ".fifo") {
				t.Errorf("FIFO %q should be skipped by DiffFiles", c.Path)
			}
		}
		if !foundAdded {
			t.Errorf("expected added.txt in DiffFiles output, got %+v", changes)
		}
		return nil
	})

	runWithTimeout("Checkpoint", func() error {
		_, err := wm.Checkpoint("fifo-safe")
		return err
	})

	// Directly verify non-blocking directory helpers reject a FIFO at a directory path
	// immediately instead of blocking for a FIFO writer.
	runWithTimeout("non-blocking dir helpers on FIFO", func() error {
		wsRoot, err := os.OpenRoot(wm.WorkspaceDir)
		if err != nil {
			return err
		}
		defer wsRoot.Close()

		if f, err := openRootDirNonBlocking(wsRoot, "evil.fifo"); err == nil {
			_ = f.Close()
			t.Errorf("expected openRootDirNonBlocking on FIFO to fail")
		}
		if _, err := rootReadlink(wsRoot, "evil.fifo/child"); err == nil {
			t.Errorf("expected rootReadlink with FIFO parent to fail")
		}
		if err := rootSymlink(wsRoot, "ok.txt", "evil.fifo/child"); err == nil {
			t.Errorf("expected rootSymlink with FIFO parent to fail")
		}
		return nil
	})

	runWithTimeout("Reset", func() error {
		return wm.Reset(seedDir)
	})
}
