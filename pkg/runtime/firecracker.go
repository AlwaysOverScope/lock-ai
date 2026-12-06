package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	// DefaultFirecrackerGuestExecPort is the guest vsock port served by lockai-guest-agent inside MicroVMs.
	DefaultFirecrackerGuestExecPort uint32 = 7702
)

// FirecrackerBootSource maps to PUT /boot-source.
type FirecrackerBootSource struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args,omitempty"`
	InitrdPath      string `json:"initrd_path,omitempty"`
}

// FirecrackerDrive maps to PUT /drives/{drive_id}.
type FirecrackerDrive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
}

// FirecrackerMachineConfig maps to PUT /machine-config.
type FirecrackerMachineConfig struct {
	VCPUCount  int  `json:"vcpu_count"`
	MemSizeMiB int  `json:"mem_size_mib"`
	SMT        bool `json:"smt"`
}

// FirecrackerVsockConfig maps to PUT /vsock.
type FirecrackerVsockConfig struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

// FirecrackerAction maps to PUT /actions.
type FirecrackerAction struct {
	ActionType string `json:"action_type"`
}

// FirecrackerVMState maps to PATCH /vm.
type FirecrackerVMState struct {
	State string `json:"state"` // "Paused" or "Resumed"
}

// FirecrackerSnapshotCreate maps to PUT /snapshot/create.
type FirecrackerSnapshotCreate struct {
	SnapshotType string `json:"snapshot_type"` // "Full" or "Diff"
	SnapshotPath string `json:"snapshot_path"`
	MemFilePath  string `json:"mem_file_path"`
}

// FirecrackerSnapshotLoad maps to PUT /snapshot/load.
type FirecrackerSnapshotLoad struct {
	SnapshotPath        string `json:"snapshot_path"`
	MemFilePath         string `json:"mem_file_path"`
	EnableDiffSnapshots bool   `json:"enable_diff_snapshots,omitempty"`
	ResumeVM            bool   `json:"resume_vm,omitempty"`
}

// FirecrackerConfig aggregates the full Firecracker MicroVM configuration.
// Crucially, it configures ZERO network interfaces (no virtio-net) — only virtio-vsock.
type FirecrackerConfig struct {
	BootSource    FirecrackerBootSource    `json:"boot-source"`
	MachineConfig FirecrackerMachineConfig `json:"machine-config"`
	RootfsDrive   FirecrackerDrive         `json:"rootfs_drive"`
	WorkspaceDrv  *FirecrackerDrive        `json:"workspace_drive,omitempty"`
	Vsock         FirecrackerVsockConfig   `json:"vsock"`
	APISocket     string                   `json:"api_socket"`
}

type firecrackerVM struct {
	spec      SandboxSpec
	apiSocket string
	vsockUDS  string
	cmd       *exec.Cmd
	workspace *WorkspaceManager
}

// FirecrackerDriver orchestrates hardware-isolated Firecracker MicroVMs with zero virtio-net
// devices and a virtio-vsock-only broker channel (ideal for Proxmox/KVM hosts).
type FirecrackerDriver struct {
	Binary string

	mu  sync.Mutex
	vms map[string]*firecrackerVM
}

// Compile-time check that FirecrackerDriver implements StreamDriver.
var _ StreamDriver = (*FirecrackerDriver)(nil)

// FirecrackerBrokerSocketPath returns the host Unix domain socket path that Firecracker
// connects to when a guest dials host vsock port protocol.DefaultVsockPt (CID 2).
// Firecracker maps guest connect(CID=2, port=P) to "<vsock_uds>_<P>" on the host.
func FirecrackerBrokerSocketPath(stateDir, sandboxID string) string {
	return filepath.Join(stateDir, sandboxID, fmt.Sprintf("vsock.sock_%d", protocol.DefaultVsockPt))
}

// NewFirecrackerDriver creates a FirecrackerDriver locating `firecracker` on PATH.
func NewFirecrackerDriver() *FirecrackerDriver {
	bin, _ := exec.LookPath("firecracker")
	return &FirecrackerDriver{
		Binary: bin,
		vms:    make(map[string]*firecrackerVM),
	}
}

func (d *FirecrackerDriver) Kind() DriverKind {
	return DriverFirecracker
}

func (d *FirecrackerDriver) binaryPath() string {
	if d.Binary != "" {
		return d.Binary
	}
	bin, _ := exec.LookPath("firecracker")
	return bin
}

// Available checks whether the firecracker binary and /dev/kvm are present and usable.
func (d *FirecrackerDriver) Available() (bool, string) {
	bin := d.binaryPath()
	if bin == "" {
		return false, "firecracker binary not found in PATH (see deploy/microvm/build-rootfs.sh for MicroVM setup)"
	}
	if err := checkKVMAccess(); err != nil {
		return false, fmt.Sprintf("KVM unavailable (%v); enable /dev/kvm or use --driver bwrap", err)
	}
	return true, fmt.Sprintf("firecracker ready (%s, /dev/kvm accessible)", bin)
}

// BuildVMConfig builds the complete Firecracker API configuration for a SandboxSpec.
// No network interface is configured; guest lockctl communicates exclusively over virtio-vsock.
func (d *FirecrackerDriver) BuildVMConfig(spec SandboxSpec, workspaceImage string) *FirecrackerConfig {
	cpus := spec.CPUs
	if cpus <= 0 {
		cpus = 2
	}
	memMB := spec.MemoryMB
	if memMB <= 0 {
		memMB = 512
	}
	cid := spec.VsockCID
	if cid < 3 {
		cid = 3
	}

	rootDir := filepath.Join(spec.StateDir, spec.ID)
	apiSock := filepath.Join(rootDir, "firecracker.sock")
	vsockUDS := filepath.Join(rootDir, "vsock.sock")

	bootArgs := fmt.Sprintf(
		"console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/sbin/init lockai.sandbox_id=%s lockai.broker=vsock://%d:%d",
		spec.ID,
		protocol.VsockCIDHost,
		protocol.DefaultVsockPt,
	)

	cfg := &FirecrackerConfig{
		BootSource: FirecrackerBootSource{
			KernelImagePath: spec.KernelPath,
			BootArgs:        bootArgs,
		},
		MachineConfig: FirecrackerMachineConfig{
			VCPUCount:  cpus,
			MemSizeMiB: memMB,
			SMT:        false,
		},
		RootfsDrive: FirecrackerDrive{
			DriveID:      "rootfs",
			PathOnHost:   spec.RootfsPath,
			IsRootDevice: true,
			IsReadOnly:   true,
		},
		Vsock: FirecrackerVsockConfig{
			GuestCID: cid,
			UDSPath:  vsockUDS,
		},
		APISocket: apiSock,
	}

	if workspaceImage != "" {
		cfg.WorkspaceDrv = &FirecrackerDrive{
			DriveID:      "workspace",
			PathOnHost:   workspaceImage,
			IsRootDevice: false,
			IsReadOnly:   false,
		}
	}
	return cfg
}

// Create provisions and boots a Firecracker MicroVM via its HTTP-over-Unix-socket API.
func (d *FirecrackerDriver) Create(ctx context.Context, spec SandboxSpec) (*SandboxInfo, error) {
	if spec.ID == "" {
		return nil, errors.New("sandbox spec requires non-empty ID")
	}
	if err := validateSandboxID(spec.ID); err != nil {
		return nil, err
	}
	if spec.StateDir == "" {
		return nil, errors.New("sandbox spec requires non-empty StateDir")
	}
	if ok, reason := d.Available(); !ok {
		return nil, fmt.Errorf("firecracker driver unavailable: %s", reason)
	}
	if !fileExists(spec.KernelPath) {
		return nil, fmt.Errorf("firecracker kernel not found at %q (build guest kernel/rootfs with deploy/microvm/build-rootfs.sh)", spec.KernelPath)
	}
	if !fileExists(spec.RootfsPath) {
		return nil, fmt.Errorf("firecracker rootfs not found at %q (build guest kernel/rootfs with deploy/microvm/build-rootfs.sh)", spec.RootfsPath)
	}

	start := time.Now()
	wm := NewWorkspaceManager(spec.StateDir, spec.ID)
	if err := wm.Init(); err != nil {
		return nil, fmt.Errorf("init workspace: %w", err)
	}
	if spec.SeedDir != "" {
		if err := wm.SeedFrom(spec.SeedDir); err != nil {
			return nil, fmt.Errorf("seed workspace: %w", err)
		}
	}

	wsImg := filepath.Join(wm.RootDir, "workspace.ext4")
	var wsDrivePath string
	if fileExists(wsImg) {
		wsDrivePath = wsImg
	}

	cfg := d.BuildVMConfig(spec, wsDrivePath)
	_ = os.Remove(cfg.APISocket)
	_ = os.Remove(cfg.Vsock.UDSPath)

	fcCmd := exec.Command(d.binaryPath(), "--api-sock", cfg.APISocket)
	fcCmd.Env = []string{"PATH=/usr/bin:/bin"}
	logFile, err := os.OpenFile(filepath.Join(wm.RootDir, "firecracker.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		fcCmd.Stdout = logFile
		fcCmd.Stderr = logFile
		defer logFile.Close()
	}
	if err := fcCmd.Start(); err != nil {
		return nil, fmt.Errorf("start firecracker process: %w", err)
	}

	cleanupOnErr := func() {
		if fcCmd.Process != nil {
			_ = fcCmd.Process.Kill()
			_, _ = fcCmd.Process.Wait()
		}
		_ = os.Remove(cfg.APISocket)
	}

	if err := waitForUnixSocket(ctx, cfg.APISocket, 5*time.Second); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("firecracker API socket did not become ready: %w", err)
	}

	client := newUnixHTTPClient(cfg.APISocket)

	if err := fcRequest(ctx, client, http.MethodPut, "/boot-source", cfg.BootSource); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure boot-source: %w", err)
	}
	if err := fcRequest(ctx, client, http.MethodPut, "/machine-config", cfg.MachineConfig); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure machine-config: %w", err)
	}
	if err := fcRequest(ctx, client, http.MethodPut, "/drives/rootfs", cfg.RootfsDrive); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure rootfs drive: %w", err)
	}
	if cfg.WorkspaceDrv != nil {
		if err := fcRequest(ctx, client, http.MethodPut, "/drives/workspace", cfg.WorkspaceDrv); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("configure workspace drive: %w", err)
		}
	}
	if err := fcRequest(ctx, client, http.MethodPut, "/vsock", cfg.Vsock); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("configure vsock: %w", err)
	}
	if err := fcRequest(ctx, client, http.MethodPut, "/actions", FirecrackerAction{ActionType: "InstanceStart"}); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("start firecracker instance: %w", err)
	}

	d.mu.Lock()
	if d.vms == nil {
		d.vms = make(map[string]*firecrackerVM)
	}
	d.vms[spec.ID] = &firecrackerVM{
		spec:      spec,
		apiSocket: cfg.APISocket,
		vsockUDS:  cfg.Vsock.UDSPath,
		cmd:       fcCmd,
		workspace: wm,
	}
	d.mu.Unlock()

	return &SandboxInfo{
		ID:             spec.ID,
		Name:           spec.Name,
		Driver:         DriverFirecracker,
		Status:         StatusRunning,
		WorkspaceDir:   wm.WorkspaceDir,
		BrokerEndpoint: fmt.Sprintf("vsock://%d:%d", protocol.VsockCIDHost, protocol.DefaultVsockPt),
		CreatedAt:      time.Now().UTC(),
		BootDurationMs: time.Since(start).Milliseconds(),
		PID:            fcCmd.Process.Pid,
		VsockCID:       cfg.Vsock.GuestCID,
	}, nil
}

// PrepareCommand prepares a command to execute inside the running Firecracker MicroVM
// over its virtio-vsock guest-exec channel.
func (d *FirecrackerDriver) PrepareCommand(ctx context.Context, info *SandboxInfo, spec SandboxSpec, cmd CommandSpec) (*exec.Cmd, error) {
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}
	if ok, reason := d.Available(); !ok {
		return nil, fmt.Errorf("firecracker driver unavailable: %s", reason)
	}

	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm == nil {
		return nil, fmt.Errorf("firecracker VM %q is not running (provision kernel/rootfs via deploy/microvm/build-rootfs.sh first)", info.ID)
	}

	guestExecBin, err := exec.LookPath("lockai-vsock-exec")
	if err != nil {
		return nil, fmt.Errorf("guest vsock exec helper `lockai-vsock-exec` not installed; build guest assets via deploy/microvm/build-rootfs.sh or use --driver bwrap")
	}

	args := []string{
		"--vsock-uds", vm.vsockUDS,
		"--port", fmt.Sprintf("%d", DefaultFirecrackerGuestExecPort),
		"--sandbox", info.ID,
		"--session", cmd.SessionID,
		"--agent", cmd.AgentName,
	}
	if cmd.WorkDir != "" {
		args = append(args, "--workdir", cmd.WorkDir)
	}
	args = append(args, "--")
	if len(cmd.Args) == 0 {
		args = append(args, "/bin/sh")
	} else {
		args = append(args, cmd.Args...)
	}
	return exec.CommandContext(ctx, guestExecBin, args...), nil
}

// OpenSessionStream opens an interactive PTY session inside a running Firecracker MicroVM
// by dialing Firecracker's host vsock UDS proxy to locksh-guestd and sending a clean ExecRequest.
func (d *FirecrackerDriver) OpenSessionStream(ctx context.Context, info *SandboxInfo, spec SandboxSpec, cmd CommandSpec, cols, rows uint16) (*GuestPTYSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}

	vsockUDS := d.resolveVsockUDS(info, spec)
	if vsockUDS == "" {
		return nil, fmt.Errorf("cannot determine firecracker vsock UDS path for sandbox %q", info.ID)
	}

	timeout := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < timeout {
			timeout = rem
		}
	}

	conn, err := DialFirecrackerVsock(vsockUDS, DefaultFirecrackerGuestExecPort, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial firecracker guestd (%s): %w", vsockUDS, err)
	}

	req := buildGuestExecRequest(info, spec, cmd, cols, rows)
	sess, err := StartGuestExec(conn, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("start firecracker guest session: %w", err)
	}
	return sess, nil
}

func (d *FirecrackerDriver) resolveVsockUDS(info *SandboxInfo, spec SandboxSpec) string {
	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm != nil && vm.vsockUDS != "" {
		return vm.vsockUDS
	}
	stateDir := spec.StateDir
	if stateDir == "" && info.WorkspaceDir != "" {
		stateDir = filepath.Dir(filepath.Dir(info.WorkspaceDir))
	}
	id := info.ID
	if id == "" {
		id = spec.ID
	}
	if stateDir == "" || id == "" {
		return ""
	}
	return filepath.Join(stateDir, id, "vsock.sock")
}

// Checkpoint pauses the MicroVM, creates a Firecracker full snapshot + memory file under
// <StateDir>/<ID>/checkpoints/<name>, snapshots the workspace, and resumes the MicroVM.
func (d *FirecrackerDriver) Checkpoint(ctx context.Context, info *SandboxInfo, name string) (string, error) {
	if info == nil {
		return "", errors.New("sandbox info is nil")
	}
	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm == nil {
		return "", fmt.Errorf("firecracker VM %q is not running", info.ID)
	}

	resolved, err := vm.workspace.Checkpoint(name)
	if err != nil {
		return "", err
	}

	snapDir := filepath.Join(vm.workspace.CheckpointsDir, resolved+".fc")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return "", fmt.Errorf("create firecracker snapshot dir: %w", err)
	}

	client := newUnixHTTPClient(vm.apiSocket)
	if err := fcRequest(ctx, client, http.MethodPatch, "/vm", FirecrackerVMState{State: "Paused"}); err != nil {
		return "", fmt.Errorf("pause VM for snapshot: %w", err)
	}
	snapErr := fcRequest(ctx, client, http.MethodPut, "/snapshot/create", FirecrackerSnapshotCreate{
		SnapshotType: "Full",
		SnapshotPath: filepath.Join(snapDir, "vmstate.snap"),
		MemFilePath:  filepath.Join(snapDir, "memory.snap"),
	})
	resumeErr := fcRequest(ctx, client, http.MethodPatch, "/vm", FirecrackerVMState{State: "Resumed"})
	if snapErr != nil {
		return "", fmt.Errorf("create firecracker snapshot: %w", snapErr)
	}
	if resumeErr != nil {
		return "", fmt.Errorf("resume VM after snapshot: %w", resumeErr)
	}

	if ckpts, err := vm.workspace.ListCheckpoints(); err == nil {
		info.Checkpoints = ckpts
	}
	return resolved, nil
}

// Restore restores workspace files and loads a Firecracker VM snapshot via PUT /snapshot/load
// for sub-200ms warm-boot recovery.
func (d *FirecrackerDriver) Restore(ctx context.Context, info *SandboxInfo, name string) error {
	if info == nil {
		return errors.New("sandbox info is nil")
	}
	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm == nil {
		return fmt.Errorf("firecracker VM %q is not running", info.ID)
	}

	if err := vm.workspace.Restore(name); err != nil {
		return err
	}

	snapDir := filepath.Join(vm.workspace.CheckpointsDir, name+".fc")
	statePath := filepath.Join(snapDir, "vmstate.snap")
	memPath := filepath.Join(snapDir, "memory.snap")
	if !fileExists(statePath) || !fileExists(memPath) {
		return fmt.Errorf("firecracker snapshot files not found under %q", snapDir)
	}

	client := newUnixHTTPClient(vm.apiSocket)
	if err := fcRequest(ctx, client, http.MethodPut, "/snapshot/load", FirecrackerSnapshotLoad{
		SnapshotPath:        statePath,
		MemFilePath:         memPath,
		EnableDiffSnapshots: true,
		ResumeVM:            true,
	}); err != nil {
		return fmt.Errorf("load firecracker snapshot %q: %w", name, err)
	}
	info.Status = StatusRunning
	return nil
}

// Reset wipes ephemeral workspace changes back to the clean seed directory.
func (d *FirecrackerDriver) Reset(_ context.Context, info *SandboxInfo, spec SandboxSpec) error {
	if info == nil {
		return errors.New("sandbox info is nil")
	}
	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm != nil && vm.workspace != nil {
		return vm.workspace.Reset(spec.SeedDir)
	}
	if info.WorkspaceDir != "" {
		stateDir := filepath.Dir(filepath.Dir(info.WorkspaceDir))
		return NewWorkspaceManager(stateDir, info.ID).Reset(spec.SeedDir)
	}
	return errors.New("cannot reset firecracker sandbox: missing workspace")
}

// Destroy terminates the Firecracker VMM process and cleans up workspace and sockets.
func (d *FirecrackerDriver) Destroy(_ context.Context, info *SandboxInfo) error {
	if info == nil {
		return nil
	}
	d.mu.Lock()
	vm := d.vms[info.ID]
	delete(d.vms, info.ID)
	d.mu.Unlock()

	if vm != nil {
		if vm.cmd != nil && vm.cmd.Process != nil {
			_ = vm.cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() {
				_, _ = vm.cmd.Process.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				_ = vm.cmd.Process.Kill()
				<-done
			}
		}
		_ = os.Remove(vm.apiSocket)
		_ = os.Remove(vm.vsockUDS)
		info.Status = StatusStopped
		info.PID = 0
		return vm.workspace.Destroy()
	}

	info.Status = StatusStopped
	if info.WorkspaceDir != "" {
		stateDir := filepath.Dir(filepath.Dir(info.WorkspaceDir))
		return NewWorkspaceManager(stateDir, info.ID).Destroy()
	}
	return nil
}

// DialFirecrackerVsock connects to a guest port through Firecracker's host vsock Unix socket
// using the Firecracker vsock mux handshake ("CONNECT <port>\n" -> "OK <host_port>\n").
func DialFirecrackerVsock(udsPath string, port uint32, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := net.DialTimeout("unix", udsPath, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial firecracker vsock uds %q: %w", udsPath, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write vsock CONNECT: %w", err)
	}
	var lineBuf [256]byte
	n := 0
	for n < len(lineBuf) {
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read vsock handshake: %w", err)
		}
		lineBuf[n] = b[0]
		n++
		if b[0] == '\n' {
			break
		}
	}
	line := string(lineBuf[:n])
	if !strings.HasSuffix(line, "\n") {
		_ = conn.Close()
		return nil, fmt.Errorf("firecracker vsock handshake line exceeded %d bytes", len(lineBuf))
	}
	if !strings.HasPrefix(line, "OK ") {
		_ = conn.Close()
		return nil, fmt.Errorf("firecracker vsock rejected CONNECT %d: %s", port, strings.TrimSpace(line))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func newUnixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

func fcRequest(ctx context.Context, client *http.Client, method, endpoint string, body any) error {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal %s %s: %w", method, endpoint, err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+endpoint, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("firecracker API %s %s returned %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func waitForUnixSocket(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for socket %q", path)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func checkKVMAccess() error {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
}
