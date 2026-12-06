package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

type qemuVM struct {
	spec      SandboxSpec
	qmpSocket string
	cmd       *exec.Cmd
	workspace *WorkspaceManager
}

// QemuDriver provides a universal KVM MicroVM backend (`qemu-system-x86_64`) for Proxmox or
// any Linux hypervisor, strictly isolating networking via `-net none` and communicating with
// the host broker exclusively over `vhost-vsock-pci`.
type QemuDriver struct {
	Binary string

	mu  sync.Mutex
	vms map[string]*qemuVM
}

// Compile-time check that QemuDriver implements StreamDriver.
var _ StreamDriver = (*QemuDriver)(nil)

// NewQemuDriver creates a QemuDriver locating `qemu-system-x86_64` on PATH.
func NewQemuDriver() *QemuDriver {
	bin, _ := exec.LookPath("qemu-system-x86_64")
	return &QemuDriver{
		Binary: bin,
		vms:    make(map[string]*qemuVM),
	}
}

func (d *QemuDriver) Kind() DriverKind {
	return DriverQemu
}

func (d *QemuDriver) binaryPath() string {
	if d.Binary != "" {
		return d.Binary
	}
	bin, _ := exec.LookPath("qemu-system-x86_64")
	return bin
}

// Available verifies that `qemu-system-x86_64` is installed and `/dev/kvm` is accessible.
func (d *QemuDriver) Available() (bool, string) {
	bin := d.binaryPath()
	if bin == "" {
		return false, "qemu-system-x86_64 not found in PATH (install qemu-system-x86)"
	}
	if err := checkKVMAccess(); err != nil {
		return false, fmt.Sprintf("KVM unavailable (%v); enable /dev/kvm or use --driver bwrap", err)
	}
	return true, fmt.Sprintf("qemu-kvm ready (%s)", bin)
}

func validateQemuPath(label, p string) error {
	if p == "" {
		return nil
	}
	for _, r := range p {
		if r == ',' || r == 0 || r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q contains forbidden comma or control character", label, p)
		}
	}
	return nil
}

func escapeQemuOptValue(s string) string {
	return strings.ReplaceAll(s, ",", ",,")
}

// BuildArgs generates the hardened QEMU command line:
//   - KVM hardware virtualization (`-enable-kvm -cpu host`)
//   - Zero network devices (`-net none`)
//   - Host broker transport via `vhost-vsock-pci`
//   - Shared ephemeral workspace via `virtio-9p-pci` (or optional raw block drive)
func (d *QemuDriver) BuildArgs(spec SandboxSpec, workspaceDir string) []string {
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
	brokerPort := spec.VsockPort
	if brokerPort == 0 {
		brokerPort = protocol.DefaultVsockPt
	}

	qmpSock := filepath.Join(spec.StateDir, spec.ID, "qmp.sock")

	args := []string{
		"-enable-kvm",
		"-cpu", "host",
		"-smp", strconv.Itoa(cpus),
		"-m", strconv.Itoa(memMB),
		"-nographic",
		"-no-reboot",
		"-net", "none",
		"-device", fmt.Sprintf("vhost-vsock-pci,guest-cid=%d", cid),
		"-qmp", fmt.Sprintf("unix:%s,server,nowait", escapeQemuOptValue(qmpSock)),
	}

	if spec.KernelPath != "" {
		appendCmdline := fmt.Sprintf(
			"console=ttyS0 root=/dev/vda ro lockai.sandbox_id=%s lockai.broker=vsock://%d:%d",
			spec.ID,
			protocol.VsockCIDHost,
			brokerPort,
		)
		args = append(args, "-kernel", spec.KernelPath, "-append", appendCmdline)
	}
	if spec.RootfsPath != "" {
		args = append(args, "-drive", fmt.Sprintf("file=%s,format=raw,if=virtio,readonly=on", escapeQemuOptValue(spec.RootfsPath)))
	}
	if workspaceDir != "" {
		args = append(args,
			"-fsdev", fmt.Sprintf("local,id=ws0,path=%s,security_model=mapped-xattr", escapeQemuOptValue(workspaceDir)),
			"-device", "virtio-9p-pci,fsdev=ws0,mount_tag=workspace",
		)
	}
	return args
}

// Create provisions a workspace and starts a QEMU/KVM MicroVM.
func (d *QemuDriver) Create(ctx context.Context, spec SandboxSpec) (*SandboxInfo, error) {
	if spec.ID == "" {
		return nil, errors.New("sandbox spec requires non-empty ID")
	}
	if err := validateSandboxID(spec.ID); err != nil {
		return nil, err
	}
	if spec.StateDir == "" {
		return nil, errors.New("sandbox spec requires non-empty StateDir")
	}
	for _, check := range []struct {
		label string
		path  string
	}{
		{"state_dir", spec.StateDir},
		{"kernel_path", spec.KernelPath},
		{"rootfs_path", spec.RootfsPath},
	} {
		if err := validateQemuPath(check.label, check.path); err != nil {
			return nil, err
		}
	}
	if ok, reason := d.Available(); !ok {
		return nil, fmt.Errorf("qemu driver unavailable: %s", reason)
	}
	if !fileExists(spec.KernelPath) {
		return nil, fmt.Errorf("qemu kernel not found at %q (build guest kernel/rootfs with deploy/microvm/build-rootfs.sh)", spec.KernelPath)
	}
	if !fileExists(spec.RootfsPath) {
		return nil, fmt.Errorf("qemu rootfs not found at %q (build guest kernel/rootfs with deploy/microvm/build-rootfs.sh)", spec.RootfsPath)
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

	cid := spec.VsockCID
	if cid < 3 {
		cid = 3
	}
	brokerPort := spec.VsockPort
	if brokerPort == 0 {
		brokerPort = protocol.DefaultVsockPt
	}
	qmpSock := filepath.Join(wm.RootDir, "qmp.sock")
	if err := validateQemuPath("qmp_socket", qmpSock); err != nil {
		return nil, err
	}
	if err := validateQemuPath("workspace_dir", wm.WorkspaceDir); err != nil {
		return nil, err
	}
	_ = os.Remove(qmpSock)

	args := d.BuildArgs(spec, wm.WorkspaceDir)
	qCmd := exec.Command(d.binaryPath(), args...)
	qCmd.Env = []string{"PATH=/usr/bin:/bin"}
	logFile, err := os.OpenFile(filepath.Join(wm.RootDir, "qemu.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		qCmd.Stdout = logFile
		qCmd.Stderr = logFile
		defer logFile.Close()
	}
	if err := qCmd.Start(); err != nil {
		return nil, fmt.Errorf("start qemu process: %w", err)
	}

	if err := waitForUnixSocket(ctx, qmpSock, 5*time.Second); err != nil {
		if qCmd.Process != nil {
			_ = qCmd.Process.Kill()
			_, _ = qCmd.Process.Wait()
		}
		return nil, fmt.Errorf("qemu QMP socket did not become ready: %w", err)
	}

	d.mu.Lock()
	if d.vms == nil {
		d.vms = make(map[string]*qemuVM)
	}
	d.vms[spec.ID] = &qemuVM{
		spec:      spec,
		qmpSocket: qmpSock,
		cmd:       qCmd,
		workspace: wm,
	}
	d.mu.Unlock()

	return &SandboxInfo{
		ID:             spec.ID,
		Name:           spec.Name,
		Driver:         DriverQemu,
		Status:         StatusRunning,
		WorkspaceDir:   wm.WorkspaceDir,
		BrokerEndpoint: fmt.Sprintf("vsock://%d:%d", protocol.VsockCIDHost, brokerPort),
		CreatedAt:      time.Now().UTC(),
		BootDurationMs: time.Since(start).Milliseconds(),
		PID:            qCmd.Process.Pid,
		VsockCID:       cid,
		VsockPort:      brokerPort,
	}, nil
}

// PrepareCommand prepares a command to execute inside the running QEMU MicroVM via vsock.
func (d *QemuDriver) PrepareCommand(ctx context.Context, info *SandboxInfo, _ SandboxSpec, cmd CommandSpec) (*exec.Cmd, error) {
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}
	if ok, reason := d.Available(); !ok {
		return nil, fmt.Errorf("qemu driver unavailable: %s", reason)
	}
	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm == nil {
		return nil, fmt.Errorf("qemu VM %q is not running (build guest assets via deploy/microvm/build-rootfs.sh first)", info.ID)
	}
	guestExecBin, err := exec.LookPath("lockai-vsock-exec")
	if err != nil {
		return nil, fmt.Errorf("guest vsock exec helper `lockai-vsock-exec` not installed; build guest assets via deploy/microvm/build-rootfs.sh or use --driver bwrap")
	}

	args := []string{
		"--cid", fmt.Sprintf("%d", info.VsockCID),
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

// OpenSessionStream opens an interactive PTY session inside a running QEMU/KVM MicroVM
// by dialing locksh-guestd directly over Linux AF_VSOCK (vsock://<cid>:7702).
func (d *QemuDriver) OpenSessionStream(ctx context.Context, info *SandboxInfo, spec SandboxSpec, cmd CommandSpec, cols, rows uint16) (*GuestPTYSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}

	cid := info.VsockCID
	if cid == 0 {
		cid = spec.VsockCID
	}
	if cid < 3 {
		return nil, fmt.Errorf("qemu sandbox %q has invalid guest vsock CID %d (must be >= 3)", info.ID, cid)
	}

	timeout := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < timeout {
			timeout = rem
		}
	}

	endpoint := fmt.Sprintf("vsock://%d:%d", cid, DefaultFirecrackerGuestExecPort)
	conn, err := protocol.DialEndpoint(endpoint, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial qemu guestd (%s): %w", endpoint, err)
	}

	req := buildGuestExecRequest(info, spec, cmd, cols, rows)
	sess, err := StartGuestExec(conn, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("start qemu guest session: %w", err)
	}
	return sess, nil
}

func (d *QemuDriver) Checkpoint(_ context.Context, info *SandboxInfo, name string) (string, error) {
	wm, err := d.workspaceFor(info)
	if err != nil {
		return "", err
	}
	resolved, err := wm.Checkpoint(name)
	if err != nil {
		return "", err
	}
	if ckpts, err := wm.ListCheckpoints(); err == nil {
		info.Checkpoints = ckpts
	}
	return resolved, nil
}

func (d *QemuDriver) Restore(_ context.Context, info *SandboxInfo, name string) error {
	wm, err := d.workspaceFor(info)
	if err != nil {
		return err
	}
	return wm.Restore(name)
}

func (d *QemuDriver) Reset(_ context.Context, info *SandboxInfo, spec SandboxSpec) error {
	wm, err := d.workspaceFor(info)
	if err != nil {
		return err
	}
	return wm.Reset(spec.SeedDir)
}

func (d *QemuDriver) Destroy(_ context.Context, info *SandboxInfo) error {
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
		_ = os.Remove(vm.qmpSocket)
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

func (d *QemuDriver) workspaceFor(info *SandboxInfo) (*WorkspaceManager, error) {
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}
	d.mu.Lock()
	vm := d.vms[info.ID]
	d.mu.Unlock()
	if vm != nil && vm.workspace != nil {
		return vm.workspace, nil
	}
	if info.WorkspaceDir == "" || info.ID == "" {
		return nil, errors.New("cannot resolve workspace: missing WorkspaceDir or ID")
	}
	stateDir := filepath.Dir(filepath.Dir(info.WorkspaceDir))
	return NewWorkspaceManager(stateDir, info.ID), nil
}
