package runtime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var validSandboxIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func validateSandboxID(id string) error {
	if !validSandboxIDRe.MatchString(id) {
		return fmt.Errorf("invalid sandbox ID %q (must match ^[a-z0-9][a-z0-9-]{0,63}$)", id)
	}
	return nil
}

// DriverKind identifies the sandbox isolation backend.
type DriverKind string

const (
	DriverBwrap       DriverKind = "bwrap"
	DriverFirecracker DriverKind = "firecracker"
	DriverQemu        DriverKind = "qemu"
)

// Canonical sandbox lifecycle states.
const (
	StatusCreated = "created"
	StatusRunning = "running"
	StatusPaused  = "paused"
	StatusStopped = "stopped"
)

// Mount describes an explicit host-to-sandbox filesystem mount.
type Mount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// SandboxSpec defines how a sandbox should be provisioned and locked down.
type SandboxSpec struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Driver         DriverKind        `json:"driver"`
	SeedDir        string            `json:"seed_dir,omitempty"`
	StateDir       string            `json:"state_dir"`
	BrokerSocket   string            `json:"broker_socket,omitempty"`
	ProxySocket    string            `json:"proxy_socket,omitempty"`
	LockctlBinary  string            `json:"lockctl_binary,omitempty"`
	ShimBinary     string            `json:"shim_binary,omitempty"`
	ReadOnlyMounts []Mount           `json:"read_only_mounts,omitempty"`
	ExtraEnv       map[string]string `json:"extra_env,omitempty"`
	CPUs           int               `json:"cpus,omitempty"`
	MemoryMB       int               `json:"memory_mb,omitempty"`
	VsockCID       uint32            `json:"vsock_cid,omitempty"`
	VsockPort      uint32            `json:"vsock_port,omitempty"`
	KernelPath     string            `json:"kernel_path,omitempty"`
	RootfsPath     string            `json:"rootfs_path,omitempty"`
	UseLandlock    bool              `json:"use_landlock,omitempty"`
	UseSeccomp     bool              `json:"use_seccomp,omitempty"`
	AllowNoShim    bool              `json:"allow_no_shim,omitempty"`
	MaxProcesses   int               `json:"max_processes,omitempty"`
	MaxFileSizeMB  int               `json:"max_file_size_mb,omitempty"`
	MaxCPUSec      int               `json:"max_cpu_sec,omitempty"`
}

// SandboxInfo captures runtime state and metadata for a provisioned sandbox.
type SandboxInfo struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Driver         DriverKind `json:"driver"`
	Status         string     `json:"status"`
	WorkspaceDir   string     `json:"workspace_dir"`
	BrokerEndpoint string     `json:"broker_endpoint,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	BootDurationMs int64      `json:"boot_duration_ms"`
	Checkpoints    []string   `json:"checkpoints,omitempty"`
	PID            int        `json:"pid,omitempty"`
	VsockCID       uint32     `json:"vsock_cid,omitempty"`
	VsockPort      uint32     `json:"vsock_port,omitempty"`
}

// CommandSpec describes an agent or shell command to execute inside an existing sandbox.
type CommandSpec struct {
	Args              []string          `json:"args"`
	WorkDir           string            `json:"work_dir,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	SessionID         string            `json:"session_id,omitempty"`
	AgentName         string            `json:"agent_name,omitempty"`
	Role              string            `json:"role,omitempty"`
	SessionToken      string            `json:"-"` // Per-session cryptographic broker auth token; never serialize to JSON
	ReadOnlyWorkspace bool              `json:"read_only_workspace,omitempty"`
	DisableProxy      bool              `json:"disable_proxy,omitempty"`
}

// Driver abstracts the underlying isolation mechanism (Bubblewrap, Firecracker, QEMU).
type Driver interface {
	Kind() DriverKind
	Available() (bool, string)
	Create(ctx context.Context, spec SandboxSpec) (*SandboxInfo, error)
	PrepareCommand(ctx context.Context, info *SandboxInfo, spec SandboxSpec, cmd CommandSpec) (*exec.Cmd, error)
	Checkpoint(ctx context.Context, info *SandboxInfo, name string) (string, error)
	Restore(ctx context.Context, info *SandboxInfo, name string) error
	Reset(ctx context.Context, info *SandboxInfo, spec SandboxSpec) error
	Destroy(ctx context.Context, info *SandboxInfo) error
}

// DiffProvider is an optional interface implemented by runtime drivers that
// support inspecting ephemeral workspace modifications relative to the seed baseline.
type DiffProvider interface {
	Diff(info *SandboxInfo) ([]FileChange, error)
}

// StreamDriver is implemented by MicroVM drivers (Firecracker, QEMU) that execute
// interactive sessions over a host <-> guestd PTY stream rather than a local OS PTY.
type StreamDriver interface {
	OpenSessionStream(ctx context.Context, info *SandboxInfo, spec SandboxSpec, cmd CommandSpec, cols, rows uint16) (*GuestPTYSession, error)
}

// NewDriver constructs a driver instance for the requested kind without requiring it to be available.
func NewDriver(kind DriverKind) (Driver, error) {
	switch kind {
	case DriverBwrap:
		return NewBwrapDriver(), nil
	case DriverFirecracker:
		return NewFirecrackerDriver(), nil
	case DriverQemu:
		return NewQemuDriver(), nil
	default:
		return nil, fmt.Errorf("unknown runtime driver %q (supported: bwrap, firecracker, qemu)", kind)
	}
}

// SelectDriver returns the preferred driver if available, or auto-selects the best available driver
// when preferred is empty or "auto".
func SelectDriver(preferred DriverKind) (Driver, error) {
	pref := DriverKind(strings.ToLower(strings.TrimSpace(string(preferred))))
	if pref != "" && pref != "auto" {
		drv, err := NewDriver(pref)
		if err != nil {
			return nil, err
		}
		if ok, reason := drv.Available(); !ok {
			return nil, fmt.Errorf("runtime driver %q unavailable: %s", pref, reason)
		}
		return drv, nil
	}

	var reasons []string

	// Prefer Firecracker automatically only when both the hypervisor and configured kernel/rootfs assets exist.
	fc := NewFirecrackerDriver()
	if ok, reason := fc.Available(); ok {
		kernel := os.Getenv("LOCKAI_KERNEL_PATH")
		rootfs := os.Getenv("LOCKAI_ROOTFS_PATH")
		if kernel != "" && rootfs != "" && fileExists(kernel) && fileExists(rootfs) {
			return fc, nil
		}
		reasons = append(reasons, "firecracker: hypervisor ready but LOCKAI_KERNEL_PATH/LOCKAI_ROOTFS_PATH not configured")
	} else {
		reasons = append(reasons, fmt.Sprintf("firecracker: %s", reason))
	}

	// Next prefer Bubblewrap for fast (<20ms) unprivileged Linux isolation.
	bw := NewBwrapDriver()
	if ok, reason := bw.Available(); ok {
		return bw, nil
	} else {
		reasons = append(reasons, fmt.Sprintf("bwrap: %s", reason))
	}

	// Finally check QEMU/KVM if configured.
	qm := NewQemuDriver()
	if ok, reason := qm.Available(); ok {
		return qm, nil
	} else {
		reasons = append(reasons, fmt.Sprintf("qemu: %s", reason))
	}

	return nil, fmt.Errorf("no usable sandbox runtime driver found (%s)", strings.Join(reasons, "; "))
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
