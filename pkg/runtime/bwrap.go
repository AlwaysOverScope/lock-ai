package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type shimRlimitProbe struct {
	size      int64
	modTime   time.Time
	supported bool
}

// BwrapDriver provides fast (<20ms), unprivileged Linux sandbox isolation using Bubblewrap
// with full network, PID, IPC, and UTS namespace isolation and a strict mount allowlist.
type BwrapDriver struct {
	Binary string

	mu         sync.Mutex
	workspaces map[string]*WorkspaceManager

	disableUsernsOnce sync.Once
	disableUsernsOK   bool

	shimRlimitMu    sync.Mutex
	shimRlimitCache map[string]shimRlimitProbe
}

// NewBwrapDriver constructs a BwrapDriver locating `bwrap` on PATH.
func NewBwrapDriver() *BwrapDriver {
	bin, _ := exec.LookPath("bwrap")
	return &BwrapDriver{
		Binary:     bin,
		workspaces: make(map[string]*WorkspaceManager),
	}
}

func (d *BwrapDriver) Kind() DriverKind {
	return DriverBwrap
}

// Available verifies that `bwrap` is installed and unprivileged namespaces work on this kernel.
func (d *BwrapDriver) Available() (bool, string) {
	bin := d.binaryPath()
	if bin == "" {
		return false, "bwrap binary not found in PATH (install bubblewrap)"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	args := []string{
		"--unshare-net",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--cap-drop", "ALL",
		"--die-with-parent",
		"--new-session",
		"--clearenv",
	}
	args = appendMinimalOSMounts(args)
	args = append(args, "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--", "/bin/true")

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Sprintf("bwrap namespace probe failed: %s", msg)
	}
	return true, fmt.Sprintf("bwrap ready (%s)", bin)
}

func (d *BwrapDriver) binaryPath() string {
	if d.Binary != "" {
		return d.Binary
	}
	bin, _ := exec.LookPath("bwrap")
	return bin
}

// supportsDisableUserns probes once whether this host's bwrap supports
// `--unshare-user --disable-userns` to block nested user namespace creation.
func (d *BwrapDriver) supportsDisableUserns(bin string) bool {
	d.disableUsernsOnce.Do(func() {
		if bin == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		args := []string{
			"--unshare-user",
			"--disable-userns",
			"--cap-drop", "ALL",
			"--clearenv",
		}
		args = appendMinimalOSMounts(args)
		args = append(args, "--dev", "/dev", "--proc", "/proc", "--", "/bin/true")

		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = []string{}
		if err := cmd.Run(); err == nil {
			d.disableUsernsOK = true
		}
	})
	return d.disableUsernsOK
}

// shimSupportsRlimits checks whether shimPath is a locksh-shim binary that accepts
// resource-limit flags (--max-fsize-mb, --max-procs, --max-cpu-sec). If shimPath is a
// legacy locksh-shim binary whose --help output lacks --max-fsize-mb, it returns false
// so older binaries continue to work seamlessly; for updated binaries or non-executable
// unit-test placeholders, it returns true.
func (d *BwrapDriver) shimSupportsRlimits(shimPath string) bool {
	st, err := os.Stat(shimPath)
	if err != nil {
		return false
	}
	d.shimRlimitMu.Lock()
	if cached, ok := d.shimRlimitCache[shimPath]; ok && cached.size == st.Size() && cached.modTime.Equal(st.ModTime()) {
		d.shimRlimitMu.Unlock()
		return cached.supported
	}
	d.shimRlimitMu.Unlock()

	supported := true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, shimPath, "--help").CombinedOutput()
	if err == nil {
		text := string(out)
		if strings.Contains(text, "locksh-shim") && !strings.Contains(text, "--max-fsize-mb") {
			supported = false
		}
	}

	d.shimRlimitMu.Lock()
	if d.shimRlimitCache == nil {
		d.shimRlimitCache = make(map[string]shimRlimitProbe)
	}
	d.shimRlimitCache[shimPath] = shimRlimitProbe{
		size:      st.Size(),
		modTime:   st.ModTime(),
		supported: supported,
	}
	d.shimRlimitMu.Unlock()
	return supported
}

var reservedMountTargets = []string{
	"/usr",
	"/usr/local",
	"/usr/local/bin",
	"/bin",
	"/sbin",
	"/lib",
	"/lib64",
	"/etc",
	"/run",
	"/run/lockai",
	"/proc",
	"/dev",
	"/tmp",
	"/workspace",
}

func validateSandboxPath(label, p string) error {
	if p == "" {
		return fmt.Errorf("%s must not be empty", label)
	}
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("%s %q must not start with '-'", label, p)
	}
	for _, r := range p {
		if r == 0 || r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q contains invalid control character", label, p)
		}
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s %q must be an absolute path", label, p)
	}
	return nil
}

func validateSpecAndCommand(spec SandboxSpec, cmd CommandSpec) error {
	// Fail-closed: if kernel security enforcement (seccomp or Landlock) is requested,
	// or if a shim binary path is configured without explicit AllowNoShim opt-out,
	// locksh-shim MUST be present rather than silently skipped.
	if (spec.UseSeccomp || spec.UseLandlock) && !fileExists(spec.ShimBinary) {
		return fmt.Errorf("security enforcement requested (use_seccomp=%v, use_landlock=%v) but locksh-shim binary %q does not exist",
			spec.UseSeccomp, spec.UseLandlock, spec.ShimBinary)
	}
	if spec.ShimBinary != "" && !spec.AllowNoShim && !fileExists(spec.ShimBinary) {
		return fmt.Errorf("configured locksh-shim binary %q does not exist (set allow_no_shim=true to explicitly permit unshimmed execution)",
			spec.ShimBinary)
	}

	if cmd.WorkDir != "" {
		if err := validateSandboxPath("work_dir", cmd.WorkDir); err != nil {
			return err
		}
	}

	for _, m := range spec.ReadOnlyMounts {
		if m.Source == "" && m.Target == "" {
			continue
		}
		if err := validateSandboxPath("read_only_mount.source", m.Source); err != nil {
			return err
		}
		if err := validateSandboxPath("read_only_mount.target", m.Target); err != nil {
			return err
		}
		cleanTarget := filepath.Clean(m.Target)
		if cleanTarget == "/" {
			return fmt.Errorf("read_only_mount target %q targets reserved root path", m.Target)
		}
		for _, reserved := range reservedMountTargets {
			if cleanTarget == reserved ||
				strings.HasPrefix(cleanTarget, reserved+"/") ||
				strings.HasPrefix(reserved, cleanTarget+"/") {
				return fmt.Errorf("read_only_mount target %q conflicts with reserved path %q", m.Target, reserved)
			}
		}
	}

	return nil
}

// Create provisions an isolated, ephemeral-yet-persistent workspace for the sandbox and verifies
// namespace boot readiness while measuring BootDurationMs.
func (d *BwrapDriver) Create(ctx context.Context, spec SandboxSpec) (*SandboxInfo, error) {
	if spec.ID == "" {
		return nil, errors.New("sandbox spec requires non-empty ID")
	}
	if spec.StateDir == "" {
		return nil, errors.New("sandbox spec requires non-empty StateDir")
	}
	bin := d.binaryPath()
	if bin == "" {
		return nil, errors.New("bwrap binary not found in PATH")
	}
	if err := validateSpecAndCommand(spec, CommandSpec{}); err != nil {
		return nil, err
	}

	start := time.Now()
	wm := NewWorkspaceManager(spec.StateDir, spec.ID)
	if err := wm.Init(); err != nil {
		return nil, fmt.Errorf("init sandbox workspace: %w", err)
	}
	if spec.SeedDir != "" {
		if err := wm.SeedFrom(spec.SeedDir); err != nil {
			return nil, fmt.Errorf("seed sandbox workspace: %w", err)
		}
	}

	d.mu.Lock()
	if d.workspaces == nil {
		d.workspaces = make(map[string]*WorkspaceManager)
	}
	d.workspaces[spec.ID] = wm
	d.mu.Unlock()

	brokerEndpoint := ""
	if spec.BrokerSocket != "" {
		if strings.HasPrefix(spec.BrokerSocket, "unix://") {
			brokerEndpoint = spec.BrokerSocket
		} else {
			brokerEndpoint = "unix://" + spec.BrokerSocket
		}
	}

	info := &SandboxInfo{
		ID:             spec.ID,
		Name:           spec.Name,
		Driver:         DriverBwrap,
		Status:         StatusRunning,
		WorkspaceDir:   wm.WorkspaceDir,
		BrokerEndpoint: brokerEndpoint,
		CreatedAt:      time.Now().UTC(),
	}

	// Perform a fast sandbox boot verification to confirm mounts and measure real boot latency.
	probeStart := time.Now()
	probeCmd, err := d.PrepareCommand(ctx, info, spec, CommandSpec{
		Args:      []string{"/bin/true"},
		SessionID: "init-probe",
		AgentName: "init",
	})
	if err != nil {
		return nil, fmt.Errorf("prepare boot probe: %w", err)
	}
	if out, err := probeCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("bwrap boot probe failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	bootMs := time.Since(probeStart).Milliseconds()
	if bootMs == 0 {
		// Still record total create latency if probe completed in <1ms so BootDurationMs reflects real work.
		bootMs = time.Since(start).Milliseconds()
	}
	info.BootDurationMs = bootMs
	return info, nil
}

// PrepareCommand builds a locked-down Bubblewrap *exec.Cmd ready to run or attach to a PTY.
// Multiple concurrent sessions invoking PrepareCommand against the same SandboxInfo share
// the exact same /workspace directory and /run/lockai broker endpoint while remaining locked inside.
func (d *BwrapDriver) PrepareCommand(ctx context.Context, info *SandboxInfo, spec SandboxSpec, cmd CommandSpec) (*exec.Cmd, error) {
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}
	if info.WorkspaceDir == "" {
		return nil, errors.New("sandbox info missing WorkspaceDir")
	}
	bin := d.binaryPath()
	if bin == "" {
		return nil, errors.New("bwrap binary not found in PATH")
	}
	if err := validateSpecAndCommand(spec, cmd); err != nil {
		return nil, err
	}

	args := d.BuildArgs(info, spec, cmd)
	execCmd := exec.CommandContext(ctx, bin, args...)
	// Belt-and-suspenders alongside --clearenv so host secrets never enter the child environment.
	execCmd.Env = []string{}
	return execCmd, nil
}

// BuildArgs constructs the deterministic Bubblewrap argument list for a sandbox command.
func (d *BwrapDriver) BuildArgs(info *SandboxInfo, spec SandboxSpec, cmd CommandSpec) []string {
	hostname := "lockai-" + sanitizeHostname(info.ID)

	args := []string{
		"--unshare-net",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--cap-drop", "ALL",
		"--die-with-parent",
		"--new-session",
		"--clearenv",
		"--hostname", hostname,
	}
	if d.supportsDisableUserns(d.binaryPath()) {
		args = append(args, "--unshare-user", "--disable-userns")
	}

	// Minimal read-only OS directories only — never mount host $HOME, ~/.ssh, ~/.aws, ~/.config, or docker.sock.
	args = appendMinimalOSMounts(args)

	// Device, proc, and private tmpfs.
	args = append(args,
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
	)

	// Mount lockctl and optional Rust locksh-shim read-only under /usr/local/bin.
	hasLockctl := spec.LockctlBinary != "" && fileExists(spec.LockctlBinary)
	hasShim := spec.ShimBinary != "" && fileExists(spec.ShimBinary)
	if hasLockctl || hasShim {
		args = append(args, "--tmpfs", "/usr/local/bin")
		if hasLockctl {
			args = append(args, "--ro-bind", spec.LockctlBinary, "/usr/local/bin/lockctl")
		}
		if hasShim {
			args = append(args, "--ro-bind", spec.ShimBinary, "/usr/local/bin/locksh-shim")
		}
		args = append(args, "--remount-ro", "/usr/local/bin")
	}

	// Mount ONLY the sandbox's shared ephemeral workspace at /workspace
	// (read-only when SessionOverrides sets read_only_workspace=true).
	if cmd.ReadOnlyWorkspace {
		args = append(args, "--ro-bind", info.WorkspaceDir, "/workspace")
	} else {
		args = append(args, "--bind", info.WorkspaceDir, "/workspace")
	}

	// Mount ONLY the sandbox broker (and optional proxy) Unix socket into /run/lockai.
	// Skip mounting proxy.sock when the session's policy denies web.fetch (DisableProxy).
	proxyDisabled := cmd.DisableProxy || spec.ProxySocket == ""
	args = appendSocketMounts(args, spec, proxyDisabled)

	// Apply explicit read-only extra mounts if configured.
	var mountedROTargets []string
	for _, m := range spec.ReadOnlyMounts {
		if m.Source == "" || m.Target == "" {
			continue
		}
		if _, err := os.Stat(m.Source); err != nil {
			continue
		}
		cleanTarget := filepath.Clean(m.Target)
		args = append(args, "--ro-bind", m.Source, cleanTarget)
		mountedROTargets = append(mountedROTargets, cleanTarget)
	}

	workDir := cmd.WorkDir
	if workDir == "" {
		workDir = "/workspace"
	}
	args = append(args, "--chdir", workDir)

	// Build minimal clean environment.
	envMap := map[string]string{
		"HOME":              "/workspace",
		"PATH":              "/usr/local/bin:/usr/bin:/bin",
		"TERM":              "xterm-256color",
		"LOCKAI_SANDBOX_ID": info.ID,
		"LOCKAI_SESSION_ID": cmd.SessionID,
		"LOCKAI_AGENT_NAME": cmd.AgentName,
		"LOCKAI_BROKER":     "/run/lockai/broker.sock",
	}
	if cmd.Role != "" {
		envMap["LOCKAI_ROLE"] = cmd.Role
	}
	if cmd.SessionToken != "" {
		envMap["LOCKAI_SESSION_TOKEN"] = cmd.SessionToken
	}
	if !proxyDisabled && spec.ProxySocket != "" {
		envMap["LOCKAI_PROXY_SOCK"] = "/run/lockai/proxy.sock"
	}
	if spec.UseLandlock {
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

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--setenv", k, envMap[k])
	}

	cmdArgs := cmd.Args
	if len(cmdArgs) == 0 {
		cmdArgs = []string{"/bin/sh"}
	}
	args = append(args, "--")
	if hasShim {
		// Defense-in-depth: Rust locksh-shim enforces PR_SET_NO_NEW_PRIVS, PR_SET_DUMPABLE=0,
		// capset drop, seccomp-bpf (blocking container-escape syscalls + strict AF_UNIX/AF_VSOCK
		// socket allowlist), optional rlimits, and optional Landlock immediately before execve
		// into the agent shell.
		shimArgs := []string{"/usr/local/bin/locksh-shim", "--drop-caps", "--seccomp", "--deny-net"}
		if (spec.MaxFileSizeMB > 0 || spec.MaxProcesses >= 32 || spec.MaxCPUSec > 0) && d.shimSupportsRlimits(spec.ShimBinary) {
			if spec.MaxFileSizeMB > 0 {
				shimArgs = append(shimArgs, "--max-fsize-mb", strconv.Itoa(spec.MaxFileSizeMB))
			}
			if spec.MaxProcesses >= 32 {
				shimArgs = append(shimArgs, "--max-procs", strconv.Itoa(spec.MaxProcesses))
			}
			if spec.MaxCPUSec > 0 {
				shimArgs = append(shimArgs, "--max-cpu-sec", strconv.Itoa(spec.MaxCPUSec))
			}
		}
		if spec.UseLandlock {
			wsFlag := "--rw"
			if cmd.ReadOnlyWorkspace {
				wsFlag = "--ro"
			}
			shimArgs = append(shimArgs,
				"--strict-landlock",
				"--ro-if-exists", "/usr",
				"--ro-if-exists", "/bin",
				"--ro-if-exists", "/sbin",
				"--ro-if-exists", "/lib",
				"--ro-if-exists", "/lib64",
				"--ro-if-exists", "/etc",
				"--ro-if-exists", "/proc",
				"--rw", "/dev",
				wsFlag, "/workspace",
				"--rw", "/tmp",
				"--rw", "/run/lockai",
			)
			for _, target := range mountedROTargets {
				shimArgs = append(shimArgs, "--ro", target)
			}
		}
		shimArgs = append(shimArgs, "--")
		args = append(args, shimArgs...)
	}
	args = append(args, cmdArgs...)
	return args
}

func (d *BwrapDriver) Checkpoint(_ context.Context, info *SandboxInfo, name string) (string, error) {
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

func (d *BwrapDriver) Restore(_ context.Context, info *SandboxInfo, name string) error {
	wm, err := d.workspaceFor(info)
	if err != nil {
		return err
	}
	return wm.Restore(name)
}

func (d *BwrapDriver) Reset(_ context.Context, info *SandboxInfo, spec SandboxSpec) error {
	wm, err := d.workspaceFor(info)
	if err != nil {
		return err
	}
	return wm.Reset(spec.SeedDir)
}

// Diff compares the sandbox's ephemeral workspace against its original seed baseline.
func (d *BwrapDriver) Diff(info *SandboxInfo) ([]FileChange, error) {
	wm, err := d.workspaceFor(info)
	if err != nil {
		return nil, err
	}
	return wm.DiffFiles()
}

func (d *BwrapDriver) Destroy(_ context.Context, info *SandboxInfo) error {
	if info == nil {
		return nil
	}
	wm, err := d.workspaceFor(info)
	if err != nil {
		return err
	}
	d.mu.Lock()
	delete(d.workspaces, info.ID)
	d.mu.Unlock()

	info.Status = StatusStopped
	return wm.Destroy()
}

func (d *BwrapDriver) workspaceFor(info *SandboxInfo) (*WorkspaceManager, error) {
	if info == nil {
		return nil, errors.New("sandbox info is nil")
	}
	d.mu.Lock()
	wm := d.workspaces[info.ID]
	d.mu.Unlock()
	if wm != nil {
		return wm, nil
	}
	if info.WorkspaceDir == "" || info.ID == "" {
		return nil, errors.New("cannot resolve workspace: missing WorkspaceDir or ID")
	}
	stateDir := filepath.Dir(filepath.Dir(info.WorkspaceDir))
	wm = NewWorkspaceManager(stateDir, info.ID)
	d.mu.Lock()
	if d.workspaces == nil {
		d.workspaces = make(map[string]*WorkspaceManager)
	}
	d.workspaces[info.ID] = wm
	d.mu.Unlock()
	return wm, nil
}

func appendMinimalOSMounts(args []string) []string {
	// Order matters: mount /usr first so usrmerge symlinks (/bin -> usr/bin) resolve cleanly.
	minimalPaths := []string{
		"/usr",
		"/bin",
		"/sbin",
		"/lib",
		"/lib64",
		"/etc/alternatives",
		"/etc/ssl",
		"/etc/ca-certificates",
	}
	for _, p := range minimalPaths {
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err == nil && target != "" {
				args = append(args, "--symlink", target, p)
				continue
			}
		}
		args = append(args, "--ro-bind", p, p)
	}
	return args
}

func appendSocketMounts(args []string, spec SandboxSpec, disableProxy bool) []string {
	brokerPath := strings.TrimPrefix(spec.BrokerSocket, "unix://")
	proxyPath := strings.TrimPrefix(spec.ProxySocket, "unix://")
	if disableProxy {
		proxyPath = ""
	}

	if brokerPath != "" {
		brokerDir := filepath.Dir(brokerPath)
		brokerBase := filepath.Base(brokerPath)
		dedicatedDir := spec.StateDir != "" && isWithinDir(spec.StateDir, brokerDir)
		proxyInSameDir := proxyPath != "" && filepath.Dir(proxyPath) == brokerDir && filepath.Base(proxyPath) == "proxy.sock"
		siblingProxyPresent := false
		if proxyPath == "" {
			if _, statErr := os.Stat(filepath.Join(brokerDir, "proxy.sock")); statErr == nil {
				siblingProxyPresent = true
			}
		}

		if dedicatedDir && brokerBase == "broker.sock" && !disableProxy && !siblingProxyPresent && (proxyPath == "" || proxyInSameDir) {
			_ = os.MkdirAll(brokerDir, 0o700)
			// Mount read-only: Linux permits connect(2) on AF_UNIX sockets inside --ro-bind
			// while blocking unlink/rename/create attacks (EROFS) against broker.sock.
			args = append(args, "--ro-bind", brokerDir, "/run/lockai")
			return args
		}
	}

	args = append(args, "--tmpfs", "/run/lockai")
	if brokerPath != "" {
		if _, err := os.Stat(brokerPath); err == nil {
			args = append(args, "--ro-bind", brokerPath, "/run/lockai/broker.sock")
		}
	}
	if !disableProxy && proxyPath != "" {
		if _, err := os.Stat(proxyPath); err == nil {
			args = append(args, "--ro-bind", proxyPath, "/run/lockai/proxy.sock")
		}
	}
	args = append(args, "--remount-ro", "/run/lockai")
	return args
}

func isProtectedEnvKey(k string) bool {
	trimmed := strings.TrimSpace(k)
	if trimmed == "" || strings.ContainsAny(trimmed, "=\x00") {
		return true
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "LD_") {
		return true
	}
	switch upper {
	case "LOCKAI_SANDBOX_ID",
		"LOCKAI_SESSION_ID",
		"LOCKAI_AGENT_NAME",
		"LOCKAI_ROLE",
		"LOCKAI_BROKER",
		"LOCKAI_SESSION_TOKEN",
		"LOCKAI_PROXY_SOCK",
		"LOCKAI_LANDLOCK",
		"HOME",
		"GCONV_PATH",
		"LOCPATH",
		"NLSPATH",
		"HOSTALIASES",
		"MALLOC_TRACE",
		"RESOLV_HOST_CONF",
		"GETCONF_DIR",
		"GLIBC_TUNABLES",
		"LOCALDOMAIN",
		"RES_OPTIONS",
		"NIS_PATH",
		"IFS",
		"ENV",
		"BASH_ENV",
		"SHELLOPTS",
		"PS4",
		"CDPATH",
		"GLOBIGNORE":
		return true
	default:
		return false
	}
}

func isBlockedEnvEntry(k, v string) bool {
	if isProtectedEnvKey(k) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(k), "TMPDIR") {
		if strings.ContainsRune(v, 0) {
			return true
		}
		clean := filepath.Clean(strings.TrimSpace(v))
		if clean != "/tmp" &&
			!strings.HasPrefix(clean, "/tmp/") &&
			clean != "/workspace" &&
			!strings.HasPrefix(clean, "/workspace/") {
			return true
		}
	}
	return false
}

func sanitizeHostname(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 24 {
			break
		}
	}
	if b.Len() == 0 {
		return "sandbox"
	}
	return strings.Trim(b.String(), "-")
}
