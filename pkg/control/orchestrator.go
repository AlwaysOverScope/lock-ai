package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lock-ai/lock-ai/pkg/broker"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

var (
	// ErrSandboxNotFound indicates no managed sandbox matches the given ID or name.
	ErrSandboxNotFound = errors.New("sandbox not found")
)

// DaemonConfig configures the Lock-AI host control plane daemon and Orchestrator.
type DaemonConfig struct {
	StateDir      string             `json:"state_dir"`
	ExportDir     string             `json:"export_dir"`
	LockctlBinary string             `json:"lockctl_binary"`
	ShimBinary    string             `json:"shim_binary"`
	DefaultDriver runtime.DriverKind `json:"default_driver"`
	DefaultPolicy policy.Policy      `json:"default_policy"`
	PluginDir     string             `json:"plugin_dir"`
	ListenAddr    string             `json:"listen_addr"`
	EnableProxy   bool                                           `json:"enable_proxy"`
	AuditLogPath  string                                         `json:"audit_log_path,omitempty"`
	APIToken      string                                         `json:"-"` // Optional Bearer token; auto-reads LOCKAI_API_TOKEN if empty
	DriverFactory func(runtime.DriverKind) (runtime.Driver, error) `json:"-"` // Optional driver selector override (defaults to runtime.SelectDriver)
}

// CreateSandboxRequest defines parameters for provisioning a new managed sandbox.
type CreateSandboxRequest struct {
	Name           string                `json:"name,omitempty"`
	Driver         runtime.DriverKind    `json:"driver,omitempty"`
	SeedDir        string                `json:"seed_dir,omitempty"`
	PolicyPath     string                `json:"policy_path,omitempty"`
	Policy         *policy.Policy        `json:"policy,omitempty"`
	PolicyRaw      string                `json:"policy_raw,omitempty"`
	ForceCritical  bool                  `json:"force_critical,omitempty"`
	UseLandlock    bool                  `json:"use_landlock,omitempty"`
	UseSeccomp     bool                  `json:"use_seccomp,omitempty"`
	EnableProxy    *bool                 `json:"enable_proxy,omitempty"`
	ReadOnlyMounts []runtime.Mount       `json:"read_only_mounts,omitempty"`
	ExtraEnv       map[string]string     `json:"extra_env,omitempty"`
	CPUs           int                   `json:"cpus,omitempty"`
	MemoryMB       int                   `json:"memory_mb,omitempty"`
	MaxProcesses   int                   `json:"max_processes,omitempty"`
	MaxFileSizeMB  int                   `json:"max_file_size_mb,omitempty"`
	MaxCPUSec      int                   `json:"max_cpu_sec,omitempty"`
	Sessions       []SpawnSessionRequest `json:"sessions,omitempty"`
}

// SpawnSessionRequest defines parameters for spawning an interactive agent/shell session
// inside an existing sandbox.
type SpawnSessionRequest struct {
	Name    string            `json:"name,omitempty"`
	Role    string            `json:"role,omitempty"`
	Cmd     []string          `json:"cmd,omitempty"`
	WorkDir string            `json:"work_dir,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Cols    uint16            `json:"cols,omitempty"`
	Rows    uint16            `json:"rows,omitempty"`
}

// SandboxView is a serializable snapshot of a managed sandbox, its sessions,
// policy summary, checkpoints, and emitted outputs.
type SandboxView struct {
	runtime.SandboxInfo
	SeedDir         string                 `json:"seed_dir,omitempty"`
	UseLandlock     bool                   `json:"use_landlock,omitempty"`
	ProxyEndpoint   string                 `json:"proxy_endpoint,omitempty"`
	PolicyVersion   uint64                 `json:"policy_version"`
	PolicySummary   map[string]any         `json:"policy_summary,omitempty"`
	Sessions        []session.SessionInfo  `json:"sessions"`
	PendingRequests int                    `json:"pending_requests"`
	Outputs         []broker.EmittedOutput `json:"outputs,omitempty"`
}

// PolicyView captures a sandbox's active policy, version, live grants, and summary.
type PolicyView struct {
	Version uint64             `json:"version"`
	Policy  policy.Policy      `json:"policy"`
	Grants  []policy.TempGrant `json:"grants"`
	Summary map[string]any     `json:"summary"`
}

// UpdatePolicyRequest carries a live policy update payload.
type UpdatePolicyRequest struct {
	Policy        *policy.Policy `json:"policy,omitempty"`
	PolicyRaw     string         `json:"policy_raw,omitempty"`
	Actor         string         `json:"actor,omitempty"`
	ForceCritical bool           `json:"force_critical,omitempty"`
}

// UpdatePolicyResponse returns the proof report and resulting policy version.
type UpdatePolicyResponse struct {
	Version uint64             `json:"version"`
	Report  policy.ProofReport `json:"report"`
	Policy  policy.Policy      `json:"policy"`
}

// AddGrantRequest creates a live on-the-fly temporary permission grant.
type AddGrantRequest struct {
	Kind       string   `json:"kind"` // "domain", "capability", "git_push"
	Target     string   `json:"target"`
	Methods    []string `json:"methods,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	SessionID  string   `json:"session_id,omitempty"`
	Actor      string   `json:"actor,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

// RequestDecisionRequest supplies decision details when approving, denying,
// or fulfilling an agent request.
type RequestDecisionRequest struct {
	Actor      string            `json:"actor,omitempty"`
	Note       string            `json:"note,omitempty"`
	TTLSeconds int               `json:"ttl_seconds,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// DriverStatus describes host availability of a runtime driver.
type DriverStatus struct {
	Available bool   `json:"available"`
	Detail    string `json:"detail"`
}

// LandlockStatus describes host Linux Landlock LSM support.
type LandlockStatus struct {
	Available bool `json:"available"`
	ABI       int  `json:"abi"`
}

// HealthStatus is returned by GET /api/health.
type HealthStatus struct {
	OK        bool                    `json:"ok"`
	Drivers   map[string]DriverStatus `json:"drivers"`
	Landlock  LandlockStatus          `json:"landlock"`
	Shim      string                  `json:"shim"`
	Lockctl   string                  `json:"lockctl"`
	Sandboxes int                     `json:"sandboxes"`
	Plugins   int                     `json:"plugins"`
}

// MetricsSnapshot captures live operational and security telemetry across the
// control plane, active sandboxes, sessions, plugins, agent requests, and audit events.
type MetricsSnapshot struct {
	UptimeSeconds      float64 `json:"uptime_seconds"`
	SandboxesActive    int     `json:"sandboxes_active"`
	SessionsTotal      int     `json:"sessions_total"`
	SessionsRunning    int     `json:"sessions_running"`
	PluginsRegistered  int     `json:"plugins_registered"`
	RequestsPending    int     `json:"requests_pending"`
	RequestsApproved   int     `json:"requests_approved"`
	RequestsDenied     int     `json:"requests_denied"`
	RequestsFulfilled  int     `json:"requests_fulfilled"`
	AuditAllows        int64   `json:"audit_allows"`
	AuditDenies        int64   `json:"audit_denies"`
	AuditPolicyUpdates int64   `json:"audit_policy_updates"`
	AuditRequests      int64   `json:"audit_requests"`
}

// ManagedSandbox holds all runtime, policy, broker, proxy, and request state
// for a single active sandbox.
type ManagedSandbox struct {
	mu             sync.RWMutex
	Info           *runtime.SandboxInfo
	Spec           runtime.SandboxSpec
	Driver         runtime.Driver
	Policy         *policy.Engine
	Requests       *requests.Manager
	Broker               *broker.Broker
	Proxy                *broker.EgressProxy
	BrokerListener       net.Listener
	ExtraBrokerListeners []net.Listener
	Cancel               context.CancelFunc

	ctx         context.Context
	sessionSeq  uint64
	proxySocket string
}

// sessionBusAdapter adapts *session.Bus to broker.BusAdapter cleanly.
type sessionBusAdapter struct {
	bus *session.Bus
}

func (a *sessionBusAdapter) Publish(sandboxID, channel, from, kind, body string, data json.RawMessage) protocol.BusMessage {
	return a.bus.Publish(sandboxID, channel, from, kind, body, data)
}

func (a *sessionBusAdapter) Poll(sandboxID, channel string, afterID uint64, limit int) ([]protocol.BusMessage, uint64) {
	resp := a.bus.Poll(sandboxID, channel, afterID, limit)
	return resp.Messages, resp.LastID
}

func (a *sessionBusAdapter) Channels(sandboxID string) []string {
	return a.bus.Channels(sandboxID)
}

func (a *sessionBusAdapter) Subscribe(sandboxID, channel string) (<-chan protocol.BusMessage, func()) {
	return a.bus.Subscribe(sandboxID, channel)
}

var _ broker.SubscribableBus = (*sessionBusAdapter)(nil)

// Orchestrator coordinates sandboxes, per-sandbox brokers/proxies, interactive
// PTY sessions, internal agent bus, external plugins, secrets, and audit logs.
type Orchestrator struct {
	cfg       DaemonConfig
	startedAt time.Time

	mu            sync.RWMutex
	sandboxes     map[string]*ManagedSandbox
	nextVsockCID  uint32
	nextVsockPort uint32
	sessions      *session.Manager
	bus          *session.Bus
	plugins      *requests.PluginRegistry
	pluginSaveMu sync.Mutex
	audit        *policy.AuditLog
	secrets      *broker.SecretVault
}

// NewOrchestrator initializes a host control plane Orchestrator with sensible defaults.
func NewOrchestrator(cfg DaemonConfig) (*Orchestrator, error) {
	if strings.TrimSpace(cfg.StateDir) == "" {
		cfg.StateDir = "./.lockai-state"
	}
	absState, err := filepath.Abs(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state_dir: %w", err)
	}
	cfg.StateDir = absState

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state_dir %q: %w", cfg.StateDir, err)
	}
	_ = os.Chmod(cfg.StateDir, 0o700)

	if strings.TrimSpace(cfg.ExportDir) == "" {
		cfg.ExportDir = filepath.Join(cfg.StateDir, "exports")
	}
	if err := os.MkdirAll(cfg.ExportDir, 0o700); err != nil {
		return nil, fmt.Errorf("create export_dir %q: %w", cfg.ExportDir, err)
	}

	if strings.TrimSpace(cfg.APIToken) == "" {
		cfg.APIToken = strings.TrimSpace(os.Getenv("LOCKAI_API_TOKEN"))
	}

	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:7700"
	}
	if strings.TrimSpace(string(cfg.DefaultDriver)) == "" {
		cfg.DefaultDriver = "auto"
	}
	if isZeroPolicy(cfg.DefaultPolicy) {
		cfg.DefaultPolicy = policy.DefaultPolicy()
	} else {
		cfg.DefaultPolicy.Normalize()
	}

	if strings.TrimSpace(cfg.LockctlBinary) == "" {
		cfg.LockctlBinary = detectBinary("lockctl", []string{
			"./bin/lockctl",
		})
	}
	if strings.TrimSpace(cfg.ShimBinary) == "" {
		cfg.ShimBinary = detectBinary("locksh-shim", []string{
			"./bin/locksh-shim",
			"./rust/locksh-shim/target/release/locksh-shim",
		})
	}

	auditPath := strings.TrimSpace(cfg.AuditLogPath)
	if auditPath == "" {
		auditPath = filepath.Join(cfg.StateDir, "audit.jsonl")
	}
	auditLog, err := policy.NewAuditLog(auditPath, 2000)
	if err != nil {
		return nil, fmt.Errorf("init audit log: %w", err)
	}

	bus := session.NewBus(session.DefaultBusRingSize)
	sessMgr := session.NewManager(bus)
	plugins := requests.NewPluginRegistry()
	secrets := broker.NewSecretVault()

	// Automatically reload persisted external-repo plugins from <StateDir>/plugins.json
	// so operator-registered integrations survive daemon restarts.
	persistedPluginsPath := filepath.Join(cfg.StateDir, "plugins.json")
	if st, statErr := os.Stat(persistedPluginsPath); statErr == nil && !st.IsDir() {
		if _, loadErr := plugins.LoadFile(persistedPluginsPath); loadErr != nil {
			_ = auditLog.Close()
			return nil, fmt.Errorf("load persisted plugins from %q: %w", persistedPluginsPath, loadErr)
		}
	}

	if strings.TrimSpace(cfg.PluginDir) != "" {
		if st, statErr := os.Stat(cfg.PluginDir); statErr == nil && st.IsDir() {
			if _, loadErr := plugins.LoadDir(cfg.PluginDir); loadErr != nil {
				_ = auditLog.Close()
				return nil, fmt.Errorf("load plugins from %q: %w", cfg.PluginDir, loadErr)
			}
		}
	}

	return &Orchestrator{
		cfg:          cfg,
		startedAt:    time.Now().UTC(),
		sandboxes:     make(map[string]*ManagedSandbox),
		nextVsockCID:  3,
		nextVsockPort: protocol.DefaultVsockPt,
		sessions:      sessMgr,
		bus:          bus,
		plugins:      plugins,
		audit:        auditLog,
		secrets:      secrets,
	}, nil
}

// Config returns a copy of the resolved DaemonConfig.
func (o *Orchestrator) Config() DaemonConfig {
	return o.cfg
}

// Plugins returns the shared external-repo PluginRegistry.
func (o *Orchestrator) Plugins() *requests.PluginRegistry {
	return o.plugins
}

// RegisterPlugin registers (or updates) an external-repo plugin manifest in memory
// and atomically persists the registry to <StateDir>/plugins.json (mode 0600).
func (o *Orchestrator) RegisterPlugin(m requests.PluginManifest) (*requests.PluginManifest, error) {
	o.pluginSaveMu.Lock()
	defer o.pluginSaveMu.Unlock()

	reg, err := o.plugins.Register(m)
	if err != nil {
		return nil, err
	}
	if err := o.persistPluginsLocked(); err != nil {
		return nil, fmt.Errorf("persist plugins: %w", err)
	}
	o.audit.Record(policy.AuditEvent{
		Actor:    "operator",
		Action:   "plugin.register",
		Target:   reg.ID,
		Decision: policy.AuditDecisionAllow,
		Reason:   fmt.Sprintf("kind=%s tools=%d", reg.Kind, len(reg.Tools)),
	})
	return reg, nil
}

// UnregisterPlugin removes a plugin by ID and atomically updates <StateDir>/plugins.json.
func (o *Orchestrator) UnregisterPlugin(id string) bool {
	o.pluginSaveMu.Lock()
	defer o.pluginSaveMu.Unlock()

	if !o.plugins.Unregister(id) {
		return false
	}
	_ = o.persistPluginsLocked()
	o.audit.Record(policy.AuditEvent{
		Actor:    "operator",
		Action:   "plugin.unregister",
		Target:   id,
		Decision: policy.AuditDecisionAllow,
	})
	return true
}

func (o *Orchestrator) persistPluginsLocked() error {
	list := o.plugins.List()
	if list == nil {
		list = []*requests.PluginManifest{}
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmpFile, err := os.CreateTemp(o.cfg.StateDir, ".plugins-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	target := filepath.Join(o.cfg.StateDir, "plugins.json")
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// Audit returns the shared AuditLog.
func (o *Orchestrator) Audit() *policy.AuditLog {
	return o.audit
}

// Secrets returns the shared host-side SecretVault.
func (o *Orchestrator) Secrets() *broker.SecretVault {
	return o.secrets
}

// Health probes host runtime drivers, Linux Landlock support, helper binaries,
// and active sandbox/plugin counts.
func (o *Orchestrator) Health() HealthStatus {
	drivers := make(map[string]DriverStatus, 3)
	for _, kind := range []runtime.DriverKind{runtime.DriverBwrap, runtime.DriverFirecracker, runtime.DriverQemu} {
		drv, err := runtime.NewDriver(kind)
		if err != nil {
			drivers[string(kind)] = DriverStatus{Available: false, Detail: err.Error()}
			continue
		}
		ok, detail := drv.Available()
		drivers[string(kind)] = DriverStatus{Available: ok, Detail: detail}
	}

	llOK, llABI := runtime.LandlockAvailable()

	o.mu.RLock()
	sbCount := len(o.sandboxes)
	o.mu.RUnlock()

	return HealthStatus{
		OK:      true,
		Drivers: drivers,
		Landlock: LandlockStatus{
			Available: llOK,
			ABI:       llABI,
		},
		Shim:      o.cfg.ShimBinary,
		Lockctl:   o.cfg.LockctlBinary,
		Sandboxes: sbCount,
		Plugins:   len(o.plugins.List()),
	}
}

// Metrics returns a point-in-time operational and security telemetry snapshot.
func (o *Orchestrator) Metrics() MetricsSnapshot {
	var uptime float64
	if !o.startedAt.IsZero() {
		uptime = time.Since(o.startedAt).Seconds()
		if uptime < 0 {
			uptime = 0
		}
	}

	o.mu.RLock()
	sbs := make([]*ManagedSandbox, 0, len(o.sandboxes))
	for _, sb := range o.sandboxes {
		sbs = append(sbs, sb)
	}
	o.mu.RUnlock()

	snap := MetricsSnapshot{
		UptimeSeconds:   uptime,
		SandboxesActive: len(sbs),
	}

	if o.sessions != nil {
		allSessions := o.sessions.List("")
		snap.SessionsTotal = len(allSessions)
		for _, s := range allSessions {
			if s.Status == session.StatusRunning {
				snap.SessionsRunning++
			}
		}
	}

	if o.plugins != nil {
		snap.PluginsRegistered = len(o.plugins.List())
	}

	for _, sb := range sbs {
		if sb.Requests == nil {
			continue
		}
		for _, req := range sb.Requests.List("") {
			switch req.Status {
			case requests.StatusPending:
				snap.RequestsPending++
			case requests.StatusApproved:
				snap.RequestsApproved++
			case requests.StatusDenied:
				snap.RequestsDenied++
			case requests.StatusFulfilled:
				snap.RequestsFulfilled++
			}
		}
	}

	if o.audit != nil {
		st := o.audit.Stats()
		snap.AuditAllows = st.Allows
		snap.AuditDenies = st.Denies
		snap.AuditPolicyUpdates = st.PolicyUpdates
		snap.AuditRequests = st.Requests
	}

	return snap
}

// CreateSandbox provisions a new isolated sandbox, starts its dedicated host
// broker (and optional egress proxy), binds its policy engine and request manager,
// and optionally spawns initial interactive sessions.
func (o *Orchestrator) CreateSandbox(ctx context.Context, req CreateSandboxRequest) (*SandboxView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	driverKind := req.Driver
	if strings.TrimSpace(string(driverKind)) == "" {
		driverKind = o.cfg.DefaultDriver
	}
	selectDriver := o.cfg.DriverFactory
	if selectDriver == nil {
		selectDriver = runtime.SelectDriver
	}
	drv, err := selectDriver(driverKind)
	if err != nil {
		return nil, err
	}

	pol, err := o.resolveInitialPolicy(req)
	if err != nil {
		return nil, err
	}
	proof := policy.ProveChange(policy.DefaultPolicy(), pol)
	if proof.HasCritical() && !req.ForceCritical {
		return nil, fmt.Errorf("%w: %s", policy.ErrCriticalPolicyBlocked, proof.Summary)
	}

	// Validate & canonicalize SeedDir, ExportDir, and all ReadOnlyMounts sources against
	// policy deny_paths, daemon state/export/plugin dirs, and sensitive host paths
	// before touching disk or launching runtime.
	mountDenyPaths := o.hostMountDenyPaths(pol.Filesystem.DenyPaths)
	if expDir := strings.TrimSpace(pol.Filesystem.ExportDir); expDir != "" {
		canonExp, expErr := validateHostMountSource("filesystem.export_dir", expDir, mountDenyPaths)
		if expErr != nil {
			return nil, expErr
		}
		pol.Filesystem.ExportDir = canonExp
	}
	validatedSeedDir := strings.TrimSpace(req.SeedDir)
	if validatedSeedDir != "" {
		canonSeed, seedErr := validateHostMountSource("seed_dir", validatedSeedDir, mountDenyPaths)
		if seedErr != nil {
			return nil, seedErr
		}
		validatedSeedDir = canonSeed
	}
	var validatedMounts []runtime.Mount
	if len(req.ReadOnlyMounts) > 0 {
		validatedMounts = make([]runtime.Mount, len(req.ReadOnlyMounts))
		for i, m := range req.ReadOnlyMounts {
			validatedMounts[i] = m
			if strings.TrimSpace(m.Source) == "" {
				continue
			}
			canonSrc, mErr := validateHostMountSource("read_only_mounts.source", m.Source, mountDenyPaths)
			if mErr != nil {
				return nil, mErr
			}
			validatedMounts[i].Source = canonSrc
		}
	}

	sbID := o.allocateSandboxID(req.Name)
	sbName := strings.TrimSpace(req.Name)
	if sbName == "" {
		sbName = sbID
	}

	runDir := filepath.Join(o.cfg.StateDir, sbID, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("create sandbox run dir: %w", err)
	}
	_ = os.Chmod(runDir, 0o700)
	brokerSock := filepath.Join(runDir, "broker.sock")

	enableProxy := o.cfg.EnableProxy
	if req.EnableProxy != nil {
		enableProxy = *req.EnableProxy
	}
	proxySock := ""
	if enableProxy {
		proxySock = filepath.Join(runDir, "proxy.sock")
	}

	sbCtx, sbCancel := context.WithCancel(context.Background())

	eng := policy.NewEngine(pol, o.audit)
	reqMgr := requests.NewManager(eng, o.plugins, o.audit)

	ms := &ManagedSandbox{
		Driver:      drv,
		Policy:      eng,
		Requests:    reqMgr,
		Cancel:      sbCancel,
		ctx:         sbCtx,
		proxySocket: proxySock,
	}

	var vsockCID uint32
	var vsockPort uint32
	if drv.Kind() == runtime.DriverFirecracker || drv.Kind() == runtime.DriverQemu {
		vsockCID = o.allocateVsockCID()
	}
	if drv.Kind() == runtime.DriverQemu {
		vsockPort = o.allocateVsockPort()
	}

	brk := broker.New(broker.Config{
		PinnedSandboxID:     sbID,
		RequireSessionToken: true,
		ExpectedVsockCID:    vsockCID,
		Engine:              eng,
		Requests:            reqMgr,
		Plugins:             o.plugins,
		Audit:               o.audit,
		Secrets:             o.secrets,
		Bus:                 &sessionBusAdapter{bus: o.bus},
		WorkspaceResolver: func(sandboxID string) string {
			if sandboxID != sbID {
				return ""
			}
			ms.mu.RLock()
			defer ms.mu.RUnlock()
			if ms.Info != nil {
				return ms.Info.WorkspaceDir
			}
			return ""
		},
		SessionResolver: func(sandboxID, sessionID string) (string, string) {
			if sandboxID != sbID {
				return "", ""
			}
			if sess, ok := o.sessions.Get(sbID, sessionID); ok {
				info := sess.Info()
				return info.Name, info.Role
			}
			return "", ""
		},
		DefaultExportDir: o.cfg.ExportDir,
		EmitLogPath:      filepath.Join(o.cfg.StateDir, sbID, "emitted.jsonl"),
	})
	ms.Broker = brk

	ln, err := brk.ServeUnix(sbCtx, brokerSock)
	if err != nil {
		sbCancel()
		_ = os.RemoveAll(filepath.Join(o.cfg.StateDir, sbID))
		return nil, fmt.Errorf("start sandbox broker: %w", err)
	}
	ms.BrokerListener = ln

	cleanupOnErr := func() {
		sbCancel()
		if ms.BrokerListener != nil {
			_ = ms.BrokerListener.Close()
		}
		for _, extraLn := range ms.ExtraBrokerListeners {
			if extraLn != nil {
				_ = extraLn.Close()
			}
		}
		if ms.Proxy != nil {
			_ = ms.Proxy.Close()
		}
		_ = os.RemoveAll(filepath.Join(o.cfg.StateDir, sbID))
	}

	// MicroVM broker transport listeners:
	// - Firecracker forwards guest connect(CID=2, port=7701) to host UDS "<vsock.sock>_7701".
	// - QEMU/KVM guests connect directly over host AF_VSOCK port 7701.
	switch drv.Kind() {
	case runtime.DriverFirecracker:
		fcBrokerSock := runtime.FirecrackerBrokerSocketPath(o.cfg.StateDir, sbID)
		fcLn, fcErr := brk.ServeUnix(sbCtx, fcBrokerSock)
		if fcErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start firecracker vsock broker listener: %w", fcErr)
		}
		ms.ExtraBrokerListeners = append(ms.ExtraBrokerListeners, fcLn)
	case runtime.DriverQemu:
		vsockLn, vsockErr := brk.ServeVsockForCID(sbCtx, vsockPort, vsockCID)
		if vsockErr == nil {
			ms.ExtraBrokerListeners = append(ms.ExtraBrokerListeners, vsockLn)
		} else if _, isRealQemu := drv.(*runtime.QemuDriver); isRealQemu {
			cleanupOnErr()
			return nil, fmt.Errorf("start qemu vsock broker listener: %w", vsockErr)
		}
	}

	proxy := broker.NewEgressProxy(eng, o.secrets, o.audit)
	proxy.SetContext(sbID, "", "")
	proxy.SetSessionTokenResolver(brk.ResolveSessionToken)
	if enableProxy {
		if err := proxy.StartUnix(proxySock); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start sandbox egress proxy: %w", err)
		}
	}
	// Always start an authenticated loopback TCP CONNECT proxy for host-side git
	// HTTPS operations so DNS/IP pinning via SafeDialContext is enforced even
	// when the sandbox-facing proxy.sock is disabled.
	if tcpErr := proxy.StartTCP("127.0.0.1:0"); tcpErr == nil {
		if tcpURL := proxy.TCPProxyURL(); tcpURL != "" {
			brk.SetProxyURL(tcpURL)
		}
	}
	ms.Proxy = proxy

	cpus := req.CPUs
	if cpus <= 0 {
		cpus = pol.Resources.MaxCPUs
	}
	memMB := req.MemoryMB
	if memMB <= 0 {
		memMB = pol.Resources.MemoryMB
	}
	maxFileSizeMB := req.MaxFileSizeMB
	if maxFileSizeMB <= 0 && pol.Resources.MaxDiskMB > 0 {
		maxFileSizeMB = pol.Resources.MaxDiskMB
	}
	// Note: RLIMIT_NPROC on Linux is enforced per host UID across ALL processes/threads,
	// not per PID namespace. Never pass DefaultPolicy().Resources.MaxProcesses automatically
	// (which could immediately fail fork() on busy hosts); only apply explicit caller opt-in.
	maxProcesses := req.MaxProcesses
	maxCPUSec := req.MaxCPUSec

	useSeccomp := req.UseSeccomp
	if !useSeccomp && strings.TrimSpace(o.cfg.ShimBinary) != "" {
		useSeccomp = true
	}

	spec := runtime.SandboxSpec{
		ID:             sbID,
		Name:           sbName,
		Driver:         drv.Kind(),
		SeedDir:        validatedSeedDir,
		StateDir:       o.cfg.StateDir,
		BrokerSocket:   brokerSock,
		ProxySocket:    proxySock,
		LockctlBinary:  o.cfg.LockctlBinary,
		ShimBinary:     o.cfg.ShimBinary,
		ReadOnlyMounts: validatedMounts,
		ExtraEnv:       req.ExtraEnv,
		CPUs:           cpus,
		MemoryMB:       memMB,
		VsockCID:       vsockCID,
		VsockPort:      vsockPort,
		KernelPath:     strings.TrimSpace(os.Getenv("LOCKAI_KERNEL_PATH")),
		RootfsPath:     strings.TrimSpace(os.Getenv("LOCKAI_ROOTFS_PATH")),
		UseLandlock:    req.UseLandlock,
		UseSeccomp:     useSeccomp,
		MaxProcesses:   maxProcesses,
		MaxFileSizeMB:  maxFileSizeMB,
		MaxCPUSec:      maxCPUSec,
	}
	ms.Spec = spec

	info, err := drv.Create(ctx, spec)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("create sandbox runtime: %w", err)
	}
	ms.Info = info

	o.mu.Lock()
	o.sandboxes[sbID] = ms
	o.mu.Unlock()

	o.audit.Record(policy.AuditEvent{
		SandboxID: sbID,
		Actor:     "orchestrator",
		Action:    "sandbox.create",
		Target:    sbName,
		Decision:  policy.AuditDecisionAllow,
		Reason:    fmt.Sprintf("driver=%s boot_ms=%d", drv.Kind(), info.BootDurationMs),
	})

	// Optionally spawn initial sessions inside the new sandbox.
	for _, sReq := range req.Sessions {
		if _, err := o.SpawnSession(ctx, sbID, sReq); err != nil {
			_ = o.DestroySandbox(context.Background(), sbID)
			return nil, fmt.Errorf("spawn initial session %q: %w", sReq.Name, err)
		}
	}

	return o.buildSandboxView(ms), nil
}

// GetSandbox looks up a ManagedSandbox by exact ID or friendly Name.
func (o *Orchestrator) GetSandbox(idOrName string) (*ManagedSandbox, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()

	if sb, ok := o.sandboxes[idOrName]; ok {
		return sb, true
	}
	for _, sb := range o.sandboxes {
		sb.mu.RLock()
		name := ""
		if sb.Info != nil {
			name = sb.Info.Name
		}
		sb.mu.RUnlock()
		if name == idOrName {
			return sb, true
		}
	}
	return nil, false
}

// GetSandboxView returns a serializable SandboxView snapshot for idOrName.
func (o *Orchestrator) GetSandboxView(idOrName string) (*SandboxView, bool) {
	sb, ok := o.GetSandbox(idOrName)
	if !ok {
		return nil, false
	}
	return o.buildSandboxView(sb), true
}

// ListSandboxes returns SandboxView snapshots for all active sandboxes sorted by creation time.
func (o *Orchestrator) ListSandboxes() []SandboxView {
	o.mu.RLock()
	list := make([]*ManagedSandbox, 0, len(o.sandboxes))
	for _, sb := range o.sandboxes {
		list = append(list, sb)
	}
	o.mu.RUnlock()

	out := make([]SandboxView, 0, len(list))
	for _, sb := range list {
		out = append(out, *o.buildSandboxView(sb))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// CheckpointSandbox creates a named workspace snapshot for sandbox id.
func (o *Orchestrator) CheckpointSandbox(ctx context.Context, id, name string) (string, error) {
	sb, ok := o.GetSandbox(id)
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrSandboxNotFound, id)
	}
	sb.mu.Lock()
	resolved, err := sb.Driver.Checkpoint(ctx, sb.Info, name)
	sbID := sb.Info.ID
	sb.mu.Unlock()
	if err != nil {
		return "", err
	}
	o.audit.Record(policy.AuditEvent{
		SandboxID: sbID,
		Actor:     "operator",
		Action:    "sandbox.checkpoint",
		Target:    resolved,
		Decision:  policy.AuditDecisionAllow,
	})
	return resolved, nil
}

// stopAllSessionsForSandbox synchronously revokes all broker session tokens
// for sbID and stops every running session in the sandbox so stopped sessions
// cannot reuse their credentials while or after control returns.
func (o *Orchestrator) stopAllSessionsForSandbox(sb *ManagedSandbox, sbID string) {
	if sb != nil && sb.Broker != nil {
		sb.Broker.RevokeSessionTokensForSandbox(sbID)
	}
	o.sessions.StopAllForSandbox(sbID)
	if sb != nil && sb.Broker != nil {
		sb.Broker.RevokeSessionTokensForSandbox(sbID)
	}
}

// RestoreSandbox stops active sessions and restores a sandbox's workspace to a named checkpoint.
func (o *Orchestrator) RestoreSandbox(ctx context.Context, id, name string) error {
	sb, ok := o.GetSandbox(id)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSandboxNotFound, id)
	}
	sb.mu.RLock()
	sbID := sb.Info.ID
	sb.mu.RUnlock()

	o.stopAllSessionsForSandbox(sb, sbID)

	sb.mu.Lock()
	err := sb.Driver.Restore(ctx, sb.Info, name)
	sb.mu.Unlock()
	if err != nil {
		return err
	}
	o.audit.Record(policy.AuditEvent{
		SandboxID: sbID,
		Actor:     "operator",
		Action:    "sandbox.restore",
		Target:    name,
		Decision:  policy.AuditDecisionAllow,
	})
	return nil
}

// ResetSandbox stops active sessions and resets the ephemeral workspace back to its clean seed.
func (o *Orchestrator) ResetSandbox(ctx context.Context, id string) error {
	sb, ok := o.GetSandbox(id)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSandboxNotFound, id)
	}
	sb.mu.RLock()
	sbID := sb.Info.ID
	sb.mu.RUnlock()

	o.stopAllSessionsForSandbox(sb, sbID)

	sb.mu.Lock()
	err := sb.Driver.Reset(ctx, sb.Info, sb.Spec)
	sb.mu.Unlock()
	if err != nil {
		return err
	}
	o.audit.Record(policy.AuditEvent{
		SandboxID: sbID,
		Actor:     "operator",
		Action:    "sandbox.reset",
		Target:    sbID,
		Decision:  policy.AuditDecisionAllow,
	})
	return nil
}

// DiffSandbox inspects ephemeral workspace changes (added, modified, deleted)
// relative to the sandbox's original seed baseline.
func (o *Orchestrator) DiffSandbox(id string) ([]runtime.FileChange, error) {
	sb, ok := o.GetSandbox(id)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSandboxNotFound, id)
	}

	sb.mu.RLock()
	defer sb.mu.RUnlock()

	var (
		changes []runtime.FileChange
		err     error
	)
	if dp, ok := sb.Driver.(runtime.DiffProvider); ok {
		changes, err = dp.Diff(sb.Info)
	} else {
		changes, err = runtime.NewWorkspaceManager(o.cfg.StateDir, sb.Info.ID).DiffFiles()
	}
	if err != nil {
		return nil, err
	}
	if changes == nil {
		changes = []runtime.FileChange{}
	}
	return changes, nil
}

// DestroySandbox stops all sessions, shuts down the broker and proxy, destroys
// runtime workspace state, and removes the sandbox from the Orchestrator.
func (o *Orchestrator) DestroySandbox(ctx context.Context, id string) error {
	sb, ok := o.GetSandbox(id)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSandboxNotFound, id)
	}

	sb.mu.RLock()
	sbID := sb.Info.ID
	sbName := sb.Info.Name
	sb.mu.RUnlock()

	o.mu.Lock()
	delete(o.sandboxes, sbID)
	o.mu.Unlock()

	o.stopAllSessionsForSandbox(sb, sbID)

	if sb.Cancel != nil {
		sb.Cancel()
	}
	if sb.BrokerListener != nil {
		_ = sb.BrokerListener.Close()
	}
	for _, extraLn := range sb.ExtraBrokerListeners {
		if extraLn != nil {
			_ = extraLn.Close()
		}
	}
	if sb.Broker != nil {
		sb.Broker.ClearSandbox(sbID)
	}
	if o.secrets != nil && sb.Policy != nil {
		o.secrets.UnbindEngine(sb.Policy)
	}
	if sb.Proxy != nil {
		_ = sb.Proxy.Close()
	}

	sb.mu.Lock()
	err := sb.Driver.Destroy(ctx, sb.Info)
	sb.mu.Unlock()

	_ = os.RemoveAll(filepath.Join(o.cfg.StateDir, sbID))

	o.audit.Record(policy.AuditEvent{
		SandboxID: sbID,
		Actor:     "operator",
		Action:    "sandbox.destroy",
		Target:    sbName,
		Decision:  policy.AuditDecisionAllow,
	})
	return err
}

// SpawnSession prepares a locked-down command inside sandboxID and spawns an
// interactive PTY session sharing that sandbox's workspace and broker.
func (o *Orchestrator) SpawnSession(ctx context.Context, sandboxID string, req SpawnSessionRequest) (*session.SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}

	sb.mu.Lock()
	sb.sessionSeq++
	seq := sb.sessionSeq
	infoCopy := *sb.Info
	specCopy := sb.Spec
	sbCtx := sb.ctx
	sb.mu.Unlock()

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = fmt.Sprintf("agent-%d", seq)
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = name
	}

	cmdArgs := req.Cmd
	if len(cmdArgs) == 0 {
		cmdArgs = []string{"/bin/sh"}
	}

	sessionToken, err := mintSessionToken()
	if err != nil {
		return nil, fmt.Errorf("mint session token: %w", err)
	}
	// Pre-register the session token before starting the child process so even an
	// immediate broker call on startup authenticates without a startup race.
	if sb.Broker != nil {
		sb.Broker.RegisterSessionToken(sessionToken, broker.SessionIdentity{
			SandboxID: infoCopy.ID,
			SessionID: name,
			AgentName: name,
			Role:      role,
		})
	}

	polSnap := sb.Policy.Snapshot()
	// Re-validate ReadOnlyMounts against current policy deny_paths and daemon state dirs
	// before spawning each session to defeat symlink swaps or live deny_paths updates.
	if len(specCopy.ReadOnlyMounts) > 0 {
		mountDenyPaths := o.hostMountDenyPaths(polSnap.Filesystem.DenyPaths)
		mountsCopy := make([]runtime.Mount, len(specCopy.ReadOnlyMounts))
		copy(mountsCopy, specCopy.ReadOnlyMounts)
		for i, m := range mountsCopy {
			if strings.TrimSpace(m.Source) == "" {
				continue
			}
			canonSrc, mErr := validateHostMountSource("read_only_mounts.source", m.Source, mountDenyPaths)
			if mErr != nil {
				if sb.Broker != nil {
					sb.Broker.RevokeSessionToken(sessionToken)
				}
				return nil, mErr
			}
			mountsCopy[i].Source = canonSrc
		}
		specCopy.ReadOnlyMounts = mountsCopy
	}
	readOnlyWS := false
	for _, key := range []string{name, role} {
		if key == "" {
			continue
		}
		if ov := polSnap.SessionOverrides[key]; ov != nil && ov.ReadOnlyWorkspace {
			readOnlyWS = true
			break
		}
	}

	webFetchAllowed := sb.Policy.CheckCapability(infoCopy.ID, name, role, "web.fetch").Allowed
	disableProxy := !webFetchAllowed
	if disableProxy {
		specCopy.ProxySocket = ""
	}

	cmdSpec := runtime.CommandSpec{
		Args:              cmdArgs,
		WorkDir:           req.WorkDir,
		Env:               req.Env,
		SessionID:         name,
		AgentName:         name,
		Role:              role,
		SessionToken:      sessionToken,
		ReadOnlyWorkspace: readOnlyWS,
		DisableProxy:      disableProxy,
	}

	var sess *session.Session
	if sd, ok := sb.Driver.(runtime.StreamDriver); ok {
		guestPTY, streamErr := sd.OpenSessionStream(sbCtx, &infoCopy, specCopy, cmdSpec, req.Cols, req.Rows)
		if streamErr != nil {
			if sb.Broker != nil {
				sb.Broker.RevokeSessionToken(sessionToken)
			}
			return nil, fmt.Errorf("open sandbox session stream: %w", streamErr)
		}
		sess, err = o.sessions.SpawnStream(infoCopy.ID, name, role, cmdArgs, guestPTY)
		if err != nil {
			_ = guestPTY.Close()
			if sb.Broker != nil {
				sb.Broker.RevokeSessionToken(sessionToken)
			}
			return nil, err
		}
	} else {
		execCmd, prepErr := sb.Driver.PrepareCommand(sbCtx, &infoCopy, specCopy, cmdSpec)
		if prepErr != nil {
			if sb.Broker != nil {
				sb.Broker.RevokeSessionToken(sessionToken)
			}
			return nil, fmt.Errorf("prepare sandbox command: %w", prepErr)
		}

		sess, err = o.sessions.Spawn(ctx, infoCopy.ID, name, role, execCmd, req.Cols, req.Rows)
		if err != nil {
			if sb.Broker != nil {
				sb.Broker.RevokeSessionToken(sessionToken)
			}
			return nil, err
		}
	}

	sInfo := sess.Info()
	if sb.Broker != nil {
		// Rebind token to the canonical generated session ID and auto-revoke on exit.
		sb.Broker.RegisterSessionToken(sessionToken, broker.SessionIdentity{
			SandboxID: infoCopy.ID,
			SessionID: sInfo.ID,
			AgentName: sInfo.Name,
			Role:      sInfo.Role,
		})
		go func(brk *broker.Broker, tok string, done <-chan struct{}) {
			<-done
			brk.RevokeSessionToken(tok)
		}(sb.Broker, sessionToken, sess.Done())
	}

	// Enforce per-session wall-clock timeout from policy resources if configured.
	if timeoutSec := polSnap.Resources.SessionTimeoutSec; timeoutSec > 0 {
		timeout := time.Duration(timeoutSec) * time.Second
		go func(sbID, sessID, sessName string, s *session.Session, parentCtx context.Context, d time.Duration) {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-s.Done():
				return
			case <-parentCtx.Done():
				return
			case <-timer.C:
				o.audit.Record(policy.AuditEvent{
					SandboxID: sbID,
					SessionID: sessID,
					Actor:     "orchestrator",
					Action:    "session.timeout",
					Target:    sessName,
					Decision:  policy.AuditDecisionDeny,
					Reason:    fmt.Sprintf("session exceeded timeout (%ds)", timeoutSec),
				})
				if err := o.StopSession(sbID, sessID); err != nil {
					_ = s.Stop()
				}
			}
		}(infoCopy.ID, sInfo.ID, sInfo.Name, sess, sbCtx, timeout)
	}

	o.audit.Record(policy.AuditEvent{
		SandboxID: infoCopy.ID,
		SessionID: sInfo.ID,
		Actor:     role,
		Action:    "session.spawn",
		Target:    sInfo.Name,
		Decision:  policy.AuditDecisionAllow,
		Metadata: map[string]string{
			"command": strings.Join(cmdArgs, " "),
		},
	})
	return &sInfo, nil
}

// ListSessions returns metadata for all sessions inside sandboxID.
func (o *Orchestrator) ListSessions(sandboxID string) []session.SessionInfo {
	if sb, ok := o.GetSandbox(sandboxID); ok {
		sb.mu.RLock()
		sandboxID = sb.Info.ID
		sb.mu.RUnlock()
	}
	return o.sessions.List(sandboxID)
}

// GetSession looks up a live session inside sandboxID by ID or name.
func (o *Orchestrator) GetSession(sandboxID, sessID string) (*session.Session, bool) {
	if sb, ok := o.GetSandbox(sandboxID); ok {
		sb.mu.RLock()
		sandboxID = sb.Info.ID
		sb.mu.RUnlock()
	}
	return o.sessions.Get(sandboxID, sessID)
}

// WriteSessionInput writes keystrokes or prompt text to a live session's PTY.
func (o *Orchestrator) WriteSessionInput(sandboxID, sessID string, data []byte) error {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()
	return o.sessions.WriteInput(realID, sessID, data)
}

// ResizeSession resizes a live session's PTY dimensions.
func (o *Orchestrator) ResizeSession(sandboxID, sessID string, cols, rows uint16) error {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()
	return o.sessions.Resize(realID, sessID, cols, rows)
}

// SubscribeSession returns a session's scrollback buffer, live output channel,
// and idempotent unsubscribe function.
func (o *Orchestrator) SubscribeSession(sandboxID, sessID string) ([]byte, <-chan []byte, func(), error) {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()
	return o.sessions.Subscribe(realID, sessID)
}

// StopSession terminates a single session inside sandboxID and revokes its
// cryptographic broker session token(s).
func (o *Orchestrator) StopSession(sandboxID, sessID string) error {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()

	var canonicalID, sessName string
	if sess, found := o.sessions.Get(realID, sessID); found {
		info := sess.Info()
		canonicalID = info.ID
		sessName = info.Name
	}

	err := o.sessions.Stop(realID, sessID)
	if sb.Broker != nil {
		if canonicalID != "" {
			sb.Broker.RevokeSessionTokensForSession(canonicalID)
		}
		if sessName != "" && sessName != canonicalID {
			sb.Broker.RevokeSessionTokensForSession(sessName)
		}
		if canonicalID == "" && sessID != "" {
			sb.Broker.RevokeSessionTokensForSession(sessID)
		}
	}
	return err
}

// EmittedOutputs returns structured outputs emitted from sandboxID via emit.response.
func (o *Orchestrator) EmittedOutputs(sandboxID string) []broker.EmittedOutput {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok || sb.Broker == nil {
		return []broker.EmittedOutput{}
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()
	return sb.Broker.EmittedOutputs(realID)
}

// BusMessages polls recent internal agent-to-agent messages inside sandboxID.
func (o *Orchestrator) BusMessages(sandboxID, channel string, afterID uint64, limit int) protocol.BusPollResponse {
	if sb, ok := o.GetSandbox(sandboxID); ok {
		sb.mu.RLock()
		sandboxID = sb.Info.ID
		sb.mu.RUnlock()
	}
	return o.bus.Poll(sandboxID, channel, afterID, limit)
}

// BusChannels returns active channel names on sandboxID's internal bus.
func (o *Orchestrator) BusChannels(sandboxID string) []string {
	if sb, ok := o.GetSandbox(sandboxID); ok {
		sb.mu.RLock()
		sandboxID = sb.Info.ID
		sb.mu.RUnlock()
	}
	chans := o.bus.Channels(sandboxID)
	if chans == nil {
		return []string{}
	}
	return chans
}

// PublishBus publishes a message onto sandboxID's internal agent bus (e.g. from the operator UI).
func (o *Orchestrator) PublishBus(sandboxID, channel, from, kind, body string, data json.RawMessage) (protocol.BusMessage, error) {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return protocol.BusMessage{}, fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()
	return o.bus.Publish(realID, channel, from, kind, body, data), nil
}

// AddGrant applies a live on-the-fly TempGrant to sandboxID's policy engine.
func (o *Orchestrator) AddGrant(sandboxID string, req AddGrantRequest) (policy.TempGrant, error) {
	sb, ok := o.GetSandbox(sandboxID)
	if !ok {
		return policy.TempGrant{}, fmt.Errorf("%w: %s", ErrSandboxNotFound, sandboxID)
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return policy.TempGrant{}, errors.New("grant target is required")
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "operator"
	}
	var exp *time.Time
	if req.TTLSeconds > 0 {
		t := time.Now().UTC().Add(time.Duration(req.TTLSeconds) * time.Second)
		exp = &t
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		if strings.TrimSpace(req.SessionID) != "" {
			scope = policy.GrantScopeSession
		} else {
			scope = policy.GrantScopeSandbox
		}
	}

	switch kind {
	case policy.GrantKindDomain:
		return sb.Policy.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindDomain,
			Target:    target,
			Methods:   req.Methods,
			Scope:     scope,
			SessionID: req.SessionID,
			GrantedBy: actor,
			Reason:    req.Reason,
			ExpiresAt: exp,
		})
	case policy.GrantKindCapability:
		return sb.Policy.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindCapability,
			Target:    target,
			Scope:     scope,
			SessionID: req.SessionID,
			GrantedBy: actor,
			Reason:    req.Reason,
			ExpiresAt: exp,
		})
	case policy.GrantKindGitPush:
		return sb.Policy.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindGitPush,
			Target:    target,
			Scope:     scope,
			SessionID: req.SessionID,
			GrantedBy: actor,
			Reason:    req.Reason,
			ExpiresAt: exp,
		})
	default:
		return policy.TempGrant{}, fmt.Errorf("invalid grant kind %q (expected domain, capability, or git_push)", req.Kind)
	}
}

// Close gracefully tears down all active sandboxes, sessions, brokers, proxies,
// and closes the audit log.
func (o *Orchestrator) Close() error {
	o.mu.RLock()
	ids := make([]string, 0, len(o.sandboxes))
	for id := range o.sandboxes {
		ids = append(ids, id)
	}
	o.mu.RUnlock()

	var errs []error
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, id := range ids {
		if err := o.DestroySandbox(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	if o.audit != nil {
		if err := o.audit.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (o *Orchestrator) buildSandboxView(sb *ManagedSandbox) *SandboxView {
	sb.mu.RLock()
	infoCopy := *sb.Info
	if sb.Info.Checkpoints != nil {
		infoCopy.Checkpoints = append([]string(nil), sb.Info.Checkpoints...)
	}
	seedDir := sb.Spec.SeedDir
	useLandlock := sb.Spec.UseLandlock
	proxySock := sb.proxySocket
	sb.mu.RUnlock()

	sessions := o.sessions.List(infoCopy.ID)
	if sessions == nil {
		sessions = []session.SessionInfo{}
	}
	pending := 0
	if sb.Requests != nil {
		pending = len(sb.Requests.List(requests.StatusPending))
	}
	outputs := []broker.EmittedOutput{}
	if sb.Broker != nil {
		outputs = sb.Broker.EmittedOutputs(infoCopy.ID)
	}
	proxyEndpoint := ""
	if proxySock != "" {
		proxyEndpoint = "unix://" + proxySock
	}

	return &SandboxView{
		SandboxInfo:     infoCopy,
		SeedDir:         seedDir,
		UseLandlock:     useLandlock,
		ProxyEndpoint:   proxyEndpoint,
		PolicyVersion:   sb.Policy.Version(),
		PolicySummary:   sb.Policy.Summary("", ""),
		Sessions:        sessions,
		PendingRequests: pending,
		Outputs:         outputs,
	}
}

func (o *Orchestrator) resolveInitialPolicy(req CreateSandboxRequest) (policy.Policy, error) {
	if req.Policy != nil {
		p := req.Policy.Clone()
		p.Normalize()
		return p, nil
	}
	if strings.TrimSpace(req.PolicyRaw) != "" {
		return policy.ParsePolicy([]byte(req.PolicyRaw), "")
	}
	if strings.TrimSpace(req.PolicyPath) != "" {
		return policy.LoadPolicyFile(req.PolicyPath)
	}
	p := o.cfg.DefaultPolicy.Clone()
	p.Normalize()
	return p, nil
}

func (o *Orchestrator) allocateVsockCID() uint32 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.nextVsockCID < 3 {
		o.nextVsockCID = 3
	}
	cid := o.nextVsockCID
	o.nextVsockCID++
	return cid
}

func (o *Orchestrator) allocateVsockPort() uint32 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.nextVsockPort < protocol.DefaultVsockPt {
		o.nextVsockPort = protocol.DefaultVsockPt
	}
	port := o.nextVsockPort
	o.nextVsockPort++
	if o.nextVsockPort == runtime.DefaultFirecrackerGuestExecPort {
		o.nextVsockPort++
	}
	return port
}

func (o *Orchestrator) allocateSandboxID(rawName string) string {
	base := sanitizeID(rawName)
	suffix := randomShortHex(4)

	o.mu.Lock()
	defer o.mu.Unlock()

	var candidate string
	if base != "" {
		if _, exists := o.sandboxes[base]; !exists {
			return base
		}
		candidate = base + "-" + suffix
	} else {
		candidate = "sb-" + suffix
	}
	for {
		if _, exists := o.sandboxes[candidate]; !exists {
			return candidate
		}
		candidate = "sb-" + randomShortHex(4)
	}
}

func sanitizeID(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if (r == '-' || r == '_' || r == ' ') && !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

func mintSessionToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func randomShortHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

var alwaysSensitiveHostPaths = []string{
	"/",
	"/home",
	"/Users",
	"/boot",
	"/etc",
	"/etc/lockai",
	"/var/lib/lockai",
	"/proc",
	"/sys",
	"/dev",
	"/root",
	"/run",
	"/var/run",
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.docker",
	"/var/run/docker.sock",
	"/run/docker.sock",
}

var sensitiveHostPathSegments = map[string]bool{
	".ssh":    true,
	".aws":    true,
	".gnupg":  true,
	".kube":   true,
	".docker": true,
}

func (o *Orchestrator) hostMountDenyPaths(policyDenyPaths []string) []string {
	deny := make([]string, 0, len(policyDenyPaths)+3)
	for _, p := range []string{o.cfg.StateDir, o.cfg.ExportDir, o.cfg.PluginDir} {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			deny = append(deny, trimmed)
		}
	}
	deny = append(deny, policyDenyPaths...)
	return deny
}

func expandHomePath(p, homeDir string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "~" && homeDir != "" {
		return homeDir
	}
	if strings.HasPrefix(trimmed, "~/") && homeDir != "" {
		return filepath.Join(homeDir, trimmed[2:])
	}
	return trimmed
}

// canonicalizePathBestEffort resolves symlinks for p (or its deepest existing ancestor
// if p itself does not yet exist) so symlink-masked paths to sensitive directories are caught.
func canonicalizePathBestEffort(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Walk up until we find an existing ancestor, resolve its symlinks, then rejoin the suffix.
	cur := abs
	var suffix []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

func validateHostMountSource(label, rawPath string, policyDenyPaths []string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("%s cannot be empty", label)
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%s contains NUL byte", label)
	}
	homeDir, _ := os.UserHomeDir()
	expanded := expandHomePath(trimmed, homeDir)
	canon, err := canonicalizePathBestEffort(expanded)
	if err != nil {
		return "", fmt.Errorf("resolve %s %q: %w", label, rawPath, err)
	}

	for _, seg := range strings.Split(filepath.ToSlash(canon), "/") {
		if sensitiveHostPathSegments[seg] {
			return "", fmt.Errorf("%s %q contains denied sensitive path segment %q", label, rawPath, seg)
		}
	}

	denyList := make([]string, 0, len(alwaysSensitiveHostPaths)+len(policyDenyPaths))
	denyList = append(denyList, alwaysSensitiveHostPaths...)
	denyList = append(denyList, policyDenyPaths...)

	sep := string(os.PathSeparator)
	for _, rawDeny := range denyList {
		rawDeny = strings.TrimSpace(rawDeny)
		if rawDeny == "" {
			continue
		}
		expDeny := expandHomePath(rawDeny, homeDir)
		if !filepath.IsAbs(expDeny) {
			continue
		}
		cleanDeny := filepath.Clean(expDeny)
		candidates := []string{cleanDeny}
		if resolvedDeny, rErr := canonicalizePathBestEffort(cleanDeny); rErr == nil && resolvedDeny != cleanDeny {
			candidates = append(candidates, resolvedDeny)
		}
		for _, d := range candidates {
			if d == "/" {
				if canon == "/" {
					return "", fmt.Errorf("%s %q targets denied sensitive host path %q", label, rawPath, rawDeny)
				}
				continue
			}
			// Reject if target is equal to or inside a sensitive path, OR is an ancestor
			// directory that would expose the sensitive path (e.g. mounting $HOME exposes ~/.ssh).
			if canon == d || strings.HasPrefix(canon, d+sep) || strings.HasPrefix(d, canon+sep) {
				return "", fmt.Errorf("%s %q matches denied sensitive host path %q", label, rawPath, rawDeny)
			}
		}
	}
	return canon, nil
}

func isZeroPolicy(p policy.Policy) bool {
	return p.Version == "" &&
		p.Name == "" &&
		p.DefaultAction == "" &&
		len(p.Filesystem.ReadWritePaths) == 0 &&
		len(p.Filesystem.ReadOnlyPaths) == 0 &&
		len(p.Network.AllowDomains) == 0 &&
		len(p.Capabilities.Allow) == 0
}

func detectBinary(name string, fallbacks []string) string {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	candidates = append(candidates, fallbacks...)
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			return abs
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}
