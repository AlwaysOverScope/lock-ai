package requests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	defaultPluginTimeout = 15 * time.Second
	maxPluginResponseLen = 4 * 1024 * 1024 // 4 MiB
)

var (
	// ErrPluginNotFound indicates no registered plugin matches the requested ID or tool.
	ErrPluginNotFound = errors.New("plugin or tool not found")
	// ErrPluginDisabled indicates the matched plugin is currently disabled.
	ErrPluginDisabled = errors.New("plugin is disabled")

	// reservedPluginToolNamespaces are built-in capability prefixes that external
	// plugins may never register tools under (prevents shadowing built-ins, nested
	// plugin.plugin.* prefix stripping tricks, or inheriting built-in allowlist
	// patterns such as bus.*, session.*, request.*).
	reservedPluginToolNamespaces = []string{
		"plugin.",
		"bus.",
		"session.",
		"request.",
		"web.",
		"git.",
		"export.",
		"emit.",
		"capability.",
	}
)

// IsReservedPluginToolNamespace reports whether a plugin tool name (with or without
// a leading "plugin." prefix) falls in a reserved built-in capability namespace
// (including nested "plugin.*" prefixes).
func IsReservedPluginToolNamespace(raw string) bool {
	name := normalizeToolName(raw)
	if name == "" {
		return true
	}
	unprefixed := strings.TrimPrefix(name, "plugin.")
	if unprefixed == "" {
		return true
	}
	for _, ns := range reservedPluginToolNamespaces {
		if strings.HasPrefix(unprefixed, ns) || unprefixed == strings.TrimSuffix(ns, ".") {
			return true
		}
	}
	return false
}

// ValidatePluginToolName validates that a plugin tool name contains no wildcards
// (*, ?), whitespace, NUL bytes, empty dot-separated segments, or reserved
// built-in capability namespaces (including double "plugin." prefixes).
func ValidatePluginToolName(raw string) error {
	if raw == "" {
		return errors.New("plugin tool name must not be empty")
	}
	for _, r := range raw {
		if r == '*' || r == '?' || r == 0 || unicode.IsSpace(r) {
			return fmt.Errorf("plugin tool name %q contains disallowed character %q", raw, r)
		}
	}
	name := strings.ToLower(raw)
	for _, seg := range strings.Split(name, ".") {
		if seg == "" {
			return fmt.Errorf("plugin tool name %q must not contain empty segments", raw)
		}
	}
	unprefixed := strings.TrimPrefix(name, "plugin.")
	if unprefixed == "" {
		return fmt.Errorf("plugin tool name %q must not be empty after plugin. prefix", raw)
	}
	for _, ns := range reservedPluginToolNamespaces {
		if strings.HasPrefix(unprefixed, ns) || unprefixed == strings.TrimSuffix(ns, ".") {
			return fmt.Errorf("plugin tool %q uses reserved built-in namespace %q", raw, ns)
		}
	}
	return nil
}

// PluginRegistry manages dynamically registered external-repo plugins and
// dispatches tool invocations and agent request events over HTTP, Unix sockets,
// or external CLI binaries.
type PluginRegistry struct {
	mu             sync.RWMutex
	plugins        map[string]*PluginManifest
	dynamicPlugins map[string]bool   // plugin IDs registered via AllowDynamicRegister
	tools          map[string]string // canonical tool name -> plugin ID
	client         *http.Client
}

// NewPluginRegistry creates an empty PluginRegistry with a hardened HTTP client
// (timeouts configured, redirects disabled to prevent AuthToken leakage).
func NewPluginRegistry() *PluginRegistry {
	return &PluginRegistry{
		plugins:        make(map[string]*PluginManifest),
		dynamicPlugins: make(map[string]bool),
		tools:          make(map[string]string),
		client:         newPluginHTTPClient(nil),
	}
}

type pluginNoLoopbackCtxKey struct{}

func withPluginBlockLoopback(ctx context.Context) context.Context {
	return context.WithValue(ctx, pluginNoLoopbackCtxKey{}, true)
}

func pluginBlocksLoopback(ctx context.Context) bool {
	v, _ := ctx.Value(pluginNoLoopbackCtxKey{}).(bool)
	return v
}

var (
	pluginPrefixCGNAT       = netip.MustParsePrefix("100.64.0.0/10")
	pluginPrefixThisNet     = netip.MustParsePrefix("0.0.0.0/8")
	pluginPrefixBroadcast   = netip.MustParsePrefix("255.255.255.255/32")
	pluginPrefixBenchmark   = netip.MustParsePrefix("198.18.0.0/15")
	pluginPrefixAWSIPv6IMDS = netip.MustParsePrefix("fd00:ec2::254/128")
	pluginPrefixAlibabaIMDS = netip.MustParsePrefix("100.100.100.200/32")
	pluginPrefixNAT64Well   = netip.MustParsePrefix("64:ff9b::/96")
	pluginPrefixNAT64Local  = netip.MustParsePrefix("64:ff9b:1::/48")
	pluginPrefixIPv4Compat  = netip.MustParsePrefix("::/96")
	pluginPrefix6to4        = netip.MustParsePrefix("2002::/16")
	pluginPrefixSiteLocal   = netip.MustParsePrefix("fec0::/10")

	// pluginLookupIPAddr resolves a hostname to IPs; overridable in tests.
	pluginLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
)

func isPluginAlwaysBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return true
	}
	if ip.Is4() {
		if pluginPrefixThisNet.Contains(ip) || pluginPrefixBroadcast.Contains(ip) || pluginPrefixAlibabaIMDS.Contains(ip) || pluginPrefixBenchmark.Contains(ip) {
			return true
		}
	}
	if ip.Is6() {
		if pluginPrefixAWSIPv6IMDS.Contains(ip) ||
			pluginPrefixNAT64Well.Contains(ip) ||
			pluginPrefixNAT64Local.Contains(ip) ||
			pluginPrefix6to4.Contains(ip) ||
			pluginPrefixSiteLocal.Contains(ip) ||
			(pluginPrefixIPv4Compat.Contains(ip) && !ip.IsLoopback()) {
			return true
		}
	}
	return false
}

func isPluginPrivateOrLoopbackIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() {
		return true
	}
	if ip.Is4() && (pluginPrefixCGNAT.Contains(ip) || pluginPrefixBenchmark.Contains(ip)) {
		return true
	}
	if ip.Is6() && (pluginPrefixNAT64Well.Contains(ip) ||
		pluginPrefixNAT64Local.Contains(ip) ||
		pluginPrefixIPv4Compat.Contains(ip) ||
		pluginPrefix6to4.Contains(ip) ||
		pluginPrefixSiteLocal.Contains(ip)) {
		return true
	}
	return false
}

// pluginSafeDialContext blocks cloud metadata/link-local IPs unconditionally and
// blocks DNS names resolving to private/loopback IPs (anti-SSRF / anti-DNS-rebinding),
// while permitting explicit literal 127.0.0.1/::1 (e.g. local plugin sidecars / httptest).
func pluginSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid plugin dial address %q: %w", addr, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("plugin SSRF guard: empty destination host blocked")
	}

	if reqIP, parseErr := netip.ParseAddr(host); parseErr == nil {
		if reqIP.Zone() != "" {
			return nil, fmt.Errorf("plugin SSRF guard: scoped IP %q blocked", host)
		}
		unmapped := reqIP.Unmap()
		if isPluginAlwaysBlockedIP(unmapped) {
			return nil, fmt.Errorf("plugin SSRF guard: destination IP %s is blocked", unmapped)
		}
		// Restrict literal-IP private exemption strictly to exact loopback (127.0.0.1 / ::1)
		// for operator-configured local plugin sidecars/tests; block loopback entirely for
		// dynamically registered HTTP plugins, and always block RFC1918, CGNAT, and IPv6 ULA.
		if isPluginPrivateOrLoopbackIP(unmapped) {
			if pluginBlocksLoopback(ctx) {
				return nil, fmt.Errorf("plugin SSRF guard: loopback/private IP %s is blocked for dynamically registered plugins", unmapped)
			}
			if unmapped != netip.AddrFrom4([4]byte{127, 0, 0, 1}) && unmapped != netip.IPv6Loopback() {
				return nil, fmt.Errorf("plugin SSRF guard: private/non-loopback IP %s is blocked", unmapped)
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(unmapped.String(), port))
	}

	ips, err := pluginLookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve plugin host %q: no IP addresses returned", host)
	}

	validated := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		ip, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("plugin SSRF guard: host %q resolved to invalid IP %v", host, ipAddr.IP)
		}
		if ipAddr.Zone != "" {
			return nil, fmt.Errorf("plugin SSRF guard: host %q resolved to scoped IP %s", host, ipAddr.String())
		}
		unmapped := ip.Unmap()
		if isPluginAlwaysBlockedIP(unmapped) {
			return nil, fmt.Errorf("plugin SSRF guard: host %q resolved to forbidden IP %s", host, unmapped)
		}
		if isPluginPrivateOrLoopbackIP(unmapped) {
			return nil, fmt.Errorf("plugin SSRF guard: host %q resolved to private/loopback IP %s", host, unmapped)
		}
		validated = append(validated, unmapped)
	}

	var lastErr error
	for _, ip := range validated {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no reachable validated plugin IPs")
	}
	return nil, lastErr
}

func newPluginHTTPClient(transport *http.Transport) *http.Client {
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           pluginSafeDialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			IdleConnTimeout:       60 * time.Second,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   8,
		}
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func validateUnixSocketEndpoint(raw string) (string, error) {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return "", errors.New("unix plugin endpoint cannot be empty")
	}
	if strings.HasPrefix(ep, "@") {
		return "", fmt.Errorf("unix plugin endpoint %q must not use abstract socket namespace", raw)
	}
	if strings.ContainsRune(ep, 0) {
		return "", fmt.Errorf("unix plugin endpoint %q contains NUL byte", raw)
	}
	if !filepath.IsAbs(ep) {
		return "", fmt.Errorf("unix plugin endpoint %q must be an absolute path", raw)
	}
	for _, seg := range strings.Split(filepath.ToSlash(ep), "/") {
		if seg == ".." {
			return "", fmt.Errorf("unix plugin endpoint %q must not contain path traversal", raw)
		}
	}
	cleaned := filepath.Clean(ep)
	st, err := os.Lstat(cleaned)
	if err != nil {
		return "", fmt.Errorf("unix plugin endpoint %q stat failed: %w", cleaned, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("unix plugin endpoint %q must not be a symlink", cleaned)
	}
	if st.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("unix plugin endpoint %q is not a Unix domain socket", cleaned)
	}
	return cleaned, nil
}

func validateAndNormalizeManifest(m PluginManifest) (*PluginManifest, error) {
	cp := m.Clone()
	cp.ID = strings.TrimSpace(cp.ID)
	cp.Name = strings.TrimSpace(cp.Name)
	cp.Endpoint = strings.TrimSpace(cp.Endpoint)

	if cp.ID == "" {
		return nil, errors.New("plugin manifest requires non-empty id")
	}
	if cp.Name == "" {
		cp.Name = cp.ID
	}
	switch cp.Kind {
	case PluginKindHTTP, PluginKindUnix, PluginKindExec:
	default:
		return nil, fmt.Errorf("unsupported plugin kind %q (expected http, unix, or exec)", cp.Kind)
	}
	if cp.Endpoint == "" {
		return nil, fmt.Errorf("plugin %q requires non-empty endpoint", cp.ID)
	}
	if cp.Kind == PluginKindHTTP {
		lowerEP := strings.ToLower(cp.Endpoint)
		if !strings.HasPrefix(lowerEP, "http://") && !strings.HasPrefix(lowerEP, "https://") {
			return nil, fmt.Errorf("http plugin %q endpoint must start with http:// or https://", cp.ID)
		}
		parsed, err := url.Parse(cp.Endpoint)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("http plugin %q has invalid endpoint url", cp.ID)
		}
	}
	if cp.Kind == PluginKindUnix {
		cleanedSock, err := validateUnixSocketEndpoint(cp.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("unix plugin %q: %w", cp.ID, err)
		}
		cp.Endpoint = cleanedSock
	}
	if cp.TimeoutMs <= 0 {
		cp.TimeoutMs = int(defaultPluginTimeout / time.Millisecond)
	}
	if cp.RegisteredAt.IsZero() {
		cp.RegisteredAt = time.Now().UTC()
	}
	return cp, nil
}

// Register hot-registers or updates a PluginManifest and indexes its tools.
// Tool name collisions with another registered plugin ID are rejected.
func (r *PluginRegistry) Register(m PluginManifest) (*PluginManifest, error) {
	cp, err := validateAndNormalizeManifest(m)
	if err != nil {
		return nil, err
	}
	return r.registerLocked(cp, true)
}

// registerDynamic handles dynamic plugin registration requested by a trusted
// plugin response. It forbids PluginKindExec and PluginKindUnix, blocks loopback
// and private HTTP endpoints, prevents privilege escalation via AllowDynamicRegister,
// and never overwrites an existing plugin ID or tool.
func (r *PluginRegistry) registerDynamic(m PluginManifest) (*PluginManifest, error) {
	if m.Kind == PluginKindExec || m.Kind == PluginKindUnix {
		return nil, fmt.Errorf("dynamic registration of %s plugins is forbidden", m.Kind)
	}
	cp, err := validateAndNormalizeManifest(m)
	if err != nil {
		return nil, err
	}
	if cp.Kind == PluginKindHTTP {
		parsed, err := url.Parse(cp.Endpoint)
		if err != nil || parsed.Hostname() == "" {
			return nil, fmt.Errorf("dynamic http plugin %q has invalid endpoint url", cp.ID)
		}
		host := strings.ToLower(strings.TrimSpace(strings.Trim(parsed.Hostname(), "[]")))
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return nil, fmt.Errorf("dynamic http plugin %q must not target loopback host %q", cp.ID, host)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			unmapped := ip.Unmap()
			if isPluginAlwaysBlockedIP(unmapped) || isPluginPrivateOrLoopbackIP(unmapped) {
				return nil, fmt.Errorf("dynamic http plugin %q must not target loopback or private IP %s", cp.ID, unmapped)
			}
		}
	}
	cp.AllowDynamicRegister = false
	reg, err := r.registerLocked(cp, false)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.dynamicPlugins == nil {
		r.dynamicPlugins = make(map[string]bool)
	}
	r.dynamicPlugins[cp.ID] = true
	r.mu.Unlock()
	return reg, nil
}

func (r *PluginRegistry) registerLocked(cp *PluginManifest, allowOverwrite bool) (*PluginManifest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !allowOverwrite {
		if _, exists := r.plugins[cp.ID]; exists {
			return nil, fmt.Errorf("plugin id %q is already registered; overwriting via dynamic registration is forbidden", cp.ID)
		}
	}

	// Pre-validate all tool index keys so a collision never leaves partial state.
	type toolMapping struct {
		keys []string
	}
	mappings := make([]toolMapping, 0, len(cp.Tools))
	for _, td := range cp.Tools {
		if td.Name == "" {
			continue
		}
		if err := ValidatePluginToolName(td.Name); err != nil {
			return nil, err
		}
		name := normalizeToolName(td.Name)
		unprefixed := strings.TrimPrefix(name, "plugin.")
		keys := []string{name}
		if strings.HasPrefix(name, "plugin.") {
			keys = append(keys, unprefixed)
		} else {
			keys = append(keys, "plugin."+name)
		}
		for _, k := range keys {
			if ownerID, exists := r.tools[k]; exists && ownerID != cp.ID {
				return nil, fmt.Errorf("tool %q is already registered by plugin %q", td.Name, ownerID)
			}
		}
		mappings = append(mappings, toolMapping{keys: keys})
	}

	// Remove any stale tool mappings previously owned by this plugin ID.
	for toolKey, ownerID := range r.tools {
		if ownerID == cp.ID {
			delete(r.tools, toolKey)
		}
	}

	r.plugins[cp.ID] = cp
	for _, tm := range mappings {
		for _, k := range tm.keys {
			r.tools[k] = cp.ID
		}
	}

	return cp.Clone(), nil
}

// Unregister removes a plugin and all of its tool mappings by ID.
func (r *PluginRegistry) Unregister(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.plugins[id]; !ok {
		return false
	}
	delete(r.plugins, id)
	delete(r.dynamicPlugins, id)
	for toolKey, ownerID := range r.tools {
		if ownerID == id {
			delete(r.tools, toolKey)
		}
	}
	return true
}

// Get returns a copy of the registered PluginManifest by ID.
func (r *PluginRegistry) Get(id string) (*PluginManifest, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.plugins[id]
	if !ok {
		return nil, false
	}
	return m.Clone(), true
}

// List returns all registered plugins sorted by ID.
func (r *PluginRegistry) List() []*PluginManifest {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := make([]string, 0, len(r.plugins))
	for id := range r.plugins {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	out := make([]*PluginManifest, 0, len(ids))
	for _, id := range ids {
		out = append(out, r.plugins[id].Clone())
	}
	return out
}

// LookupTool resolves a tool name (with or without a "plugin." prefix) to its
// owning plugin manifest and tool definition.
func (r *PluginRegistry) LookupTool(toolName string) (*PluginManifest, *PluginToolDef, bool) {
	norm := normalizeToolName(toolName)
	if norm == "" {
		return nil, nil, false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	pluginID, ok := r.tools[norm]
	if !ok {
		return nil, nil, false
	}
	m, ok := r.plugins[pluginID]
	if !ok {
		return nil, nil, false
	}
	for _, td := range m.Tools {
		tNorm := normalizeToolName(td.Name)
		if tNorm == norm || "plugin."+tNorm == norm || strings.TrimPrefix(tNorm, "plugin.") == norm {
			tdCopy := td
			if td.Metadata != nil {
				tdCopy.Metadata = maps.Clone(td.Metadata)
			}
			return m.Clone(), &tdCopy, true
		}
	}
	return m.Clone(), nil, true
}

// ListTools returns protocol.CapabilityDescriptor entries for all enabled
// plugin tools, suitable for returning from capability.list.
func (r *PluginRegistry) ListTools() []protocol.CapabilityDescriptor {
	plugins := r.List()
	var out []protocol.CapabilityDescriptor
	for _, p := range plugins {
		if !p.Enabled {
			continue
		}
		for _, td := range p.Tools {
			capName := td.Name
			if !strings.HasPrefix(strings.ToLower(capName), "plugin.") {
				capName = "plugin." + capName
			}
			cat := td.Category
			if cat == "" {
				cat = "plugin"
			}
			var meta map[string]string
			if td.Metadata != nil {
				meta = maps.Clone(td.Metadata)
			}
			out = append(out, protocol.CapabilityDescriptor{
				Name:        capName,
				Category:    cat,
				Description: td.Description,
				Provider:    p.ID,
				ArgsHint:    td.ArgsHint,
				Metadata:    meta,
			})
		}
	}
	return out
}

// LoadFile loads one PluginManifest (JSON object) or a slice of PluginManifests
// (JSON array) from path and registers them. Manifests that omit "enabled" default
// to enabled=true.
func (r *PluginRegistry) LoadFile(path string) ([]*PluginManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read plugin manifest %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var rawItems []json.RawMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return nil, fmt.Errorf("parse plugin manifest array %q: %w", path, err)
		}
	} else {
		rawItems = []json.RawMessage{trimmed}
	}

	loaded := make([]*PluginManifest, 0, len(rawItems))
	for i, raw := range rawItems {
		var m PluginManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("parse plugin manifest %q[%d]: %w", path, i, err)
		}
		// Default enabled=true if key was omitted in JSON.
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawMap); err == nil {
			if _, hasEnabled := rawMap["enabled"]; !hasEnabled {
				m.Enabled = true
			}
		}
		reg, err := r.Register(m)
		if err != nil {
			return nil, fmt.Errorf("register plugin from %q[%d]: %w", path, i, err)
		}
		loaded = append(loaded, reg)
	}
	return loaded, nil
}

// LoadDir loads all *.json plugin manifests from dir in lexical order.
func (r *PluginRegistry) LoadDir(dir string) ([]*PluginManifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read plugin directory %q: %w", dir, err)
	}
	var all []*PluginManifest
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		loaded, err := r.LoadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return all, err
		}
		all = append(all, loaded...)
	}
	return all, nil
}

// InvokeTool invokes a tool provided by a registered plugin over its configured
// transport (http, unix, or exec), enforcing plugin timeouts.
func (r *PluginRegistry) InvokeTool(ctx context.Context, toolName string, req PluginInvokeRequest) (*PluginInvokeResponse, error) {
	manifest, toolDef, ok := r.LookupTool(toolName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrPluginNotFound, toolName)
	}
	if !manifest.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrPluginDisabled, manifest.ID)
	}

	if req.Tool == "" {
		if toolDef != nil {
			req.Tool = toolDef.Name
		} else {
			req.Tool = toolName
		}
	}

	callCtx, cancel := withPluginTimeout(ctx, manifest.TimeoutMs)
	defer cancel()

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal plugin invoke request: %w", err)
	}

	var respBytes []byte
	switch manifest.Kind {
	case PluginKindHTTP:
		url := strings.TrimRight(manifest.Endpoint, "/") + "/invoke"
		invokeCtx := callCtx
		if r.isDynamicPlugin(manifest.ID) {
			invokeCtx = withPluginBlockLoopback(callCtx)
		}
		respBytes, err = r.doHTTPPost(invokeCtx, r.client, url, manifest.AuthToken, body)
	case PluginKindUnix:
		respBytes, err = r.doUnixPost(callCtx, manifest.Endpoint, "/invoke", manifest.AuthToken, body)
	case PluginKindExec:
		env := []string{
			"LOCKAI_EVENT=invoke",
			"LOCKAI_PLUGIN_ID=" + manifest.ID,
			"LOCKAI_TOOL=" + req.Tool,
		}
		respBytes, err = r.doExec(callCtx, manifest.Endpoint, manifest.Args, env, body)
	default:
		return nil, fmt.Errorf("unsupported plugin kind %q", manifest.Kind)
	}
	if err != nil {
		return nil, fmt.Errorf("invoke tool %q via plugin %q: %w", toolName, manifest.ID, err)
	}

	var resp PluginInvokeResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("decode invoke response from plugin %q: %w", manifest.ID, err)
	}
	return &resp, nil
}

// DispatchRequestEvent notifies enabled plugins subscribed to ar.Kind.
// If a plugin returns a decision with RegisterPlugin != nil, that plugin is
// immediately hot-registered in this registry.
// Returns the first authoritative decision ("approve", "deny", "fulfill") along
// with its plugin ID; otherwise returns any deferred decision or (nil, "", nil).
func (r *PluginRegistry) DispatchRequestEvent(ctx context.Context, ar *AgentRequest) (*PluginRequestDecision, string, error) {
	if r == nil || ar == nil {
		return nil, "", nil
	}
	subscribers := r.subscribersForRequest(ar.Kind)
	if len(subscribers) == 0 {
		return nil, "", nil
	}

	ev := PluginRequestEvent{
		Event:   "agent.request",
		Request: *ar.Clone(),
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return nil, "", fmt.Errorf("marshal plugin request event: %w", err)
	}

	var (
		deferredDec *PluginRequestDecision
		deferredID  string
		errs        []error
	)

	for _, manifest := range subscribers {
		callCtx, cancel := withPluginTimeout(ctx, manifest.TimeoutMs)
		var respBytes []byte
		var callErr error
		switch manifest.Kind {
		case PluginKindHTTP:
			url := strings.TrimRight(manifest.Endpoint, "/") + "/request"
			reqCtx := callCtx
			if r.isDynamicPlugin(manifest.ID) {
				reqCtx = withPluginBlockLoopback(callCtx)
			}
			respBytes, callErr = r.doHTTPPost(reqCtx, r.client, url, manifest.AuthToken, body)
		case PluginKindUnix:
			respBytes, callErr = r.doUnixPost(callCtx, manifest.Endpoint, "/request", manifest.AuthToken, body)
		case PluginKindExec:
			env := []string{
				"LOCKAI_EVENT=request",
				"LOCKAI_PLUGIN_ID=" + manifest.ID,
				"LOCKAI_REQUEST_KIND=" + string(ar.Kind),
			}
			respBytes, callErr = r.doExec(callCtx, manifest.Endpoint, manifest.Args, env, body)
		default:
			callErr = fmt.Errorf("unsupported plugin kind %q", manifest.Kind)
		}
		cancel()

		if callErr != nil {
			errs = append(errs, fmt.Errorf("plugin %q: %w", manifest.ID, callErr))
			continue
		}

		trimmed := bytes.TrimSpace(respBytes)
		if len(trimmed) == 0 {
			continue
		}

		var dec PluginRequestDecision
		if err := json.Unmarshal(trimmed, &dec); err != nil {
			errs = append(errs, fmt.Errorf("plugin %q invalid response json: %w", manifest.ID, err))
			continue
		}

		// Hot-register a newly provisioned plugin ONLY if the responding plugin is
		// explicitly permitted via AllowDynamicRegister.
		if dec.RegisterPlugin != nil {
			if !manifest.AllowDynamicRegister {
				errs = append(errs, fmt.Errorf("plugin %q is not permitted to dynamically register plugins", manifest.ID))
			} else if _, regErr := r.registerDynamic(*dec.RegisterPlugin); regErr != nil {
				errs = append(errs, fmt.Errorf("plugin %q hot-register failed: %w", manifest.ID, regErr))
			}
		}

		action := strings.ToLower(strings.TrimSpace(dec.Action))
		dec.Action = action
		switch action {
		case "approve", "deny", "fulfill":
			return &dec, manifest.ID, nil
		default:
			// Deferred/observed: remember metadata/note, continue checking other plugins.
			if deferredDec == nil {
				cp := dec
				deferredDec = &cp
				deferredID = manifest.ID
			} else if len(dec.Metadata) > 0 {
				if deferredDec.Metadata == nil {
					deferredDec.Metadata = make(map[string]string)
				}
				maps.Copy(deferredDec.Metadata, dec.Metadata)
			}
		}
	}

	if deferredDec != nil {
		return deferredDec, deferredID, nil
	}
	if len(errs) > 0 {
		return nil, "", errors.Join(errs...)
	}
	return nil, "", nil
}

func (r *PluginRegistry) isDynamicPlugin(id string) bool {
	r.mu.RLock()
	dyn := r.dynamicPlugins[id]
	r.mu.RUnlock()
	return dyn
}

func (r *PluginRegistry) subscribersForRequest(kind protocol.AgentRequestKind) []*PluginManifest {
	plugins := r.List()
	var matched []*PluginManifest
	for _, p := range plugins {
		if !p.Enabled {
			continue
		}
		for _, h := range p.HandlesRequests {
			if h == kind || h == "*" {
				matched = append(matched, p)
				break
			}
		}
	}
	return matched
}

func (r *PluginRegistry) doHTTPPost(ctx context.Context, client *http.Client, url, authToken string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPluginResponseLen+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxPluginResponseLen {
		return nil, fmt.Errorf("plugin response exceeds maximum allowed size of %d bytes", maxPluginResponseLen)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func (r *PluginRegistry) doUnixPost(ctx context.Context, socketPath, endpointPath, authToken string, body []byte) ([]byte, error) {
	validSock, err := validateUnixSocketEndpoint(socketPath)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(dialCtx, "unix", validSock)
		},
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := newPluginHTTPClient(transport)
	return r.doHTTPPost(ctx, client, "http://unix"+endpointPath, authToken, body)
}

func minimalExecEnv(extraEnv []string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	env := make([]string, 0, 2+len(extraEnv))
	env = append(env, "PATH="+pathVal)
	if homeVal := os.Getenv("HOME"); homeVal != "" {
		env = append(env, "HOME="+homeVal)
	}
	env = append(env, extraEnv...)
	return env
}

func (r *PluginRegistry) doExec(ctx context.Context, command string, args []string, extraEnv []string, stdinBody []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = minimalExecEnv(extraEnv)
	cmd.Stdin = bytes.NewReader(stdinBody)

	var stdout, stderr bytes.Buffer
	stdoutLim := &limitedBuffer{buf: &stdout, max: maxPluginResponseLen}
	stderrLim := &limitedBuffer{buf: &stderr, max: 64 * 1024}
	cmd.Stdout = stdoutLim
	cmd.Stderr = stderrLim

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("exec %q failed: %w (stderr: %s)", command, err, errMsg)
		}
		return nil, fmt.Errorf("exec %q failed: %w", command, err)
	}
	if stdoutLim.exceeded {
		return nil, fmt.Errorf("exec %q response exceeds maximum allowed size of %d bytes", command, maxPluginResponseLen)
	}
	return stdout.Bytes(), nil
}

type limitedBuffer struct {
	buf      *bytes.Buffer
	max      int
	exceeded bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.max - l.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			l.exceeded = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.exceeded = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func withPluginTimeout(ctx context.Context, timeoutMs int) (context.Context, context.CancelFunc) {
	dur := defaultPluginTimeout
	if timeoutMs > 0 {
		dur = time.Duration(timeoutMs) * time.Millisecond
	}
	return context.WithTimeout(ctx, dur)
}

func normalizeToolName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}
