package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	prefixCGNAT       = netip.MustParsePrefix("100.64.0.0/10")
	prefixThisNet     = netip.MustParsePrefix("0.0.0.0/8")
	prefixBroadcast   = netip.MustParsePrefix("255.255.255.255/32")
	prefixBenchmark   = netip.MustParsePrefix("198.18.0.0/15")
	prefixAWSIPv6IMDS = netip.MustParsePrefix("fd00:ec2::254/128")
	prefixAlibabaIMDS = netip.MustParsePrefix("100.100.100.200/32")
	prefixNAT64Well   = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local  = netip.MustParsePrefix("64:ff9b:1::/48")
	prefixIPv4Compat  = netip.MustParsePrefix("::/96")
	prefix6to4        = netip.MustParsePrefix("2002::/16")
	prefixSiteLocal   = netip.MustParsePrefix("fec0::/10")
)

// ssrfBlockedError indicates a connection was rejected by the SSRF / DNS-rebinding guard.
type ssrfBlockedError struct {
	reason string
}

func (e *ssrfBlockedError) Error() string { return e.reason }

// ipLookupFunc resolves a hostname to IP addresses; overridable in tests.
var defaultLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// isAlwaysBlockedIP returns true for IP ranges that must NEVER be dialed,
// even when explicitly specified as a literal IP (cloud metadata / link-local,
// unspecified 0.0.0.0/8 & ::, multicast, broadcast).
func isAlwaysBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.Zone() != "" {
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
		if prefixThisNet.Contains(ip) || prefixBroadcast.Contains(ip) || prefixAlibabaIMDS.Contains(ip) || prefixBenchmark.Contains(ip) {
			return true
		}
	}
	if ip.Is6() {
		if prefixAWSIPv6IMDS.Contains(ip) ||
			prefixNAT64Well.Contains(ip) ||
			prefixNAT64Local.Contains(ip) ||
			prefix6to4.Contains(ip) ||
			prefixSiteLocal.Contains(ip) ||
			(prefixIPv4Compat.Contains(ip) && !ip.IsLoopback()) {
			return true
		}
	}
	return false
}

// isPrivateOrLoopbackIP returns true for loopback, RFC1918 private, CGNAT,
// benchmarking, NAT64, IPv4-compatible, 6to4, site-local, and IPv6 ULA addresses.
// DNS hostnames resolving to these ranges are always blocked to defeat DNS
// rebinding and SSRF against localhost / internal infrastructure.
func isPrivateOrLoopbackIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() {
		return true
	}
	if ip.Is4() && (prefixCGNAT.Contains(ip) || prefixBenchmark.Contains(ip)) {
		return true
	}
	if ip.Is6() && (prefixNAT64Well.Contains(ip) ||
		prefixNAT64Local.Contains(ip) ||
		prefixIPv4Compat.Contains(ip) ||
		prefix6to4.Contains(ip) ||
		prefixSiteLocal.Contains(ip)) {
		return true
	}
	return false
}

// ValidateHostForDial validates a destination hostname or literal IP against
// the SSRF / DNS-rebinding guard without establishing a TCP connection (used by
// subprocesses such as host-side git.fetch / git.push) and returns the first
// validated canonical IP string so callers (such as ssh -o Hostname=<ip>) can
// pin the connection and eliminate DNS-rebinding TOCTOU windows.
func ValidateHostForDial(ctx context.Context, host string) (string, error) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return "", &ssrfBlockedError{reason: "empty destination host blocked"}
	}
	if reqIP, parseErr := netip.ParseAddr(host); parseErr == nil {
		if reqIP.Zone() != "" {
			return "", &ssrfBlockedError{reason: fmt.Sprintf("scoped IP %q blocked by SSRF guard", host)}
		}
		unmapped := reqIP.Unmap()
		if isAlwaysBlockedIP(unmapped) {
			return "", &ssrfBlockedError{reason: fmt.Sprintf("destination IP %s is blocked by SSRF guard", unmapped)}
		}
		return unmapped.String(), nil
	}

	ips, err := defaultLookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("resolve %q: no IP addresses returned", host)
	}
	var firstValidated netip.Addr
	for _, ipAddr := range ips {
		ip, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return "", &ssrfBlockedError{reason: fmt.Sprintf("host %q resolved to invalid IP %v", host, ipAddr.IP)}
		}
		if ipAddr.Zone != "" {
			return "", &ssrfBlockedError{reason: fmt.Sprintf("host %q resolved to scoped/link-local IP %s", host, ipAddr.String())}
		}
		unmapped := ip.Unmap()
		if isAlwaysBlockedIP(unmapped) {
			return "", &ssrfBlockedError{reason: fmt.Sprintf("SSRF blocked: host %q resolved to forbidden IP %s", host, unmapped)}
		}
		if isPrivateOrLoopbackIP(unmapped) {
			return "", &ssrfBlockedError{reason: fmt.Sprintf("SSRF/DNS-rebinding blocked: host %q resolved to private/loopback IP %s", host, unmapped)}
		}
		if !firstValidated.IsValid() {
			firstValidated = unmapped
		}
	}
	return firstValidated.String(), nil
}

// SafeDialContext resolves address, validates every resolved IP against SSRF
// and DNS-rebinding rules, and dials the validated literal IP directly so there
// is no DNS-rebinding TOCTOU window between lookup and connect.
//
// Rules:
//   - Link-local / cloud metadata (169.254.0.0/16, fe80::/10), unspecified
//     (0.0.0.0/8, ::), broadcast, and multicast are ALWAYS rejected.
//   - Loopback (127.0.0.0/8, ::1), RFC1918 (10/8, 172.16/12, 192.168/16),
//     CGNAT (100.64/10), and ULA (fc00::/7) are rejected for ALL DNS hostnames,
//     and are permitted ONLY when the requested host is itself a literal IP
//     matching that address (having already passed policy allowlist evaluation).
func SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return safeDialWithDialer(ctx, &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}, network, addr)
}

func safeDialWithDialer(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, &ssrfBlockedError{reason: "empty destination host blocked"}
	}

	// Literal IP path.
	if reqIP, parseErr := netip.ParseAddr(host); parseErr == nil {
		if reqIP.Zone() != "" {
			return nil, &ssrfBlockedError{reason: fmt.Sprintf("scoped IP %q blocked by SSRF guard", host)}
		}
		unmapped := reqIP.Unmap()
		if isAlwaysBlockedIP(unmapped) {
			return nil, &ssrfBlockedError{reason: fmt.Sprintf("destination IP %s is blocked by SSRF guard", unmapped)}
		}
		// Literal loopback/private IP is permitted only because the caller already
		// verified policy allowlist/grant on the exact literal IP (e.g. 127.0.0.1).
		return dialer.DialContext(ctx, network, net.JoinHostPort(unmapped.String(), port))
	}

	// DNS hostname path: resolve and validate EVERY returned IP before dialing.
	ips, err := defaultLookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: no IP addresses returned", host)
	}

	validated := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		ip, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, &ssrfBlockedError{reason: fmt.Sprintf("host %q resolved to invalid IP %v", host, ipAddr.IP)}
		}
		if ipAddr.Zone != "" {
			return nil, &ssrfBlockedError{reason: fmt.Sprintf("host %q resolved to scoped/link-local IP %s", host, ipAddr.String())}
		}
		unmapped := ip.Unmap()
		if isAlwaysBlockedIP(unmapped) {
			return nil, &ssrfBlockedError{reason: fmt.Sprintf("SSRF blocked: host %q resolved to forbidden IP %s", host, unmapped)}
		}
		if isPrivateOrLoopbackIP(unmapped) {
			return nil, &ssrfBlockedError{reason: fmt.Sprintf("SSRF/DNS-rebinding blocked: host %q resolved to private/loopback IP %s", host, unmapped)}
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
		lastErr = errors.New("no reachable validated IPs")
	}
	return nil, lastErr
}
