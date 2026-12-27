package common

import (
	"context"
	"fmt"
	"net"
	"sync"
)

// --- Cloud metadata blocklist (always blocked, non-configurable) ---

// cloudMetadataRanges contains IP ranges used by cloud provider metadata services.
// These are the primary SSRF attack targets — blocking them prevents credential theft
// (e.g., AWS IAM keys via 169.254.169.254).
var cloudMetadataRanges []*net.IPNet

// cloudMetadataIPs contains individual cloud metadata IPs outside standard ranges.
var cloudMetadataIPs []net.IP

// nonPublicRanges contains non-public ranges not covered by net.IP.IsPrivate.
var nonPublicRanges []*net.IPNet

func init() {
	// Link-local ranges — cloud metadata endpoints live here.
	// No legitimate reason to make HTTP requests to link-local addresses.
	cidrs := []string{
		"169.254.0.0/16", // IPv4 link-local (AWS/GCP/Azure/DigitalOcean/Oracle metadata)
		"fe80::/10",      // IPv6 link-local
	}
	for _, cidr := range cidrs {
		_, ipNet, _ := net.ParseCIDR(cidr)
		if ipNet != nil {
			cloudMetadataRanges = append(cloudMetadataRanges, ipNet)
		}
	}

	cloudMetadataIPs = []net.IP{
		net.ParseIP("100.100.100.200"), // Alibaba Cloud ECS metadata
		net.ParseIP("fd00:ec2::254"),   // AWS IMDSv2 IPv6
	}

	// Non-public ranges not covered by net.IP.IsPrivate.
	for _, cidr := range []string{
		"100.64.0.0/10", // RFC 6598 shared address space (CGNAT, Tailscale, Alibaba metadata)
		"0.0.0.0/8",     // "this network"; some stacks route it to loopback
	} {
		_, ipNet, _ := net.ParseCIDR(cidr)
		if ipNet != nil {
			nonPublicRanges = append(nonPublicRanges, ipNet)
		}
	}
}

// IsCloudMetadataIP checks if an IP is a known cloud metadata endpoint.
// Always blocked regardless of policy settings.
func IsCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, r := range cloudMetadataRanges {
		if r.Contains(ip) {
			return true
		}
	}
	for _, metaIP := range cloudMetadataIPs {
		if ip.Equal(metaIP) {
			return true
		}
	}
	return false
}

// IsPrivateIP checks if an IP address is private, loopback, link-local, or shared.
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsPrivate() {
		return true
	}
	for _, r := range nonPublicRanges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// --- Per-protocol SSRF policy ---
// Each protocol has an independent "allow private IP" flag.
// Cloud metadata IPs are always blocked regardless of these settings.

var (
	// allowHTTPPrivate controls whether download/httpreq can access private IPs.
	// Default: false (blocked) — HTTP tools are the primary prompt injection vector.
	allowHTTPPrivate   bool
	allowHTTPPrivateMu sync.RWMutex

	// allowMySQLPrivate controls whether the mysql tool can access private IPs.
	// Default: true (allowed) — connecting to local/VM databases is a common use case.
	allowMySQLPrivate   = true
	allowMySQLPrivateMu sync.RWMutex

	// allowRedisPrivate controls whether the redis tool can access private IPs.
	// Default: true (allowed) — connecting to local/VM Redis is a common use case.
	allowRedisPrivate   = true
	allowRedisPrivateMu sync.RWMutex

	// allowSSHPrivate controls whether ssh/sftp tools can access private IPs.
	// Default: true (allowed) — SSH to local VMs and dev servers is a primary use case.
	allowSSHPrivate   = true
	allowSSHPrivateMu sync.RWMutex
)

func GetAllowHTTPPrivate() bool {
	allowHTTPPrivateMu.RLock()
	defer allowHTTPPrivateMu.RUnlock()
	return allowHTTPPrivate
}

func SetAllowHTTPPrivate(v bool) {
	allowHTTPPrivateMu.Lock()
	defer allowHTTPPrivateMu.Unlock()
	allowHTTPPrivate = v
}

func GetAllowMySQLPrivate() bool {
	allowMySQLPrivateMu.RLock()
	defer allowMySQLPrivateMu.RUnlock()
	return allowMySQLPrivate
}

func SetAllowMySQLPrivate(v bool) {
	allowMySQLPrivateMu.Lock()
	defer allowMySQLPrivateMu.Unlock()
	allowMySQLPrivate = v
}

func GetAllowRedisPrivate() bool {
	allowRedisPrivateMu.RLock()
	defer allowRedisPrivateMu.RUnlock()
	return allowRedisPrivate
}

func SetAllowRedisPrivate(v bool) {
	allowRedisPrivateMu.Lock()
	defer allowRedisPrivateMu.Unlock()
	allowRedisPrivate = v
}

func GetAllowSSHPrivate() bool {
	allowSSHPrivateMu.RLock()
	defer allowSSHPrivateMu.RUnlock()
	return allowSSHPrivate
}

func SetAllowSSHPrivate(v bool) {
	allowSSHPrivateMu.Lock()
	defer allowSSHPrivateMu.Unlock()
	allowSSHPrivate = v
}

// CheckHostSSRF resolves a hostname and checks SSRF policy for a given protocol.
// Returns:
//   - resolvedIP: the first resolved IP (for display/logging)
//   - err: non-nil if the connection should be blocked
func CheckHostSSRF(ctx context.Context, host string, allowPrivate bool, toolName string) (resolvedIP string, err error) {
	var ip net.IP

	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
	} else {
		// Resolve hostname
		ips, resolveErr := net.DefaultResolver.LookupHost(ctx, host)
		if resolveErr != nil {
			return "", fmt.Errorf("DNS resolution failed for %s: %v", host, resolveErr)
		}
		if len(ips) == 0 {
			return "", fmt.Errorf("no IP addresses resolved for %s", host)
		}
		ip = net.ParseIP(ips[0])
		if ip == nil {
			return "", fmt.Errorf("invalid resolved IP for %s", host)
		}
	}

	resolvedIP = ip.String()

	// Cloud metadata — always blocked, no override
	if IsCloudMetadataIP(ip) {
		return resolvedIP, fmt.Errorf("blocked: %s is a cloud metadata address (always blocked)", host)
	}

	// Private IP check
	if !allowPrivate && IsPrivateIP(ip) {
		return resolvedIP, fmt.Errorf("blocked: %s (%s) is a private/internal address. Use set_config to enable allow_%s_private if intended", host, resolvedIP, toolName)
	}

	return resolvedIP, nil
}

// ValidateResolvedIPWithPolicy checks resolved IPs against SSRF policy.
// Cloud metadata IPs are always blocked. Private IPs are blocked unless allowPrivate is true.
func ValidateResolvedIPWithPolicy(ips []net.IP, allowPrivate bool) error {
	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses resolved")
	}
	for _, ip := range ips {
		if IsCloudMetadataIP(ip) {
			return fmt.Errorf("SSRF blocked: resolved IP %s is a cloud metadata address", ip)
		}
		if !allowPrivate && IsPrivateIP(ip) {
			return fmt.Errorf("SSRF blocked: resolved IP %s is a private/internal address. Use set_config to enable allow_http_private if intended", ip)
		}
	}
	return nil
}
