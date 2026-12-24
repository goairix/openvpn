package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
)

const (
	// MaxDomainsPerResource bounds how many FQDNs one resource may track.
	MaxDomainsPerResource = 16
	// DefaultFQDNRefreshSeconds is the default background DNS refresh interval.
	DefaultFQDNRefreshSeconds = 60
	// DefaultFQDNGraceSeconds retains previously resolved IPs across DNS rotations to protect active flows.
	DefaultFQDNGraceSeconds = 300
)

var fqdnLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// FQDNConfig governs how the control plane resolves domain-based network resources.
type FQDNConfig struct {
	DNSServers             []netip.Addr `json:",omitempty"`
	RefreshIntervalSeconds int          `json:",omitempty"`
	GraceSeconds           int          `json:",omitempty"`
	EnableIPv6             bool         `json:",omitempty"`
}

// EffectiveRefresh returns the bounded refresh interval in seconds.
func (c FQDNConfig) EffectiveRefresh() time.Duration {
	if c.RefreshIntervalSeconds < 30 {
		return DefaultFQDNRefreshSeconds * time.Second
	}
	return time.Duration(c.RefreshIntervalSeconds) * time.Second
}

// EffectiveGrace returns the grace retention duration for rotated DNS IPs.
func (c FQDNConfig) EffectiveGrace() time.Duration {
	if c.GraceSeconds < 0 {
		return 0
	}
	if c.GraceSeconds == 0 {
		return DefaultFQDNGraceSeconds * time.Second
	}
	return time.Duration(c.GraceSeconds) * time.Second
}

// NormalizeAndValidate checks DNS servers and timing bounds on FQDNConfig.
func (c *FQDNConfig) NormalizeAndValidate() error {
	if len(c.DNSServers) > 3 {
		return accesserr.ErrInvalidResource.WithMessage("FQDN 解析 DNS 服务器最多配置 3 个")
	}
	deduped := make([]netip.Addr, 0, len(c.DNSServers))
	for _, ip := range c.DNSServers {
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("无效的内网 DNS 服务器地址 %s", ip))
		}
		if !slices.Contains(deduped, ip) {
			deduped = append(deduped, ip)
		}
	}
	if len(deduped) == 0 {
		c.DNSServers = nil
	} else {
		c.DNSServers = deduped
	}
	if c.RefreshIntervalSeconds != 0 && (c.RefreshIntervalSeconds < 30 || c.RefreshIntervalSeconds > 3600) {
		return accesserr.ErrInvalidResource.WithMessage("FQDN 刷新周期须在 30–3600 秒之间")
	}
	if c.GraceSeconds < 0 || c.GraceSeconds > 3600 {
		return accesserr.ErrInvalidResource.WithMessage("旧解析 IP 优雅保留时间须在 0–3600 秒之间")
	}
	return nil
}

// FQDNResolution records one active or grace-retained IPv4 resolution for a domain.
type FQDNResolution struct {
	GatewayID  string
	Domain     string
	IP         netip.Addr
	ResolvedAt time.Time
	GraceUntil time.Time
}

// NormalizeDomains validates, lowercases, deduplicates, and sorts FQDN entries.
func NormalizeDomains(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" {
			continue
		}
		if len(d) > 253 || !strings.Contains(d, ".") {
			return nil, accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("无效的域名资源 %q（需为完整域名，不支持通配符）", raw))
		}
		if _, err := netip.ParseAddr(d); err == nil {
			return nil, accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("%q 是 IP 地址而非域名，请填写到 IP 地址/CIDR 栏", raw))
		}
		for label := range strings.SplitSeq(d, ".") {
			if !fqdnLabelPattern.MatchString(label) {
				return nil, accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("无效的域名 %q", raw))
			}
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	if len(out) > MaxDomainsPerResource {
		return nil, accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("单个资源最多配置 %d 个域名", MaxDomainsPerResource))
	}
	if len(out) == 0 {
		return nil, nil
	}
	slices.Sort(out)
	return out, nil
}

// IsSafeFQDNTargetIP rejects loopback, link-local/cloud-metadata, unspecified, multicast, broadcast,
// and VPN tunnel pool addresses (both IPv4 and IPv6) to defeat DNS rebinding privilege escalation.
func IsSafeFQDNTargetIP(ip netip.Addr, tunnelPools ...netip.Prefix) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || (!ip.Is4() && !ip.Is6()) {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if ip.Is4() {
		raw := ip.As4()
		if raw == [4]byte{255, 255, 255, 255} {
			return false
		}
	}
	for _, pool := range tunnelPools {
		if pool.IsValid() && pool.Contains(ip) {
			return false
		}
	}
	return true
}
