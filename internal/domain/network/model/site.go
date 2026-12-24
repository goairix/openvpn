package model

import (
	"encoding/binary"
	"net/netip"
	"slices"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SiteAccessMode separates node-local /32 tunnel targets from routed LAN network prefixes.
type SiteAccessMode string

const (
	SiteAccessLAN    SiteAccessMode = "lan"
	SiteAccessTunnel SiteAccessMode = "tunnel"
)

// Effective returns SiteAccessLAN for legacy empty access modes.
func (m SiteAccessMode) Effective() SiteAccessMode {
	if m == "" {
		return SiteAccessLAN
	}
	return m
}

// Valid reports whether m is a supported site access mode.
func (m SiteAccessMode) Valid() bool {
	return m.Effective() == SiteAccessLAN || m == SiteAccessTunnel
}

// Site is a dedicated access node owning remote LAN prefixes or a fixed tunnel /32 target.
type Site struct {
	Mappings      []valueobject.PrefixMapping `json:",omitempty"`
	MappingPort   uint16                      `json:",omitempty"`
	AccessMode    SiteAccessMode              `json:",omitempty"`
	TunnelAddress netip.Addr                  `json:",omitempty"`
	DeploymentID  string                      `json:",omitempty"`
	Protocol      valueobject.VPNProtocol     `json:",omitempty"`
	HAGroupID     string                      `json:",omitempty"`
	HAPriority    int                         `json:",omitempty"`
	ID            string
	Name          string
	Prefixes      []netip.Prefix
	Enabled       bool
	Deleted       bool
}

// EffectiveHAPriority returns 100 when HAPriority is unset.
func (s Site) EffectiveHAPriority() int {
	if s.HAPriority <= 0 {
		return 100
	}
	return s.HAPriority
}

// SiteHAConfig governs automatic failover and failback behavior for access node HA groups.
type SiteHAConfig struct {
	FailoverSeconds         int
	AutoFailback            bool
	FailbackCooldownSeconds int
}

// DefaultSiteHAConfig returns conservative anti-flap defaults (30s failover, sticky mode).
func DefaultSiteHAConfig() SiteHAConfig {
	return SiteHAConfig{
		FailoverSeconds:         30,
		AutoFailback:            false,
		FailbackCooldownSeconds: 300,
	}
}

// NormalizeAndValidate fills defaults and validates bounds for SiteHAConfig.
func (c *SiteHAConfig) NormalizeAndValidate() error {
	if c.FailoverSeconds == 0 {
		c.FailoverSeconds = 30
	}
	if c.FailoverSeconds < 10 || c.FailoverSeconds > 300 {
		return neterr.ErrInvalidSite.WithMessage("接入节点 HA 故障切换时间须在 10–300 秒之间")
	}
	if c.FailbackCooldownSeconds == 0 {
		c.FailbackCooldownSeconds = 300
	}
	if c.FailbackCooldownSeconds < 60 || c.FailbackCooldownSeconds > 3600 {
		return neterr.ErrInvalidSite.WithMessage("接入节点 HA 自动回切冷却时间须在 60–3600 秒之间")
	}
	return nil
}

// SiteHAMemberStatus describes one member of an access node HA group.
type SiteHAMemberStatus struct {
	SiteID     string
	Name       string
	Priority   int
	Enabled    bool
	Healthy    bool
	Active     bool
	LastSwitch string `json:",omitempty"`
}

// SiteHAGroupStatus summarizes the live active election state of one HA group.
type SiteHAGroupStatus struct {
	GroupID      string
	ActiveSiteID string
	ActiveName   string
	Protocol     valueobject.VPNProtocol
	Prefixes     []netip.Prefix
	Members      []SiteHAMemberStatus
}

// AccessPrefixes returns the externally reachable prefixes (mapped access prefixes when configured, else real prefixes).
func (s Site) AccessPrefixes() []netip.Prefix {
	if len(s.Mappings) == 0 {
		return s.Prefixes
	}
	out := make([]netip.Prefix, 0, len(s.Mappings))
	for _, m := range s.Mappings {
		out = append(out, m.Access)
	}
	return out
}

// AccessPrefix translates a real LAN prefix into its mapped VPN access prefix.
func (s Site) AccessPrefix(real netip.Prefix) (netip.Prefix, error) {
	if len(s.Mappings) == 0 {
		return real, nil
	}
	for _, m := range s.Mappings {
		if m.Real.Bits() <= real.Bits() && m.Real.Contains(real.Addr()) && real.Addr().Is4() {
			a, b, c := m.Real.Addr().As4(), m.Access.Addr().As4(), real.Addr().As4()
			binary.BigEndian.PutUint32(c[:], binary.BigEndian.Uint32(b[:])+(binary.BigEndian.Uint32(c[:])-binary.BigEndian.Uint32(a[:])))
			return netip.PrefixFrom(netip.AddrFrom4(c), real.Bits()), nil
		}
	}
	return netip.Prefix{}, neterr.ErrTopologyConflict.WithMessage("资源不属于节点映射范围")
}

// ContainsPrefix reports whether resource belongs wholly to s.
func (s Site) ContainsPrefix(resource netip.Prefix) bool {
	if s.AccessMode == SiteAccessTunnel {
		return s.TunnelAddress.IsValid() && resource == netip.PrefixFrom(s.TunnelAddress, 32)
	}
	for _, p := range s.Prefixes {
		if p.Bits() <= resource.Bits() && p.Contains(resource.Addr()) {
			return true
		}
	}
	return false
}

// ValidateMappings verifies 1-to-1 same-length prefix mappings for WireGuard LAN sites.
func (s Site) ValidateMappings() error {
	if len(s.Mappings) == 0 {
		return nil
	}
	if s.Protocol != valueobject.ProtocolWireGuard || s.AccessMode.Effective() != SiteAccessLAN || len(s.Mappings) != len(s.Prefixes) {
		return neterr.ErrInvalidSite.WithMessage("地址映射仅支持 WireGuard 内网节点，且须覆盖所有承载网段")
	}
	seen := map[netip.Prefix]bool{}
	access := map[netip.Prefix]bool{}
	for _, m := range s.Mappings {
		if !m.Real.IsValid() || !m.Access.IsValid() || !m.Real.Addr().Is4() || !m.Access.Addr().Is4() ||
			m.Real.Bits() == 0 || m.Real.Bits() != m.Access.Bits() ||
			m.Real != m.Real.Masked() || m.Access != m.Access.Masked() ||
			!slices.Contains(s.Prefixes, m.Real) || seen[m.Real] || access[m.Access] {
			return neterr.ErrInvalidSite.WithMessage("每个真实 IPv4 网段需对应一个相同长度的规范访问网段")
		}
		if m.Access.Addr().IsUnspecified() || m.Access.Addr().IsLoopback() || m.Access.Addr().IsMulticast() {
			return neterr.ErrInvalidSite.WithMessage("映射访问网段无效")
		}
		seen[m.Real] = true
		access[m.Access] = true
	}
	return nil
}

// MappingTransit derives the deterministic internal /31 transit subnet for a reserved mapping port.
func MappingTransit(port uint16) netip.Prefix {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 0xc6120000+2*uint32(port))
	return netip.PrefixFrom(netip.AddrFrom4(b), 31)
}

// DeviceBinding is the minimal device identity data needed to validate VPN pool & site binding invariants.
type DeviceBinding struct {
	ID        string
	UserID    string
	SiteID    string
	Protocol  valueobject.VPNProtocol
	PublicKey string
	TunnelIP  netip.Addr
	Enabled   bool
	Revoked   bool
}

// TopologySnapshot is the pure domain input checked by TopologyValidator on every policy commit.
type TopologySnapshot struct {
	Instance      *OpenVPNConfig
	WireGuard     *WireGuardConfig
	Sites         map[string]Site
	Resources     map[string]valueobject.ResourceAddresses
	ResourceSites map[string]string
	Devices       []DeviceBinding
}
