// Package model contains domain aggregates, value objects, and policy snapshots for the access bounded context.
package model

import (
	"encoding/binary"
	"net/netip"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SiteAccessMode distinguishes routed LAN networks from single-host node tunnel targets.
type SiteAccessMode string

const (
	// SiteAccessLAN advertises LAN CIDR prefixes behind a dedicated access node.
	SiteAccessLAN SiteAccessMode = "lan"
	// SiteAccessTunnel restricts authorization targets to the node's own fixed /32 tunnel address.
	SiteAccessTunnel SiteAccessMode = "tunnel"
)

// Effective returns SiteAccessLAN for legacy empty access mode values.
func (m SiteAccessMode) Effective() SiteAccessMode {
	if m == "" {
		return SiteAccessLAN
	}
	return m
}

// Resource is an authorizable IPv4/FQDN network resource optionally bound to a dedicated access node and L4 port rules.
type Resource struct {
	ID        string
	Name      string
	Addresses valueobject.ResourceAddresses
	Domains   []string
	SiteID    string
	Ports     []valueobject.PortRule
	Meta      ResourceMeta
}

// AuthorizedResource carries the user-visible view of an authorized resource including translated access addresses.
type AuthorizedResource struct {
	RealAddresses valueobject.ResourceAddresses `json:",omitempty"`
	NodeName      string                        `json:",omitempty"`
	AccessMode    SiteAccessMode                `json:",omitempty"`
	ID            string
	Name          string
	Addresses     valueobject.ResourceAddresses
	Ports         []valueobject.PortRule `json:",omitempty"`
}

// SiteView captures the read-only access node attributes needed by policy compilation and simulation.
type SiteView struct {
	ID            string
	Name          string
	Protocol      valueobject.VPNProtocol
	AccessMode    SiteAccessMode
	TunnelAddress netip.Addr
	Prefixes      []netip.Prefix
	Mappings      []valueobject.PrefixMapping
	MappingPort   uint16
	HAGroupID     string
	HAPriority    int
	Enabled       bool
	Deleted       bool
}

// AccessPrefix translates a real LAN prefix into its mapped VPN access prefix when mappings are configured.
func (s SiteView) AccessPrefix(real netip.Prefix) (netip.Prefix, error) {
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
	return netip.Prefix{}, accesserr.ErrMappingOutOfRange
}

// TranslateMappedIP maps a single real IPv4 address behind a mapped site into its VPN access IPv4 address.
func (s SiteView) TranslateMappedIP(realIP netip.Addr) (netip.Addr, bool) {
	if !realIP.Is4() {
		return netip.Addr{}, false
	}
	raw := realIP.As4()
	ipVal := binary.BigEndian.Uint32(raw[:])
	for _, m := range s.Mappings {
		if !m.Real.Contains(realIP) || m.Real.Bits() != m.Access.Bits() {
			continue
		}
		bits := m.Real.Bits()
		hostMask := uint32(0)
		if bits < 32 {
			hostMask = (uint32(1) << (32 - bits)) - 1
		}
		accessRaw := m.Access.Masked().Addr().As4()
		accessBase := binary.BigEndian.Uint32(accessRaw[:])
		mapped := accessBase | (ipVal & hostMask)
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], mapped)
		return netip.AddrFrom4(out), true
	}
	return netip.Addr{}, false
}
