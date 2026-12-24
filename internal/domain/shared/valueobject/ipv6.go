package valueobject

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// ValidateTunnelNetworkV6 checks an optional IPv6 VPN tunnel pool prefix (/48–/96).
// An invalid (zero) prefix is accepted and means IPv6 dual-stack is disabled.
func ValidateTunnelNetworkV6(p netip.Prefix) error {
	if !p.IsValid() {
		return nil
	}
	if !p.Addr().Is6() || p != p.Masked() || p.Bits() < 48 || p.Bits() > 96 ||
		p.Addr().IsUnspecified() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() ||
		p.Addr().IsLinkLocalMulticast() || p.Addr().IsMulticast() {
		return fmt.Errorf("IPv6 隧道地址池必须为规范单播 IPv6 CIDR（/48–/96，如 fd00:8::/64）")
	}
	return nil
}

// TunnelGatewayIPv6 returns the gateway's ::1 address inside an active IPv6 tunnel pool.
func TunnelGatewayIPv6(poolV6 netip.Prefix) (netip.Addr, bool) {
	if err := ValidateTunnelNetworkV6(poolV6); err != nil || !poolV6.IsValid() {
		return netip.Addr{}, false
	}
	b := poolV6.Masked().Addr().As16()
	lo := binary.BigEndian.Uint64(b[8:16]) + 1
	binary.BigEndian.PutUint64(b[8:16], lo)
	return netip.AddrFrom16(b), true
}

// DeriveTunnelIPv6 deterministically maps an allocated IPv4 tunnel address inside poolV4
// to the matching IPv6 host inside poolV6 (offset = ip4 - poolV4.Addr()).
// Because poolV6 is /48–/96 (>= 32 host bits), every IPv4 offset maps bijectively without collision.
func DeriveTunnelIPv6(poolV6, poolV4 netip.Prefix, ip4 netip.Addr) (netip.Addr, bool) {
	if err := ValidateTunnelNetworkV6(poolV6); err != nil || !poolV6.IsValid() {
		return netip.Addr{}, false
	}
	if !poolV4.IsValid() || !poolV4.Addr().Is4() || !ip4.IsValid() || !ip4.Is4() {
		return netip.Addr{}, false
	}
	poolV4 = poolV4.Masked()
	if !poolV4.Contains(ip4) {
		return netip.Addr{}, false
	}
	base4 := poolV4.Addr().As4()
	host4 := ip4.As4()
	offset := binary.BigEndian.Uint32(host4[:]) - binary.BigEndian.Uint32(base4[:])
	if offset == 0 {
		return netip.Addr{}, false
	}
	b := poolV6.Masked().Addr().As16()
	lo := binary.BigEndian.Uint64(b[8:16]) + uint64(offset)
	binary.BigEndian.PutUint64(b[8:16], lo)
	ip6 := netip.AddrFrom16(b)
	if !poolV6.Contains(ip6) {
		return netip.Addr{}, false
	}
	return ip6, true
}
