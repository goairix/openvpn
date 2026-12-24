// Package valueobject holds domain value objects shared with identical business semantics across bounded contexts.
package valueobject

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
)

// VPNProtocol separates credential identities; it is not an OpenVPN TCP/UDP transport selector.
type VPNProtocol string

const (
	// ProtocolOpenVPN identifies a certificate-backed OpenVPN TUN identity.
	ProtocolOpenVPN VPNProtocol = "openvpn"
	// ProtocolWireGuard identifies a public-key-backed WireGuard peer identity.
	ProtocolWireGuard VPNProtocol = "wireguard"
	// ProtocolIPsec identifies a certificate-backed native IPsec/IKEv2 XFRM peer identity.
	ProtocolIPsec VPNProtocol = "ipsec"
)

// Effective returns ProtocolOpenVPN for legacy empty values.
func (p VPNProtocol) Effective() VPNProtocol {
	if p == "" {
		return ProtocolOpenVPN
	}
	return p
}

// Valid reports whether p is a supported VPN protocol (including legacy empty OpenVPN).
func (p VPNProtocol) Valid() bool {
	return p.Effective() == ProtocolOpenVPN || p == ProtocolWireGuard || p == ProtocolIPsec
}

// SiteAccessMode selects whether a WireGuard node exposes only its own tunnel /32 or LAN prefixes.
type SiteAccessMode string

const (
	// SiteAccessLAN exposes internal IPv4 LAN prefixes through the site node.
	SiteAccessLAN SiteAccessMode = "lan"
	// SiteAccessTunnel exposes only the site node's own fixed tunnel /32 address.
	SiteAccessTunnel SiteAccessMode = "tunnel"
)

// Effective returns SiteAccessLAN for legacy empty values.
func (m SiteAccessMode) Effective() SiteAccessMode {
	if m == "" {
		return SiteAccessLAN
	}
	return m
}

// ResourceAddresses is the canonical IPv4 destination list belonging to one authorization resource.
type ResourceAddresses []netip.Prefix

// UnmarshalJSON accepts both the legacy single-prefix string and the current string slice format.
func (a *ResourceAddresses) UnmarshalJSON(data []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte{'"'}) {
		var prefix netip.Prefix
		if err := json.Unmarshal(data, &prefix); err != nil {
			return err
		}
		*a = ResourceAddresses{prefix}
		return nil
	}
	type addresses ResourceAddresses
	return json.Unmarshal(data, (*addresses)(a))
}

// PortRule restricts a resource's destinations to a specific L4 protocol and inclusive port range.
type PortRule struct {
	// Protocol is "tcp" or "udp".
	Protocol string
	// From is the inclusive start port in [1, 65535].
	From uint16
	// To is the inclusive end port in [From, 65535].
	To uint16
}

// Validate verifies protocol and inclusive port bounds.
func (r PortRule) Validate() error {
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		return fmt.Errorf("invalid port protocol %q", r.Protocol)
	}
	if r.From == 0 || r.To == 0 || r.From > r.To {
		return fmt.Errorf("invalid port range %d-%d", r.From, r.To)
	}
	return nil
}

// String formats the rule as "tcp:5432" or "tcp:8000-8080".
func (r PortRule) String() string {
	if r.From == r.To {
		return fmt.Sprintf("%s:%d", r.Protocol, r.From)
	}
	return fmt.Sprintf("%s:%d-%d", r.Protocol, r.From, r.To)
}

// PortDestination authorizes a device to reach one IPv4 prefix on one L4 protocol/port range.
type PortDestination struct {
	Prefix   netip.Prefix
	Protocol string
	From     uint16
	To       uint16
}

// UDPPortRange bounds the public listener port pool reserved by mapped WireGuard access nodes.
type UDPPortRange struct {
	Start uint16
	End   uint16
}

// PrefixMapping preserves host offsets while isolating overlapping real LAN networks behind unique access prefixes.
type PrefixMapping struct {
	Real   netip.Prefix
	Access netip.Prefix
}

var deploymentIDPattern = regexp.MustCompile(`^wg-[a-f0-9]{12}$`)

// ValidDeploymentID reports whether id matches the system-generated WireGuard node deployment identifier format.
func ValidDeploymentID(id string) bool {
	return deploymentIDPattern.MatchString(id)
}

// ValidWireGuardKey reports whether key is a canonical base64-encoded non-zero 32-byte Curve25519 key.
func ValidWireGuardKey(key string) bool {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return false
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	return nonzero != 0 && base64.StdEncoding.EncodeToString(raw) == key
}
