package firewall

import (
	"fmt"
	"strings"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// Interfaces binds logical protocol ownership to kernel interfaces, never request-supplied names.
type Interfaces struct{ OpenVPN, WireGuard, IPsec string }

func (i Interfaces) Validate() error {
	if i.OpenVPN == "" && i.WireGuard == "" && i.IPsec == "" ||
		i.OpenVPN != "" && !interfaceName.MatchString(i.OpenVPN) ||
		i.WireGuard != "" && i.WireGuard != "wg-vpn" ||
		i.IPsec != "" && i.IPsec != "xfrm-vpn" ||
		i.OpenVPN != "" && (i.OpenVPN == i.WireGuard || i.OpenVPN == i.IPsec) {
		return fmt.Errorf("invalid managed VPN interfaces")
	}
	return nil
}
func (i Interfaces) name(p domain.VPNProtocol) string {
	switch p {
	case domain.ProtocolWireGuard:
		return i.WireGuard
	case domain.ProtocolIPsec:
		return i.IPsec
	default:
		return i.OpenVPN
	}
}
func (i Interfaces) names() []string {
	var names []string
	for _, n := range []string{i.OpenVPN, i.WireGuard, i.IPsec} {
		if n != "" {
			names = append(names, n)
		}
	}
	return names
}
func (i Interfaces) drops() string {
	var b strings.Builder
	for _, n := range i.names() {
		fmt.Fprintf(&b, "iifname %q drop; oifname %q drop; ", n, n)
	}
	b.WriteString(`iifname "wgm-*" drop; oifname "wgm-*" drop; `)
	return b.String()
}
