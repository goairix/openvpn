package firewall

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ParseBinding accepts only directives emitted by this service, never arbitrary CCD options.
func ParseBinding(body string) (netip.Addr, []netip.Prefix, error) {
	var assigned netip.Addr
	var prefixes []netip.Prefix
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return assigned, nil, fmt.Errorf("invalid binding directive")
		}
		ip, err := netip.ParseAddr(f[1])
		mask := net.ParseIP(f[2]).To4()
		if err != nil || !ip.Is4() || mask == nil {
			return assigned, nil, fmt.Errorf("invalid binding address")
		}
		bits, size := net.IPMask(mask).Size()
		if size != 32 {
			return assigned, nil, fmt.Errorf("invalid binding mask")
		}
		switch f[0] {
		case "ifconfig-push":
			if assigned.IsValid() {
				return assigned, nil, fmt.Errorf("duplicate binding address")
			}
			assigned = ip
		case "iroute":
			p := netip.PrefixFrom(ip, bits)
			if bits == 0 || p != p.Masked() {
				return assigned, nil, fmt.Errorf("invalid site prefix")
			}
			prefixes = append(prefixes, p)
		default:
			return assigned, nil, fmt.Errorf("unsupported binding directive")
		}
	}
	if !assigned.IsValid() {
		return assigned, nil, fmt.Errorf("missing binding address")
	}
	return assigned, prefixes, nil
}

// Binding renders the assigned tunnel identity and its explicit routed network ownership.
func (d DeviceConfig) Binding(mask string) string {
	body := fmt.Sprintf("ifconfig-push %s %s\n", d.TunnelIP, mask)
	for _, p := range d.SitePrefixes {
		m := net.CIDRMask(p.Bits(), 32)
		body += fmt.Sprintf("iroute %s %d.%d.%d.%d\n", p.Addr(), m[0], m[1], m[2], m[3])
	}
	return body
}
