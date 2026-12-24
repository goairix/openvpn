package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// normalizeWireGuard cross-checks desired peers against firewall source and site ownership.
func normalizeWireGuard(s *Snapshot) error {
	users := map[netip.Addr]DevicePolicy{}
	sites := map[netip.Addr]domain.SitePolicy{}
	for _, d := range s.Devices {
		if d.Protocol == domain.ProtocolWireGuard {
			users[d.TunnelIP] = d
		}
	}
	for _, site := range s.Sites {
		if site.Protocol == domain.ProtocolWireGuard {
			sites[site.TunnelIP] = site
		}
	}
	if s.WireGuard == nil {
		if len(users)+len(sites) > 0 {
			return fmt.Errorf("missing WireGuard policy")
		}
		return nil
	}
	wg := *s.WireGuard
	s.WireGuard = &wg
	if err := wg.Config.Validate(); err != nil {
		return err
	}
	if !wg.Config.Enabled && (len(wg.Peers)+len(users)+len(sites) > 0) {
		return fmt.Errorf("disabled WireGuard has active bindings")
	}
	mappingState := domain.State{WireGuard: &wg.Config, Sites: map[string]domain.Site{}}
	for _, site := range s.Sites {
		mappingState.Sites[site.ID] = domain.Site{ID: site.ID, Protocol: site.Protocol, AccessMode: site.AccessMode, TunnelAddress: site.TunnelIP, Prefixes: site.Prefixes, Mappings: site.Mappings, MappingPort: site.MappingPort}
	}
	if err := mappingState.ValidateSites(); err != nil {
		return err
	}
	ids := map[string]bool{}
	keys := map[string]bool{}
	ips := map[netip.Addr]bool{}
	wg.Peers = slices.Clone(wg.Peers)
	for n, p := range wg.Peers {
		if !certificateName.MatchString(p.DeviceID) || ids[p.DeviceID] || !domain.ValidWireGuardKey(p.PublicKey) || keys[p.PublicKey] || ips[p.TunnelIP] || !wg.Config.TunnelNetwork.Contains(p.TunnelIP) || p.TunnelIP == wg.Config.TunnelNetwork.Addr() || p.TunnelIP == wg.Config.TunnelNetwork.Addr().Next() || !wg.Config.TunnelNetwork.Contains(p.TunnelIP.Next()) {
			return fmt.Errorf("invalid WireGuard peer binding")
		}
		ids[p.DeviceID] = true
		keys[p.PublicKey] = true
		ips[p.TunnelIP] = true
		p.SitePrefixes = slices.Clone(p.SitePrefixes)
		slices.SortFunc(p.SitePrefixes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })

		if site, ok := sites[p.TunnelIP]; ok {
			if !slices.Equal(p.Mappings, site.Mappings) || p.MappingPort != site.MappingPort || p.DeviceID != site.DeviceID || !slices.Equal(p.SitePrefixes, site.Prefixes) || (p.SiteID != "" && p.SiteID != site.ID) || (p.AccessMode != "" && p.AccessMode.Effective() != site.AccessMode.Effective()) || len(p.Destinations) > 0 {
				return fmt.Errorf("WireGuard site ownership mismatch")
			}
			p.SiteID = site.ID
			p.AccessMode = site.AccessMode
			delete(sites, p.TunnelIP)
		} else {
			user, ok := users[p.TunnelIP]
			if !ok || len(p.Mappings) > 0 || p.MappingPort != 0 || len(p.SitePrefixes) > 0 || p.SiteID != "" || p.AccessMode != "" || p.TunnelIPv6 != user.TunnelIPv6 {
				return fmt.Errorf("WireGuard user binding mismatch")
			}
			expectedRoutes := deviceRoutes(user)
			if len(p.Destinations) > 0 && !slices.Equal(p.Destinations, expectedRoutes) {
				return fmt.Errorf("WireGuard route authorization mismatch")
			}
			p.Destinations = expectedRoutes
			delete(users, p.TunnelIP)
		}
		wg.Peers[n] = p
	}
	if len(users)+len(sites) > 0 {
		return fmt.Errorf("WireGuard source has no peer")
	}
	for _, d := range s.Devices {
		if d.Protocol != domain.ProtocolWireGuard && wg.Config.TunnelNetwork.Contains(d.TunnelIP) {
			return fmt.Errorf("cross protocol address collision")
		}
	}
	for _, site := range s.Sites {
		for _, p := range site.Prefixes {
			if p.Overlaps(wg.Config.TunnelNetwork) {
				return fmt.Errorf("WireGuard pool overlaps site")
			}
		}
	}
	for _, d := range s.Devices {
		for _, p := range deviceRoutes(d) {
			if wg.Config.TunnelNetworkV6.IsValid() && p.Addr().Is6() && p.Overlaps(wg.Config.TunnelNetworkV6) {
				return fmt.Errorf("IPv6 tunnel destination is not allowed")
			}
			if p.Overlaps(wg.Config.TunnelNetwork) {
				allowed := false
				for _, node := range s.Sites {
					if node.Protocol == domain.ProtocolWireGuard && node.AccessMode == domain.SiteAccessTunnel && p == netip.PrefixFrom(node.TunnelIP, 32) {
						allowed = true
					}
				}
				if !allowed {
					return fmt.Errorf("tunnel destination is not a dedicated node")
				}
			}
		}
	}
	slices.SortFunc(wg.Peers, func(a, b domain.WireGuardPeer) int { return strings.Compare(a.DeviceID, b.DeviceID) })
	return nil
}

// deviceRoutes returns the compacted L3 prefix union of unrestricted Destinations,
// L4-restricted PortRules, and ICMPDestinations for WireGuard peer routing and pool-overlap enforcement.
func deviceRoutes(d DevicePolicy) []netip.Prefix {
	all := make([]netip.Prefix, 0, len(d.Destinations)+len(d.PortRules)+len(d.ICMPDestinations))
	for _, p := range d.Destinations {
		all = append(all, p.Masked())
	}
	for _, r := range d.PortRules {
		all = append(all, r.Prefix.Masked())
	}
	for _, p := range d.ICMPDestinations {
		all = append(all, p.Masked())
	}
	if len(all) == 0 {
		return nil
	}
	slices.SortFunc(all, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	compacted := all[:0]
	for _, p := range all {
		if len(compacted) == 0 || !compacted[len(compacted)-1].Contains(p.Addr()) {
			compacted = append(compacted, p)
		}
	}
	return compacted
}
