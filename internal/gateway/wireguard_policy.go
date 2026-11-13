package gateway

import (
	"fmt"
	"net/netip"
	"openvpn-management/internal/domain"
	"slices"
	"strings"
)

// normalizeWireGuard cross-checks desired peers against firewall source and site ownership.
func normalizeWireGuard(s *Snapshot) error {
	users := map[netip.Addr]bool{}
	sites := map[netip.Addr]domain.SitePolicy{}
	for _, d := range s.Devices {
		if d.Protocol == domain.ProtocolWireGuard {
			users[d.TunnelIP] = true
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
		wg.Peers[n] = p
		if site, ok := sites[p.TunnelIP]; ok {
			if p.DeviceID != site.DeviceID || !slices.Equal(p.SitePrefixes, site.Prefixes) {
				return fmt.Errorf("WireGuard site ownership mismatch")
			}
			delete(sites, p.TunnelIP)
		} else {
			if !users[p.TunnelIP] || len(p.SitePrefixes) > 0 {
				return fmt.Errorf("WireGuard user binding mismatch")
			}
			delete(users, p.TunnelIP)
		}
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
	slices.SortFunc(wg.Peers, func(a, b domain.WireGuardPeer) int { return strings.Compare(a.DeviceID, b.DeviceID) })
	return nil
}
