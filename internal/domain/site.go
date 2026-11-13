package domain

import (
	"fmt"
	"net/netip"
)

// Site is a routed network behind a dedicated VPN credential, never a login account.
type Site struct {
	Protocol VPNProtocol `json:",omitempty"`
	ID       string
	Name     string
	Prefixes []netip.Prefix
	Enabled  bool
	Deleted  bool
}

// ContainsPrefix requires the entire resource to belong to one advertised site prefix.
func (s Site) ContainsPrefix(resource netip.Prefix) bool {
	for _, p := range s.Prefixes {
		if p.Bits() <= resource.Bits() && p.Contains(resource.Addr()) {
			return true
		}
	}
	return false
}

// ValidateSites protects ownership even when a resource or instance changes elsewhere.
func (s State) ValidateSites() error {
	for id, site := range s.Sites {
		if site.Deleted {
			continue
		}
		if id != site.ID || len(site.Prefixes) == 0 {
			return fmt.Errorf("无效站点")
		}
		for i, p := range site.Prefixes {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
				return fmt.Errorf("站点网段必须为规范 IPv4 CIDR")
			}
			if s.Instance != nil && p.Overlaps(s.Instance.TunnelNetwork) {
				return fmt.Errorf("站点网段与 VPN 地址池冲突")
			}
			for j, q := range site.Prefixes {
				if i != j && p.Overlaps(q) {
					return fmt.Errorf("站点内网段重叠")
				}
			}
			for otherID, other := range s.Sites {
				if otherID == id || other.Deleted {
					continue
				}
				for _, q := range other.Prefixes {
					if p.Overlaps(q) {
						return fmt.Errorf("站点网段与 %s 重叠", other.Name)
					}
				}
			}
		}
	}
	for resource, siteID := range s.ResourceSites {
		if siteID == "" {
			continue
		}
		site, ok := s.Sites[siteID]
		addresses := s.Resources[resource]
		if !ok || site.Deleted || len(addresses) == 0 {
			return fmt.Errorf("资源关联了不存在的站点或资源")
		}
		for _, p := range addresses {
			if !site.ContainsPrefix(p) {
				return fmt.Errorf("资源地址不属于站点 %s", site.Name)
			}
		}
	}
	for resource, addresses := range s.Resources {
		for id, site := range s.Sites {
			if site.Deleted || s.ResourceSites[resource] == id {
				continue
			}
			for _, p := range addresses {
				for _, q := range site.Prefixes {
					if p.Overlaps(q) {
						return fmt.Errorf("资源与站点 %s 网段重叠，请先关联站点或调整资源范围", site.Name)
					}
				}
			}
		}
	}
	bindings := make(map[string]bool)
	for _, d := range s.Devices {
		if d.SiteID == "" || d.Revoked {
			continue
		}
		if _, ok := s.Sites[d.SiteID]; !ok || d.UserID != "" || bindings[d.SiteID] {
			return fmt.Errorf("站点凭证身份无效或重复")
		}
		bindings[d.SiteID] = true
	}

	return nil
}

// AllocateTunnelIP reserves from one shared pool for user and site credential bindings.
func AllocateTunnelIP(network netip.Prefix, devices []Device) (netip.Addr, error) {
	network = network.Masked()
	if !network.Addr().Is4() || network.Bits() < 8 || network.Bits() > 29 {
		return netip.Addr{}, fmt.Errorf("invalid configured tunnel network")
	}
	used := make(map[netip.Addr]bool)
	for _, d := range devices {
		if !d.Revoked {
			used[d.TunnelIP] = true
		}
	}
	for ip := network.Addr().Next().Next(); network.Contains(ip.Next()); ip = ip.Next() {
		if !used[ip] {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("tunnel network has no available device addresses")
}

// SitePolicy is the active, certificate-bound route carried in a versioned policy snapshot.
type SitePolicy struct {
	Protocol VPNProtocol `json:",omitempty"`
	ID       string
	DeviceID string
	TunnelIP netip.Addr
	Prefixes []netip.Prefix
}
