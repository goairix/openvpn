package statedoc

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
)

// SiteAccessMode separates node-local services from routed LAN resources.
type SiteAccessMode string

const (
	SiteAccessLAN    SiteAccessMode = "lan"    // Resource addresses belong to advertised LAN prefixes.
	SiteAccessTunnel SiteAccessMode = "tunnel" // Only the dedicated node tunnel /32 is a target.
)

func (m SiteAccessMode) Effective() SiteAccessMode {
	if m == "" {
		return SiteAccessLAN
	}
	return m
}
func (m SiteAccessMode) Valid() bool { return m.Effective() == SiteAccessLAN || m == SiteAccessTunnel }

var deploymentIDPattern = regexp.MustCompile(`^wg-[a-f0-9]{12}$`)

func ValidDeploymentID(id string) bool { return deploymentIDPattern.MatchString(id) }

// Site is a dedicated access node, never a login account.
type Site struct {
	Mappings      []PrefixMapping `json:",omitempty"`
	MappingPort   uint16          `json:",omitempty"` // Reserved until deletion is confirmed, including disabled nodes.
	AccessMode    SiteAccessMode  `json:",omitempty"`
	TunnelAddress netip.Addr      `json:",omitempty"` // Reserved independently of key rotation; only WG nodes use it.
	DeploymentID  string          `json:",omitempty"` // Stable safe service/configuration name, not the display name.
	Protocol      VPNProtocol     `json:",omitempty"`
	HAGroupID     string          `json:",omitempty"` // Optional HA group identifier shared by active/standby peers.
	HAPriority    int             `json:",omitempty"` // Lower value = higher election priority (default 100).
	ID            string
	Name          string
	Prefixes      []netip.Prefix
	Enabled       bool
	Deleted       bool
}

// ContainsPrefix requires the entire resource to belong to one advertised site prefix.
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

// ValidateSites protects ownership even when a resource or instance changes elsewhere.
func (s State) ValidateSites() error {
	if err := s.ValidateMappingPorts(); err != nil {
		return err
	}
	for id, site := range s.Sites {
		if site.Deleted {
			continue
		}
		if id != site.ID || !site.AccessMode.Valid() || (site.AccessMode.Effective() == SiteAccessLAN && len(site.Prefixes) == 0) || (site.AccessMode == SiteAccessTunnel && (site.Protocol != ProtocolWireGuard || len(site.Prefixes) != 0 || !site.TunnelAddress.IsValid())) {
			return fmt.Errorf("无效节点")
		}
		for i, p := range site.Prefixes {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
				return fmt.Errorf("节点网段必须为规范 IPv4 CIDR")
			}
			if s.Instance != nil && p.Overlaps(s.Instance.TunnelNetwork) {
				return fmt.Errorf("节点网段与 VPN 地址池冲突")
			}
			for j, q := range site.Prefixes {
				if i != j && p.Overlaps(q) {
					return fmt.Errorf("节点内网段重叠")
				}
			}
		}
		for _, p := range site.AccessPrefixes() {
			if len(site.Mappings) > 0 {
				hosts := []string{}
				if s.WireGuard != nil {
					hosts = append(hosts, s.WireGuard.PublicHost)
				}
				if s.Instance != nil {
					hosts = append(hosts, s.Instance.PublicHost)
				}
				for _, host := range hosts {
					if ip, err := netip.ParseAddr(host); err == nil && p.Contains(ip) {
						return fmt.Errorf("映射访问网段不得包含公网 VPN 端点 %s", host)
					}
				}
			}
			if s.WireGuard != nil && p.Overlaps(s.WireGuard.TunnelNetwork) || s.Instance != nil && p.Overlaps(s.Instance.TunnelNetwork) {
				return fmt.Errorf("访问网段与 VPN 地址池冲突")
			}
			for _, q := range site.AccessPrefixes() {
				if p != q && p.Overlaps(q) {
					return fmt.Errorf("节点访问网段重叠")
				}
			}
			for otherID, other := range s.Sites {
				if otherID == id || other.Deleted && other.MappingPort == 0 {
					continue
				}
				if site.HAGroupID != "" && site.HAGroupID == other.HAGroupID && !other.Deleted {
					continue
				}
				for _, q := range other.AccessPrefixes() {
					if p.Overlaps(q) {
						return fmt.Errorf("节点网段与 %s 重叠", other.Name)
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
			return fmt.Errorf("资源关联了不存在的节点或资源")
		}
		for _, p := range addresses {
			if !site.ContainsPrefix(p) {
				return fmt.Errorf("资源地址不属于节点 %s", site.Name)
			}
		}
	}
	for resource, addresses := range s.Resources {
		for _, p := range addresses {
			if s.Instance != nil && p.Overlaps(s.Instance.TunnelNetwork) {
				return fmt.Errorf("资源不得包含用户或网关隧道地址")
			}
			if s.WireGuard != nil && p.Overlaps(s.WireGuard.TunnelNetwork) {
				node, ok := s.Sites[s.ResourceSites[resource]]
				if !ok || node.Deleted || node.AccessMode != SiteAccessTunnel || !node.ContainsPrefix(p) {
					return fmt.Errorf("隧道资源必须关联专用接入节点的固定 /32 地址")
				}
			}
		}
		for id, site := range s.Sites {
			if site.Deleted && site.MappingPort == 0 || s.ResourceSites[resource] == id {
				continue
			}
			if owner := s.ResourceSites[resource]; owner != "" && s.Sites[owner].HAGroupID != "" && s.Sites[owner].HAGroupID == site.HAGroupID && !site.Deleted {
				continue
			}
			for _, original := range addresses {
				p := original
				if owner := s.ResourceSites[resource]; owner != "" {
					var err error
					p, err = s.Sites[owner].AccessPrefix(original)
					if err != nil {
						return err
					}
				}
				for _, q := range site.AccessPrefixes() {
					if p.Overlaps(q) {
						return fmt.Errorf("资源与节点 %s 网段重叠，请先关联节点或调整资源范围", site.Name)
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
			return fmt.Errorf("节点凭证身份无效或重复")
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
	Mappings    []PrefixMapping `json:",omitempty"`
	MappingPort uint16          `json:",omitempty"`
	AccessMode  SiteAccessMode  `json:",omitempty"`
	Protocol    VPNProtocol     `json:",omitempty"`
	ID          string
	DeviceID    string
	TunnelIP    netip.Addr
	Prefixes    []netip.Prefix
}

// Destinations are resource targets, not peer source prefixes.
func (s SitePolicy) Destinations() []netip.Prefix {
	if s.AccessMode == SiteAccessTunnel {
		return []netip.Prefix{netip.PrefixFrom(s.TunnelIP, 32)}
	}
	return (Site{Prefixes: s.Prefixes, Mappings: s.Mappings}).AccessPrefixes()
}

// AllocateWireGuardIP protects reservations even when no current node key exists.
func AllocateWireGuardIP(state State) (netip.Addr, error) {
	if state.WireGuard == nil {
		return netip.Addr{}, fmt.Errorf("请先配置 WireGuard")
	}
	devices := slices.Clone(state.Devices)
	for _, node := range state.Sites {
		if node.TunnelAddress.IsValid() {
			devices = append(devices, Device{TunnelIP: node.TunnelAddress})
		}
	}
	return AllocateTunnelIP(state.WireGuard.TunnelNetwork, devices)
}
