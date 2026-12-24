// Package service implements pure domain topology validation for VPN pools, sites, mappings, and ports.
package service

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	"github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

var haGroupIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// TopologyValidator verifies global network, site, mapping port, resource, and credential invariants.
type TopologyValidator struct{}

// NewTopologyValidator constructs a stateless TopologyValidator.
func NewTopologyValidator() *TopologyValidator {
	return &TopologyValidator{}
}

// Validate checks all cross-aggregate VPN and site topology invariants.
func (v *TopologyValidator) Validate(snap model.TopologySnapshot) error {
	if err := v.ValidateSites(snap); err != nil {
		return err
	}
	if snap.WireGuard != nil {
		if err := snap.WireGuard.Validate(); err != nil {
			return err
		}
		if snap.Instance != nil && snap.WireGuard.TunnelNetwork.Overlaps(snap.Instance.TunnelNetwork) {
			return neterr.ErrTopologyConflict.WithMessage("OpenVPN 与 WireGuard 地址池重叠")
		}
		if snap.Instance != nil && snap.WireGuard.TunnelNetworkV6.IsValid() && snap.Instance.TunnelNetworkV6.IsValid() && snap.WireGuard.TunnelNetworkV6.Overlaps(snap.Instance.TunnelNetworkV6) {
			return neterr.ErrTopologyConflict.WithMessage("OpenVPN 与 WireGuard IPv6 地址池重叠")
		}
	}
	reservations := map[netip.Addr]string{}
	deployments := map[string]bool{}
	for id, site := range snap.Sites {
		if site.DeploymentID != "" {
			if !valueobject.ValidDeploymentID(site.DeploymentID) || deployments[site.DeploymentID] {
				return neterr.ErrInvalidSite.WithMessage("节点部署标识无效或重复")
			}
			deployments[site.DeploymentID] = true
		}
		if ip := site.TunnelAddress; ip.IsValid() {
			if snap.WireGuard == nil || !ip.Is4() || !snap.WireGuard.TunnelNetwork.Contains(ip) ||
				ip == snap.WireGuard.TunnelNetwork.Addr() || ip == snap.WireGuard.TunnelNetwork.Addr().Next() ||
				!snap.WireGuard.TunnelNetwork.Contains(ip.Next()) || reservations[ip] != "" {
				return neterr.ErrInvalidSite.WithMessage("节点预约地址无效或重复")
			}
			reservations[ip] = id
		}
		if !site.Protocol.Valid() {
			return neterr.ErrInvalidSite.WithMessage("未知节点协议")
		}
		if site.Deleted {
			continue
		}
		for _, p := range site.Prefixes {
			if snap.WireGuard != nil && p.Overlaps(snap.WireGuard.TunnelNetwork) {
				return neterr.ErrTopologyConflict.WithMessage("节点网段与 WireGuard 地址池重叠")
			}
		}
	}
	keys := map[string]bool{}
	ips := map[netip.Addr]bool{}
	for _, d := range snap.Devices {
		if !d.Protocol.Valid() {
			return neterr.ErrInvalidSite.WithMessage("未知凭证协议")
		}
		if d.Revoked {
			continue
		}
		if d.SiteID != "" && d.Protocol.Effective() != snap.Sites[d.SiteID].Protocol.Effective() {
			return neterr.ErrInvalidSite.WithMessage("节点协议与凭证不一致")
		}
		if d.Protocol.Effective() != valueobject.ProtocolWireGuard {
			continue
		}
		if snap.WireGuard == nil || !snap.WireGuard.TunnelNetwork.Contains(d.TunnelIP) ||
			d.TunnelIP == snap.WireGuard.TunnelNetwork.Addr() || d.TunnelIP == snap.WireGuard.TunnelNetwork.Addr().Next() ||
			!snap.WireGuard.TunnelNetwork.Contains(d.TunnelIP.Next()) || ips[d.TunnelIP] {
			return neterr.ErrTopologyConflict.WithMessage("WireGuard 凭证地址无效或重复")
		}
		if owner := reservations[d.TunnelIP]; owner != "" && owner != d.SiteID {
			return neterr.ErrTopologyConflict.WithMessage("凭证占用了其他节点预约地址")
		}
		if d.SiteID != "" && snap.Sites[d.SiteID].TunnelAddress.IsValid() && snap.Sites[d.SiteID].TunnelAddress != d.TunnelIP {
			return neterr.ErrTopologyConflict.WithMessage("节点凭证与预约地址不一致")
		}
		ips[d.TunnelIP] = true
		if d.PublicKey == "" && !d.Enabled {
			continue
		}
		if !valueobject.ValidWireGuardKey(d.PublicKey) || keys[d.PublicKey] {
			return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard 公钥无效或重复")
		}
		keys[d.PublicKey] = true
	}
	return nil
}

// ValidateSites checks site prefixes, mappings, port reservations, resource ownership, and site device bindings.
func (v *TopologyValidator) ValidateSites(snap model.TopologySnapshot) error {
	if err := v.ValidateMappingPorts(snap); err != nil {
		return err
	}
	haMembers := map[string][]model.Site{}
	for id, site := range snap.Sites {
		if site.Deleted {
			continue
		}
		if site.HAGroupID != "" {
			if !haGroupIDPattern.MatchString(site.HAGroupID) {
				return neterr.ErrInvalidSite.WithMessage("HA 组 ID 仅支持小写字母、数字、横线与下划线（最长 64 字符）")
			}
			if site.AccessMode == model.SiteAccessTunnel || len(site.Mappings) > 0 {
				return neterr.ErrInvalidSite.WithMessage("接入节点 HA 组仅支持非地址映射的内网资源模式（lan）节点")
			}
			haMembers[site.HAGroupID] = append(haMembers[site.HAGroupID], site)
		}
		if id != site.ID || !site.AccessMode.Valid() ||
			(site.AccessMode.Effective() == model.SiteAccessLAN && len(site.Prefixes) == 0) ||
			(site.AccessMode == model.SiteAccessTunnel && (site.Protocol != valueobject.ProtocolWireGuard || len(site.Prefixes) != 0 || !site.TunnelAddress.IsValid())) {
			return neterr.ErrInvalidSite
		}
		for i, p := range site.Prefixes {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
				return neterr.ErrInvalidSite.WithMessage("节点网段必须为规范 IPv4 CIDR")
			}
			if snap.Instance != nil && p.Overlaps(snap.Instance.TunnelNetwork) {
				return neterr.ErrTopologyConflict.WithMessage("节点网段与 VPN 地址池冲突")
			}
			for j, q := range site.Prefixes {
				if i != j && p.Overlaps(q) {
					return neterr.ErrTopologyConflict.WithMessage("节点内网段重叠")
				}
			}
		}
		for _, p := range site.AccessPrefixes() {
			if len(site.Mappings) > 0 {
				var hosts []string
				if snap.WireGuard != nil {
					hosts = append(hosts, snap.WireGuard.PublicHost)
				}
				if snap.Instance != nil {
					hosts = append(hosts, snap.Instance.PublicHost)
				}
				for _, host := range hosts {
					if ip, err := netip.ParseAddr(host); err == nil && p.Contains(ip) {
						return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("映射访问网段不得包含公网 VPN 端点 %s", host))
					}
				}
			}
			if (snap.WireGuard != nil && p.Overlaps(snap.WireGuard.TunnelNetwork)) ||
				(snap.Instance != nil && p.Overlaps(snap.Instance.TunnelNetwork)) {
				return neterr.ErrTopologyConflict.WithMessage("访问网段与 VPN 地址池冲突")
			}
			for _, q := range site.AccessPrefixes() {
				if p != q && p.Overlaps(q) {
					return neterr.ErrTopologyConflict.WithMessage("节点访问网段重叠")
				}
			}
			for otherID, other := range snap.Sites {
				if otherID == id || (other.Deleted && other.MappingPort == 0) {
					continue
				}
				if site.HAGroupID != "" && site.HAGroupID == other.HAGroupID && !other.Deleted {
					continue
				}
				for _, q := range other.AccessPrefixes() {
					if p.Overlaps(q) {
						return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("节点网段与 %s 重叠", other.Name))
					}
				}
			}
		}
	}
	for gid, members := range haMembers {
		if len(members) > 4 {
			return neterr.ErrInvalidSite.WithMessage(fmt.Sprintf("HA 组 %s 最多包含 4 个接入节点", gid))
		}
		ref := members[0]
		refPrefixes := slices.Clone(ref.Prefixes)
		slices.SortFunc(refPrefixes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		for _, m := range members[1:] {
			if m.Protocol.Effective() != ref.Protocol.Effective() || m.AccessMode.Effective() != ref.AccessMode.Effective() {
				return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("HA 组 %s 内各节点必须使用相同的 VPN 协议与访问模式", gid))
			}
			mp := slices.Clone(m.Prefixes)
			slices.SortFunc(mp, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
			if !slices.Equal(refPrefixes, mp) {
				return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("HA 组 %s 内各节点必须声明完全一致的承载网段", gid))
			}
		}
	}
	for resource, siteID := range snap.ResourceSites {
		if siteID == "" {
			continue
		}
		site, ok := snap.Sites[siteID]
		addresses := snap.Resources[resource]
		if !ok || site.Deleted || len(addresses) == 0 {
			return neterr.ErrTopologyConflict.WithMessage("资源关联了不存在的节点或资源")
		}
		for _, p := range addresses {
			if !site.ContainsPrefix(p) {
				return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("资源地址不属于节点 %s", site.Name))
			}
		}
	}
	for resource, addresses := range snap.Resources {
		for _, p := range addresses {
			if snap.Instance != nil && p.Overlaps(snap.Instance.TunnelNetwork) {
				return neterr.ErrTopologyConflict.WithMessage("资源不得包含用户或网关隧道地址")
			}
			if snap.WireGuard != nil && p.Overlaps(snap.WireGuard.TunnelNetwork) {
				node, ok := snap.Sites[snap.ResourceSites[resource]]
				if !ok || node.Deleted || node.AccessMode != model.SiteAccessTunnel || !node.ContainsPrefix(p) {
					return neterr.ErrTopologyConflict.WithMessage("隧道资源必须关联专用接入节点的固定 /32 地址")
				}
			}
		}
		for id, site := range snap.Sites {
			if (site.Deleted && site.MappingPort == 0) || snap.ResourceSites[resource] == id {
				continue
			}
			if owner := snap.ResourceSites[resource]; owner != "" && snap.Sites[owner].HAGroupID != "" && snap.Sites[owner].HAGroupID == site.HAGroupID && !site.Deleted {
				continue
			}
			for _, original := range addresses {
				p := original
				if owner := snap.ResourceSites[resource]; owner != "" {
					var err error
					p, err = snap.Sites[owner].AccessPrefix(original)
					if err != nil {
						return err
					}
				}
				for _, q := range site.AccessPrefixes() {
					if p.Overlaps(q) {
						return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("资源与节点 %s 网段重叠，请先关联节点或调整资源范围", site.Name))
					}
				}
			}
		}
	}
	bindings := make(map[string]bool)
	for _, d := range snap.Devices {
		if d.SiteID == "" || d.Revoked {
			continue
		}
		if _, ok := snap.Sites[d.SiteID]; !ok || d.UserID != "" || bindings[d.SiteID] {
			return neterr.ErrInvalidSite.WithMessage("节点凭证身份无效或重复")
		}
		bindings[d.SiteID] = true
	}
	return nil
}

// ValidateMappingPorts verifies unique mapping UDP port reservations within configured bounds and transit non-overlap.
func (v *TopologyValidator) ValidateMappingPorts(snap model.TopologySnapshot) error {
	used := map[uint16]bool{}
	for _, n := range snap.Sites {
		if err := n.ValidateMappings(); err != nil {
			return err
		}
		if n.MappingPort == 0 {
			if len(n.Mappings) > 0 && !n.Deleted {
				return neterr.ErrInvalidMappingPort.WithMessage("请填写映射节点 UDP 端口")
			}
			continue
		}
		if n.Protocol != valueobject.ProtocolWireGuard {
			return neterr.ErrInvalidMappingPort.WithMessage("只有 WireGuard 节点可以预约映射端口")
		}
		if snap.WireGuard == nil {
			return neterr.ErrInvalidWireGuardConfig.WithMessage("请先配置 WireGuard")
		}
		ports := snap.WireGuard.EffectiveMappingPorts()
		if n.MappingPort < ports.Start || n.MappingPort > ports.End {
			return neterr.ErrInvalidMappingPort.WithMessage(fmt.Sprintf("映射节点 UDP 端口必须在 %d–%d 范围内", ports.Start, ports.End))
		}
		if used[n.MappingPort] {
			return neterr.ErrMappingPortInUse.WithMessage(fmt.Sprintf("UDP 端口 %d 已被其他节点占用（包含停用或删除待清理节点）", n.MappingPort))
		}
		used[n.MappingPort] = true
		if n.MappingPort == snap.WireGuard.Port ||
			(snap.Instance != nil && snap.Instance.EffectiveProtocol() == "udp" && n.MappingPort == snap.Instance.Port) {
			return neterr.ErrMappingPortInUse.WithMessage("UDP 端口与平台 VPN 监听端口冲突")
		}
		transit := model.MappingTransit(n.MappingPort)
		if transit.Overlaps(snap.WireGuard.TunnelNetwork) || (snap.Instance != nil && transit.Overlaps(snap.Instance.TunnelNetwork)) {
			return neterr.ErrTopologyConflict.WithMessage("节点内部互联地址与 VPN 地址池冲突")
		}
		for _, other := range snap.Sites {
			for _, p := range append(slices.Clone(other.Prefixes), other.AccessPrefixes()...) {
				if transit.Overlaps(p) {
					return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("节点网段与内部互联地址 %s 冲突", transit))
				}
			}
		}
		for _, addresses := range snap.Resources {
			for _, p := range addresses {
				if transit.Overlaps(p) {
					return neterr.ErrTopologyConflict.WithMessage(fmt.Sprintf("资源与内部互联地址 %s 冲突", transit))
				}
			}
		}
	}
	return nil
}
