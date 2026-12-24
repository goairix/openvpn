package statedoc

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

// UDPPortRange bounds the public listener reserved by each mapped access node.
type UDPPortRange struct{ Start, End uint16 }

func (c WireGuardConfig) EffectiveMappingPorts() UDPPortRange {
	if c.MappingPorts == nil {
		return UDPPortRange{52000, 52199}
	}
	return *c.MappingPorts
}

// PrefixMapping preserves host offsets while isolating overlapping real networks.
type PrefixMapping struct{ Real, Access netip.Prefix }

func (s Site) AccessPrefixes() []netip.Prefix {
	if len(s.Mappings) == 0 {
		return s.Prefixes
	}
	out := make([]netip.Prefix, 0, len(s.Mappings))
	for _, m := range s.Mappings {
		out = append(out, m.Access)
	}
	return out
}
func (s Site) AccessPrefix(real netip.Prefix) (netip.Prefix, error) {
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
	return netip.Prefix{}, fmt.Errorf("资源不属于节点映射范围")
}

// MappingTransit is an internal /31 derived from the stable listener reservation.
func MappingTransit(port uint16) netip.Prefix {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 0xc6120000+2*uint32(port))
	return netip.PrefixFrom(netip.AddrFrom4(b), 31)
}

// MappingInterface names are derived from validated ports, never display names.
func MappingInterface(port uint16) string { return fmt.Sprintf("wgm-%d", port) }

func (s Site) ValidateMappings() error {
	if len(s.Mappings) == 0 {
		return nil
	}
	if s.Protocol != ProtocolWireGuard || s.AccessMode.Effective() != SiteAccessLAN || len(s.Mappings) != len(s.Prefixes) {
		return fmt.Errorf("地址映射仅支持 WireGuard 内网节点，且须覆盖所有承载网段")
	}
	seen := map[netip.Prefix]bool{}
	access := map[netip.Prefix]bool{}
	for _, m := range s.Mappings {
		if !m.Real.IsValid() || !m.Access.IsValid() || !m.Real.Addr().Is4() || !m.Access.Addr().Is4() || m.Real.Bits() == 0 || m.Real.Bits() != m.Access.Bits() || m.Real != m.Real.Masked() || m.Access != m.Access.Masked() || !slices.Contains(s.Prefixes, m.Real) || seen[m.Real] || access[m.Access] {
			return fmt.Errorf("每个真实 IPv4 网段需对应一个相同长度的规范访问网段")
		}
		if m.Access.Addr().IsUnspecified() || m.Access.Addr().IsLoopback() || m.Access.Addr().IsMulticast() {
			return fmt.Errorf("映射访问网段无效")
		}
		seen[m.Real] = true
		access[m.Access] = true
	}
	return nil
}

// ValidateMappingPorts runs inside every repository transaction, including deletes/config changes.
func (s State) ValidateMappingPorts() error {
	used := map[uint16]bool{}
	for _, n := range s.Sites {
		if err := n.ValidateMappings(); err != nil {
			return err
		}
		if n.MappingPort == 0 {
			if len(n.Mappings) > 0 && !n.Deleted {
				return fmt.Errorf("请填写映射节点 UDP 端口")
			}
			continue
		}
		if n.Protocol != ProtocolWireGuard {
			return fmt.Errorf("只有 WireGuard 节点可以预约映射端口")
		}
		if s.WireGuard == nil {
			return fmt.Errorf("请先配置 WireGuard")
		}
		ports := s.WireGuard.EffectiveMappingPorts()
		if n.MappingPort < ports.Start || n.MappingPort > ports.End {
			return fmt.Errorf("映射节点 UDP 端口必须在 %d–%d 范围内", ports.Start, ports.End)
		}
		if used[n.MappingPort] {
			return fmt.Errorf("UDP 端口 %d 已被其他节点占用（包含停用或删除待清理节点）", n.MappingPort)
		}
		used[n.MappingPort] = true
		if n.MappingPort == s.WireGuard.Port || s.Instance != nil && (s.Instance.Protocol == "" || s.Instance.Protocol == "udp") && n.MappingPort == s.Instance.Port {
			return fmt.Errorf("UDP 端口与平台 VPN 监听端口冲突")
		}
		transit := MappingTransit(n.MappingPort)
		if transit.Overlaps(s.WireGuard.TunnelNetwork) || s.Instance != nil && transit.Overlaps(s.Instance.TunnelNetwork) {
			return fmt.Errorf("节点内部互联地址与 VPN 地址池冲突")
		}
		for _, other := range s.Sites {
			for _, p := range append(slices.Clone(other.Prefixes), other.AccessPrefixes()...) {
				if transit.Overlaps(p) {
					return fmt.Errorf("节点网段与内部互联地址 %s 冲突", transit)
				}
			}
		}
		for _, addresses := range s.Resources {
			for _, p := range addresses {
				if transit.Overlaps(p) {
					return fmt.Errorf("资源与内部互联地址 %s 冲突", transit)
				}
			}
		}
	}
	return nil
}
