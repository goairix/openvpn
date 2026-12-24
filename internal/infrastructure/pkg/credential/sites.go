package credential

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"reflect"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// DownloadForSite issues a dedicated routing credential; user grants never confer this capability.
func (s *Service) DownloadForSite(ctx context.Context, actor, id string) (Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	site := state.Sites[id]
	if site.Protocol == domain.ProtocolWireGuard {
		return s.downloadWireGuardLocked(ctx, "", actor, id)
	}
	if !state.User(actor).Can(domain.ModuleSites) {
		return Delivery{}, domain.ErrForbidden
	}
	if !site.Enabled || site.Deleted || state.Instance == nil {
		return Delivery{}, fmt.Errorf("节点未启用或 VPN 未配置")
	}
	var binding domain.Device
	for _, d := range state.Devices {
		if d.SiteID == id && !d.Revoked {
			binding = d
			break
		}
	}
	if binding.ID != "" && !binding.Enabled && !binding.Pending {
		return Delivery{}, fmt.Errorf("旧凭证正在吊销，请稍后重试")
	}
	if binding.ID == "" {
		var random [16]byte
		if _, err = rand.Read(random[:]); err != nil {
			return Delivery{}, err
		}
		err = s.DB.Update(ctx, actor, "site.profile.issue "+id, func(st *domain.State) error {
			if !st.User(actor).Can(domain.ModuleSites) || !reflect.DeepEqual(st.Sites[id], site) {
				return fmt.Errorf("节点状态已变更")
			}
			for _, d := range st.Devices {
				if d.SiteID == id && !d.Revoked {
					return fmt.Errorf("节点凭证已存在，请重试")
				}
			}
			ip, err := domain.AllocateTunnelIP(st.Instance.TunnelNetwork, st.Devices)
			if err != nil {
				return err
			}
			binding = domain.Device{ID: "dev-" + hex.EncodeToString(random[:]), SiteID: id, TunnelIP: ip, Pending: true}
			st.Devices = append(st.Devices, binding)
			return nil
		})
		if err != nil {
			return Delivery{}, err
		}
	}
	profile, err := s.VPN.IssueDevice(ctx, gateway.DeviceConfig{ID: binding.ID, CommonName: binding.ID, TunnelIP: binding.TunnelIP, SitePrefixes: site.Prefixes})
	if err != nil {
		return Delivery{}, err
	}
	if binding.Pending {
		err = s.DB.Update(ctx, actor, "site.profile.activate "+id, func(st *domain.State) error {
			if !st.User(actor).Can(domain.ModuleSites) || !reflect.DeepEqual(st.Sites[id], site) {
				return fmt.Errorf("节点状态已变更")
			}
			for i := range st.Devices {
				d := &st.Devices[i]
				if d.ID == binding.ID && d.Pending && !d.Revoked {
					d.Pending = false
					d.Enabled = true
					return nil
				}
			}
			return fmt.Errorf("节点凭证状态已变更")
		})
		if err != nil {
			return Delivery{}, err
		}
	}
	if err = s.Publish(ctx); err != nil {
		return Delivery{}, err
	}
	// OpenVPN sites must return WireGuard users through the same gateway as well.
	state, err = s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	if !state.User(actor).Can(domain.ModuleSites) || !reflect.DeepEqual(state.Sites[id], site) {
		return Delivery{}, fmt.Errorf("节点状态已变更")
	}
	if state.WireGuard != nil && state.WireGuard.Enabled {
		prefix := state.WireGuard.TunnelNetwork
		mask := net.CIDRMask(prefix.Bits(), 32)
		profile = fmt.Sprintf("route %s %d.%d.%d.%d vpn_gateway\n", prefix.Addr(), mask[0], mask[1], mask[2], mask[3]) + profile
	}
	return Delivery{DeviceID: binding.ID, Profile: profile}, nil
}

// ReleaseDeletedSiteAddress reuses an address only after old peers and authorization are confirmed removed.
func (s *Service) ReleaseDeletedSiteAddress(ctx context.Context, actor, siteID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	check := func(st *domain.State) error {
		if !st.User(actor).Can(domain.ModuleSites) {
			return domain.ErrForbidden
		}
		n, ok := st.Sites[siteID]
		if !ok || !n.Deleted {
			return fmt.Errorf("节点尚未删除")
		}
		for _, owner := range st.ResourceSites {
			if owner == siteID {
				return fmt.Errorf("节点仍有关联资源")
			}
		}
		for _, d := range st.Devices {
			if d.SiteID == siteID && !d.Revoked {
				return fmt.Errorf("旧节点凭证尚未确认吊销")
			}
		}
		return nil
	}
	st, err := s.DB.State(ctx)
	if err != nil {
		return err
	}
	if err = check(&st); err != nil {
		return err
	}
	if err = s.Publish(ctx); err != nil {
		return err
	}
	return s.DB.Update(ctx, actor, "node.address.release "+siteID, func(st *domain.State) error {
		if err := check(st); err != nil {
			return err
		}
		n := st.Sites[siteID]
		n.TunnelAddress = netip.Addr{}
		n.MappingPort = 0
		n.Mappings = nil
		st.Sites[siteID] = n
		return nil
	})
}
