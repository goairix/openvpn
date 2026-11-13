package application

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"openvpn-management/internal/domain"
	"strings"
)

// SaveSite mutates routing ownership atomically with authorization and its audit event.
func (s *Service) SaveSite(ctx context.Context, actor string, site domain.Site) (domain.Site, error) {
	site.Name = strings.TrimSpace(site.Name)
	if site.Name == "" || len(site.Name) > 256 || (site.AccessMode.Effective() == domain.SiteAccessLAN && len(site.Prefixes) == 0) || len(site.Prefixes) > 64 {
		return domain.Site{}, fmt.Errorf("请填写节点名称；内网方式需 1–64 个 IPv4 网段")
	}
	creating := site.ID == ""
	if creating {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return domain.Site{}, err
		}
		site.ID = "site-" + hex.EncodeToString(id[:])
	}
	for i := range site.Prefixes {
		site.Prefixes[i] = site.Prefixes[i].Masked()
	}
	err := s.Update(ctx, actor, fmt.Sprintf("site.save %s name=%q", site.ID, site.Name), func(state *domain.State) error {
		if !state.User(actor).Can(domain.ModuleSites) {
			return domain.ErrForbidden
		}
		if !creating {
			old, ok := state.Sites[site.ID]
			if !ok || old.Deleted {
				return fmt.Errorf("节点不存在")
			}
			if site.DeploymentID != "" && site.DeploymentID != old.DeploymentID || site.TunnelAddress.IsValid() && site.TunnelAddress != old.TunnelAddress {
				return fmt.Errorf("节点地址和部署标识由系统管理")
			}
			site.DeploymentID = old.DeploymentID
			site.TunnelAddress = old.TunnelAddress
		} else if site.DeploymentID != "" || site.TunnelAddress.IsValid() {
			return fmt.Errorf("节点地址和部署标识由系统分配")
		}
		if !creating && (state.Sites[site.ID].Protocol.Effective() != site.Protocol.Effective() || state.Sites[site.ID].AccessMode.Effective() != site.AccessMode.Effective()) {
			for _, owner := range state.ResourceSites {
				if owner == site.ID {
					return fmt.Errorf("请先处理引用此节点的资源")
				}
			}
			if state.Sites[site.ID].Enabled {
				return fmt.Errorf("请先停用站点再切换协议")
			}
			for _, d := range state.Devices {
				if d.SiteID == site.ID && !d.Revoked {
					return fmt.Errorf("请先吊销旧站点凭证")
				}
			}
		}
		if site.Protocol.Effective() == domain.ProtocolWireGuard && (state.WireGuard == nil || !state.WireGuard.Enabled) {
			return fmt.Errorf("请先启用 WireGuard")
		}
		if site.Protocol.Effective() == domain.ProtocolOpenVPN && state.Instance == nil {
			return fmt.Errorf("请先配置 VPN")
		}
		if state.Sites == nil {
			state.Sites = make(map[string]domain.Site)
		}
		if err := initializeSite(state, &site); err != nil {
			return err
		}
		site.Deleted = false
		if !site.Enabled {
			for i := range state.Devices {
				if state.Devices[i].SiteID == site.ID {
					state.Devices[i].Enabled = false
					state.Devices[i].Pending = false
				}
			}
		}
		state.Sites[site.ID] = site
		return state.ValidateSites()
	})
	return site, err
}

// DeleteSite preserves the identity for credential revocation and refuses dangling resources.
func (s *Service) DeleteSite(ctx context.Context, actor, id string) error {
	return s.Update(ctx, actor, "site.delete "+id, func(state *domain.State) error {
		if !state.User(actor).Can(domain.ModuleSites) {
			return domain.ErrForbidden
		}
		site, ok := state.Sites[id]
		if !ok || site.Deleted {
			return fmt.Errorf("站点不存在")
		}
		for _, owner := range state.ResourceSites {
			if owner == id {
				return fmt.Errorf("请先处理引用此站点的资源")
			}
		}
		for i := range state.Devices {
			if state.Devices[i].SiteID == id {
				state.Devices[i].Enabled = false
				state.Devices[i].Pending = false
			}
		}
		site.Deleted = true
		site.Enabled = false
		state.Sites[id] = site
		return nil
	})
}
