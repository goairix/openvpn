package service

import (
	"context"
	stderrors "errors"
	"fmt"
	"slices"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SiteService orchestrates dedicated access node lifecycle, deployment ID/tunnel IP reservation, and migration.
type SiteService struct {
	sites     netrepo.SiteRepository
	configs   netrepo.NetworkConfigRepository
	validator *netsvc.TopologyValidator
	uow       sharedport.PolicyUnitOfWork
	ids       sharedport.IDGenerator
}

// NewSiteService constructs a SiteService.
func NewSiteService(
	sites netrepo.SiteRepository,
	configs netrepo.NetworkConfigRepository,
	validator *netsvc.TopologyValidator,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
) *SiteService {
	if validator == nil {
		validator = netsvc.NewTopologyValidator()
	}
	return &SiteService{
		sites:     sites,
		configs:   configs,
		validator: validator,
		uow:       uow,
		ids:       ids,
	}
}

// Save creates or updates a dedicated access node while enforcing mapping, port reservation, and protocol change guards.
func (s *SiteService) Save(ctx context.Context, actorID string, site netmodel.Site) (netmodel.Site, error) {
	site.Name = strings.TrimSpace(site.Name)
	site.HAGroupID = strings.ToLower(strings.TrimSpace(site.HAGroupID))
	if site.Name == "" || len(site.Name) > 256 ||
		(site.AccessMode.Effective() == netmodel.SiteAccessLAN && len(site.Prefixes) == 0) ||
		len(site.Prefixes) > 64 {
		return netmodel.Site{}, neterr.ErrInvalidSite.WithMessage("请填写节点名称；内网方式需 1–64 个 IPv4 网段")
	}
	creating := site.ID == ""
	if creating && len(site.Mappings) == 0 && site.MappingPort != 0 {
		return netmodel.Site{}, neterr.ErrInvalidMappingPort.WithMessage("仅地址映射节点需要独立 UDP 端口")
	}
	if creating {
		hexID, err := s.ids.NewHex(16)
		if err != nil {
			return netmodel.Site{}, err
		}
		site.ID = "site-" + hexID
	}
	for i := range site.Prefixes {
		site.Prefixes[i] = site.Prefixes[i].Masked()
	}

	action := fmt.Sprintf(
		"site.save %s name=%q mapping=%t mapping_port=%d mappings=%q",
		site.ID,
		site.Name,
		len(site.Mappings) > 0,
		site.MappingPort,
		fmt.Sprint(site.Mappings),
	)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "sites")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		if !creating {
			old, ok, err := s.sites.FindSite(txCtx, site.ID)
			if err != nil {
				return err
			}
			if !ok || old.Deleted {
				return neterr.ErrSiteNotFound
			}
			if (site.DeploymentID != "" && site.DeploymentID != old.DeploymentID) ||
				(site.TunnelAddress.IsValid() && site.TunnelAddress != old.TunnelAddress) {
				return neterr.ErrInvalidSite.WithMessage("节点地址和部署标识由系统管理")
			}
			if len(site.Mappings) == 0 && len(old.Mappings) == 0 && site.MappingPort == 0 {
				site.MappingPort = old.MappingPort
			}
			if !slices.Equal(site.Mappings, old.Mappings) || site.MappingPort != old.MappingPort {
				if old.Enabled {
					return neterr.ErrInvalidSite.WithMessage("请先停用节点并吊销旧凭证，再修改地址映射或 UDP 端口")
				}
				hasDev, err := s.sites.HasUnrevokedSiteDevices(txCtx, site.ID)
				if err != nil {
					return err
				}
				if hasDev {
					return neterr.ErrInvalidSite.WithMessage("请先吊销旧节点凭证")
				}
				if len(site.Mappings) == 0 {
					site.MappingPort = old.MappingPort
				}
			}
			site.DeploymentID = old.DeploymentID
			site.TunnelAddress = old.TunnelAddress

			if old.Protocol.Effective() != site.Protocol.Effective() ||
				old.AccessMode.Effective() != site.AccessMode.Effective() {
				hasRes, err := s.sites.HasReferencingResources(txCtx, site.ID)
				if err != nil {
					return err
				}
				if hasRes {
					return neterr.ErrInvalidSite.WithMessage("请先处理引用此节点的资源")
				}
				if old.Enabled {
					return neterr.ErrInvalidSite.WithMessage("请先停用节点再切换协议")
				}
				hasDev, err := s.sites.HasUnrevokedSiteDevices(txCtx, site.ID)
				if err != nil {
					return err
				}
				if hasDev {
					return neterr.ErrInvalidSite.WithMessage("请先吊销旧节点凭证")
				}
			}
		} else if site.DeploymentID != "" || site.TunnelAddress.IsValid() {
			return neterr.ErrInvalidSite.WithMessage("节点地址和部署标识由系统分配")
		}

		if site.Protocol.Effective() == valueobject.ProtocolWireGuard {
			wg, err := s.configs.ReadWireGuard(txCtx)
			if err != nil {
				return err
			}
			if wg == nil || !wg.Enabled {
				return neterr.ErrInvalidWireGuardConfig.WithMessage("请先启用 WireGuard")
			}
		}
		if site.Protocol.Effective() == valueobject.ProtocolOpenVPN {
			ovpn, err := s.configs.ReadOpenVPN(txCtx)
			if err != nil {
				return err
			}
			if ovpn == nil {
				return neterr.ErrInvalidOpenVPNConfig.WithMessage("请先配置 VPN")
			}
		}

		if err := s.initializeSite(txCtx, &site); err != nil {
			return err
		}
		site.Deleted = false
		if !site.Enabled {
			if err := s.sites.DisableSiteDevices(txCtx, site.ID); err != nil {
				return err
			}
		}
		if err := s.sites.SaveSite(txCtx, site); err != nil {
			return err
		}
		snap, err := s.sites.ReadTopologySnapshot(txCtx)
		if err != nil {
			return err
		}
		return s.validator.ValidateSites(snap)
	})
	return site, wrapNetworkTxError(err)
}

// Delete marks a site as deleted and disables its credentials while preserving address/port reservations
// until gateway revocation and cleanup complete.
func (s *SiteService) Delete(ctx context.Context, actorID, id string) error {
	err := s.uow.WithinPolicyTx(ctx, actorID, "site.delete "+id, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "sites")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		site, ok, err := s.sites.FindSite(txCtx, id)
		if err != nil {
			return err
		}
		if !ok {
			return neterr.ErrSiteNotFound
		}
		hasRes, err := s.sites.HasReferencingResources(txCtx, id)
		if err != nil {
			return err
		}
		if hasRes {
			return neterr.ErrInvalidSite.WithMessage("请先处理引用此节点的资源")
		}
		if err := s.sites.DisableSiteDevices(txCtx, id); err != nil {
			return err
		}
		site.Deleted = true
		site.Enabled = false
		return s.sites.SaveSite(txCtx, site)
	})
	return wrapNetworkTxError(err)
}

var errNodesAlreadyMigrated = stderrors.New("nodes already migrated")

// MigrateSites populates stable deployment IDs and reserved WireGuard tunnel addresses on legacy sites.
func (s *SiteService) MigrateSites(ctx context.Context) error {
	err := s.uow.WithinPolicyTx(ctx, "system", "node.migrate", func(txCtx context.Context) error {
		sites, err := s.sites.ListSites(txCtx)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(sites))
		for id, n := range sites {
			if !n.Deleted && (n.DeploymentID == "" || (n.Protocol == valueobject.ProtocolWireGuard && !n.TunnelAddress.IsValid())) {
				ids = append(ids, id)
			}
		}
		ver, err := s.sites.NodeVersion(txCtx)
		if err != nil {
			return err
		}
		if len(ids) == 0 && ver >= 1 {
			return errNodesAlreadyMigrated
		}
		if err := s.sites.SetNodeVersion(txCtx, 1); err != nil {
			return err
		}
		slices.Sort(ids)
		for _, id := range ids {
			n := sites[id]
			if n.Protocol == valueobject.ProtocolWireGuard && !n.TunnelAddress.IsValid() {
				if existingIP, ok, err := s.sites.FindExistingSiteDeviceIP(txCtx, id); err != nil {
					return err
				} else if ok {
					n.TunnelAddress = existingIP
					if err := s.sites.SaveSite(txCtx, n); err != nil {
						return err
					}
				}
			}
		}
		for _, id := range ids {
			n, _, err := s.sites.FindSite(txCtx, id)
			if err != nil {
				return err
			}
			if err := s.initializeSite(txCtx, &n); err != nil {
				return fmt.Errorf("迁移节点 %s: %w", n.Name, err)
			}
			if err := s.sites.SaveSite(txCtx, n); err != nil {
				return err
			}
		}
		return nil
	})
	if stderrors.Is(err, errNodesAlreadyMigrated) {
		return nil
	}
	return err
}

func (s *SiteService) initializeSite(txCtx context.Context, node *netmodel.Site) error {
	if node.DeploymentID == "" {
		for {
			hexPart, err := s.ids.NewHex(6)
			if err != nil {
				return err
			}
			id := "wg-" + hexPart
			exists, err := s.sites.DeploymentIDExists(txCtx, id)
			if err != nil {
				return err
			}
			if !exists {
				node.DeploymentID = id
				break
			}
		}
	}
	if node.Protocol == valueobject.ProtocolWireGuard && !node.TunnelAddress.IsValid() {
		if ip, ok, err := s.sites.FindExistingSiteDeviceIP(txCtx, node.ID); err != nil {
			return err
		} else if ok {
			node.TunnelAddress = ip
			return nil
		}
		ip, err := s.sites.AllocateWireGuardIP(txCtx)
		if err != nil {
			return err
		}
		node.TunnelAddress = ip
	}
	return nil
}
