// Package repository defines persistence contracts for OpenVPN, WireGuard, and Site network aggregates.
package repository

import (
	"context"
	"net/netip"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// NetworkConfigRepository persists OpenVPN and WireGuard instance configurations.
type NetworkConfigRepository interface {
	ReadOpenVPN(ctx context.Context) (*netmodel.OpenVPNConfig, error)
	SaveOpenVPN(ctx context.Context, cfg *netmodel.OpenVPNConfig) error
	ReadWireGuard(ctx context.Context) (*netmodel.WireGuardConfig, error)
	SaveWireGuard(ctx context.Context, cfg *netmodel.WireGuardConfig) error
	ReadIPsec(ctx context.Context) (*netmodel.IPsecConfig, error)
	SaveIPsec(ctx context.Context, cfg *netmodel.IPsecConfig) error
	ReadQoS(ctx context.Context) (netmodel.QoSPolicy, error)
	SaveQoS(ctx context.Context, policy netmodel.QoSPolicy) error
	ReadSiteHAConfig(ctx context.Context) (netmodel.SiteHAConfig, error)
	SaveSiteHAConfig(ctx context.Context, cfg netmodel.SiteHAConfig) error
	ReadExitNode(ctx context.Context) (netmodel.ExitNodeConfig, error)
	SaveExitNode(ctx context.Context, cfg netmodel.ExitNodeConfig) error
	ListSiteRoutes(ctx context.Context) ([]netmodel.SiteRoute, error)
	SaveSiteRoute(ctx context.Context, route netmodel.SiteRoute) error
	DeleteSiteRoute(ctx context.Context, id string) error
	ReadSNIMux(ctx context.Context) (netmodel.SNIMuxConfig, error)
	SaveSNIMux(ctx context.Context, cfg netmodel.SNIMuxConfig) error
	ListSNIRoutes(ctx context.Context) ([]netmodel.TLSPassthroughRoute, error)
	SaveSNIRoute(ctx context.Context, route netmodel.TLSPassthroughRoute) error
	DeleteSNIRoute(ctx context.Context, id string) error
	ReadEdgeTunnelPolicy(ctx context.Context) (netmodel.EdgeTunnelPolicy, error)
	SaveEdgeTunnelPolicy(ctx context.Context, policy netmodel.EdgeTunnelPolicy) error
	ReadManagedProxy(ctx context.Context) (netmodel.ManagedProxyConfig, error)
	SaveManagedProxy(ctx context.Context, cfg netmodel.ManagedProxyConfig) error
	ReadMeshBackbone(ctx context.Context) (netmodel.MeshBackboneConfig, error)
	SaveMeshBackbone(ctx context.Context, cfg netmodel.MeshBackboneConfig) error
	ListExitProfiles(ctx context.Context) ([]netmodel.ExitProfile, error)
	SaveExitProfile(ctx context.Context, ep netmodel.ExitProfile) error
	DeleteExitProfile(ctx context.Context, id string) error
	ListEgressRules(ctx context.Context) ([]netmodel.EgressRouteRule, error)
	SaveEgressRule(ctx context.Context, rule netmodel.EgressRouteRule) error
	DeleteEgressRule(ctx context.Context, id string) error
	ReadSLAPolicy(ctx context.Context) (netmodel.SLAPolicy, error)
	SaveSLAPolicy(ctx context.Context, policy netmodel.SLAPolicy) error
	HasReservedSiteAddresses(ctx context.Context) (bool, error)
	HasUnrevokedWireGuardDevices(ctx context.Context) (bool, error)
	CanManageModule(ctx context.Context, actorID, module string) (bool, error)
	CanUserUseExitNode(ctx context.Context, userID string) (bool, error)
	UserMatchesSubjects(ctx context.Context, userID string, users, departments, groups []string) (bool, error)
	HasPublicHostConflict(ctx context.Context, host string) (string, error)
	HasResource(ctx context.Context, resourceID string) (bool, error)
	RecordAudit(ctx context.Context, actor, action string) error
}

// SiteRepository persists dedicated access nodes and checks resource/device dependencies.
type SiteRepository interface {
	NodeVersion(ctx context.Context) (int, error)
	SetNodeVersion(ctx context.Context, version int) error
	ListSites(ctx context.Context) (map[string]netmodel.Site, error)
	FindSite(ctx context.Context, id string) (netmodel.Site, bool, error)
	SaveSite(ctx context.Context, site netmodel.Site) error
	ReadTopologySnapshot(ctx context.Context) (netmodel.TopologySnapshot, error)
	HasReferencingResources(ctx context.Context, siteID string) (bool, error)
	HasUnrevokedSiteDevices(ctx context.Context, siteID string) (bool, error)
	FindExistingSiteDeviceIP(ctx context.Context, siteID string) (netip.Addr, bool, error)
	DisableSiteDevices(ctx context.Context, siteID string) error
	ListUnrevokedSiteDeviceIDs(ctx context.Context, siteID string) ([]string, error)
	AllocateWireGuardIP(ctx context.Context) (netip.Addr, error)
	DeploymentIDExists(ctx context.Context, deploymentID string) (bool, error)
}
