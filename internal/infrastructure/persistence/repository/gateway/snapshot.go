// Package gateway implements persistence repositories for desired and historical policy snapshots.
package gateway

import (
	"context"
	"net/netip"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// SnapshotBackend is the minimal storage backend needed to read and prune policy snapshots.
type SnapshotBackend interface {
	Latest(ctx context.Context) (domain.Snapshot, error)
	Policy(ctx context.Context, version uint64) (domain.Snapshot, error)
}

type policyPruner interface {
	PrunePolicies(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error)
}

// SnapshotRepository implements domain/gateway/repository.PolicySnapshotRepository over SnapshotBackend.
type SnapshotRepository struct {
	backend SnapshotBackend
}

var _ gwrepo.PolicySnapshotRepository = (*SnapshotRepository)(nil)

// NewSnapshotRepository wraps backend as a PolicySnapshotRepository.
func NewSnapshotRepository(backend SnapshotBackend) *SnapshotRepository {
	return &SnapshotRepository{backend: backend}
}

func (r *SnapshotRepository) Latest(ctx context.Context) (accessmodel.PolicySnapshot, error) {
	snap, err := r.backend.Latest(ctx)
	if err != nil {
		return accessmodel.PolicySnapshot{}, err
	}
	return FromDomainSnapshot(snap), nil
}

func (r *SnapshotRepository) ByVersion(ctx context.Context, version uint64) (accessmodel.PolicySnapshot, error) {
	snap, err := r.backend.Policy(ctx, version)
	if err != nil {
		return accessmodel.PolicySnapshot{}, err
	}
	return FromDomainSnapshot(snap), nil
}

func (r *SnapshotRepository) Prune(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error) {
	if pruner, ok := r.backend.(policyPruner); ok {
		return pruner.PrunePolicies(ctx, keepRecent, keepVersion)
	}
	return 0, nil
}

// FromDomainSnapshot converts a legacy domain.Snapshot into access/model.PolicySnapshot.
func FromDomainSnapshot(snap domain.Snapshot) accessmodel.PolicySnapshot {
	out := accessmodel.PolicySnapshot{
		Version:       snap.Version,
		NAT:           snap.NAT,
		FlowAuditMode: snap.FlowAuditMode,
	}
	if snap.DNSProxy != nil {
		out.DNSProxy = &accessmodel.DNSProxyPolicy{
			Enabled:              snap.DNSProxy.Enabled,
			ListenPort:           snap.DNSProxy.ListenPort,
			Upstreams:            append([]string(nil), snap.DNSProxy.Upstreams...),
			PrivateDomains:       append([]string(nil), snap.DNSProxy.PrivateDomains...),
			EnforceAuthorization: snap.DNSProxy.EnforceAuthorization,
			TunnelGateways:       append([]netip.Addr(nil), snap.DNSProxy.TunnelGateways...),
		}
	}
	if snap.WireGuard != nil {
		var mp *valueobject.UDPPortRange
		if snap.WireGuard.Config.MappingPorts != nil {
			r := valueobject.UDPPortRange{
				Start: snap.WireGuard.Config.MappingPorts.Start,
				End:   snap.WireGuard.Config.MappingPorts.End,
			}
			mp = &r
		}
		peers := make([]accessmodel.WireGuardPeer, len(snap.WireGuard.Peers))
		for i, p := range snap.WireGuard.Peers {
			var mappings []valueobject.PrefixMapping
			if len(p.Mappings) > 0 {
				mappings = make([]valueobject.PrefixMapping, len(p.Mappings))
				for j, m := range p.Mappings {
					mappings[j] = valueobject.PrefixMapping{Real: m.Real, Access: m.Access}
				}
			}
			peers[i] = accessmodel.WireGuardPeer{
				Mappings:     mappings,
				MappingPort:  p.MappingPort,
				SiteID:       p.SiteID,
				AccessMode:   accessmodel.SiteAccessMode(p.AccessMode),
				Destinations: p.Destinations,
				DeviceID:     p.DeviceID,
				PublicKey:    p.PublicKey,
				TunnelIP:     p.TunnelIP,
				TunnelIPv6:   p.TunnelIPv6,
				SitePrefixes: p.SitePrefixes,
			}
		}
		out.WireGuard = &accessmodel.WireGuardPolicy{
			Config: accessmodel.WireGuardSettings{
				MappingPorts:    mp,
				Enabled:         snap.WireGuard.Config.Enabled,
				Port:            snap.WireGuard.Config.Port,
				PublicHost:      snap.WireGuard.Config.PublicHost,
				TunnelNetwork:   snap.WireGuard.Config.TunnelNetwork,
				TunnelNetworkV6: snap.WireGuard.Config.TunnelNetworkV6,
				MTU:             snap.WireGuard.Config.MTU,
				SplitDNS:        snap.WireGuard.Config.SplitDNS,
				SplitDNSDomains: snap.WireGuard.Config.SplitDNSDomains,
				EnablePSK:       snap.WireGuard.Config.EnablePSK,
				PSKGeneration:   snap.WireGuard.Config.PSKGeneration,
				WSTunnelEnabled: snap.WireGuard.Config.WSTunnelEnabled,
				WSTunnelPort:    snap.WireGuard.Config.WSTunnelPort,
				WSTunnelPath:    snap.WireGuard.Config.WSTunnelPath,
			},
			Peers: peers,
		}
	}
	if snap.IPsec != nil {
		out.IPsec = &accessmodel.IPsecPolicy{
			Config: accessmodel.IPsecSettings{
				Enabled:         snap.IPsec.Config.Enabled,
				PublicHost:      snap.IPsec.Config.PublicHost,
				ServerID:        snap.IPsec.Config.ServerID,
				IKEPort:         snap.IPsec.Config.IKEPort,
				NATTPort:        snap.IPsec.Config.NATTPort,
				TunnelNetwork:   snap.IPsec.Config.TunnelNetwork,
				TunnelNetworkV6: snap.IPsec.Config.TunnelNetworkV6,
				InterfaceName:   snap.IPsec.Config.InterfaceName,
				XFRMInterfaceID: snap.IPsec.Config.XFRMInterfaceID,
				MTU:             snap.IPsec.Config.MTU,
				DNS:             append([]netip.Addr(nil), snap.IPsec.Config.DNS...),
				DNSDomains:      append([]string(nil), snap.IPsec.Config.DNSDomains...),
			},
		}
	}
	if len(snap.Sites) > 0 {
		out.Sites = make([]accessmodel.SitePolicy, len(snap.Sites))
		for i, s := range snap.Sites {
			var mappings []valueobject.PrefixMapping
			if len(s.Mappings) > 0 {
				mappings = make([]valueobject.PrefixMapping, len(s.Mappings))
				for j, m := range s.Mappings {
					mappings[j] = valueobject.PrefixMapping{Real: m.Real, Access: m.Access}
				}
			}
			out.Sites[i] = accessmodel.SitePolicy{
				Mappings:    mappings,
				MappingPort: s.MappingPort,
				Protocol:    valueobject.VPNProtocol(s.Protocol),
				AccessMode:  accessmodel.SiteAccessMode(s.AccessMode),
				ID:          s.ID,
				DeviceID:    s.DeviceID,
				TunnelIP:    s.TunnelIP,
				Prefixes:    s.Prefixes,
			}
		}
	}
	if len(snap.SiteRoutes) > 0 {
		out.SiteRoutes = make([]accessmodel.SiteRoutePolicy, len(snap.SiteRoutes))
		for i, sr := range snap.SiteRoutes {
			var ports []valueobject.PortRule
			if len(sr.Ports) > 0 {
				ports = make([]valueobject.PortRule, len(sr.Ports))
				for j, pr := range sr.Ports {
					ports[j] = valueobject.PortRule{Protocol: pr.Protocol, From: pr.From, To: pr.To}
				}
			}
			out.SiteRoutes[i] = accessmodel.SiteRoutePolicy{
				ID:            sr.ID,
				SourceSiteID:  sr.SourceSiteID,
				DestSiteID:    sr.DestSiteID,
				Ports:         ports,
				Bidirectional: sr.Bidirectional,
			}
		}
	}
	if len(snap.ZTNATargets) > 0 {
		out.ZTNATargets = make([]accessmodel.ZTNATargetPolicy, len(snap.ZTNATargets))
		for i, z := range snap.ZTNATargets {
			out.ZTNATargets[i] = accessmodel.ZTNATargetPolicy{Prefix: z.Prefix, Port: z.Port}
		}
	}
	if snap.EdgeMux != nil && snap.EdgeMux.Enabled {
		routes := make([]accessmodel.EdgeMuxRoutePolicy, len(snap.EdgeMux.Routes))
		for i, rt := range snap.EdgeMux.Routes {
			routes[i] = accessmodel.EdgeMuxRoutePolicy{
				ID:             rt.ID,
				Name:           rt.Name,
				SNIHost:        rt.SNIHost,
				TargetKind:     rt.TargetKind,
				TargetAddr:     rt.TargetAddr,
				ConnectorID:    rt.ConnectorID,
				AllowedCIDRs:   append([]string(nil), rt.AllowedCIDRs...),
				MaxConnections: rt.MaxConnections,
				Enabled:        rt.Enabled,
			}
		}
		out.EdgeMux = &accessmodel.EdgeMuxPolicy{
			Enabled:             snap.EdgeMux.Enabled,
			DeployMode:          snap.EdgeMux.DeployMode,
			HandshakeTimeoutSec: snap.EdgeMux.HandshakeTimeoutSec,
			MaxHelloBytes:       snap.EdgeMux.MaxHelloBytes,
			LocalWSTunnelAddr:   snap.EdgeMux.LocalWSTunnelAddr,
			LocalOpenVPNAddr:    snap.EdgeMux.LocalOpenVPNAddr,
			Routes:              routes,
		}
	}
	if snap.MeshBackbone != nil && snap.MeshBackbone.Enabled {
		peers := make([]accessmodel.MeshPeerPolicy, len(snap.MeshBackbone.Peers))
		for i, p := range snap.MeshBackbone.Peers {
			peers[i] = accessmodel.MeshPeerPolicy{
				GatewayID: p.GatewayID, PublicKey: p.PublicKey, Endpoint: p.Endpoint, ProbeAddr: p.ProbeAddr,
				MeshIP: p.MeshIP, MeshIPv6: p.MeshIPv6, AllowedIPs: append([]netip.Prefix(nil), p.AllowedIPs...),
			}
		}
		xroutes := make([]accessmodel.CrossGatewayRoutePolicy, len(snap.MeshBackbone.CrossGatewayRoutes))
		for i, xr := range snap.MeshBackbone.CrossGatewayRoutes {
			xroutes[i] = accessmodel.CrossGatewayRoutePolicy{Destination: xr.Destination, ViaMeshIP: xr.ViaMeshIP}
		}
		out.MeshBackbone = &accessmodel.MeshBackbonePolicy{
			Enabled: true, ListenPort: snap.MeshBackbone.ListenPort, MTU: snap.MeshBackbone.MTU,
			CIDRV4: snap.MeshBackbone.CIDRV4, CIDRV6: snap.MeshBackbone.CIDRV6,
			LocalIP: snap.MeshBackbone.LocalIP, LocalIPv6: snap.MeshBackbone.LocalIPv6,
			Peers: peers, CrossGatewayRoutes: xroutes,
		}
	}
	if snap.PBR != nil && snap.PBR.Enabled {
		exits := make([]accessmodel.PBRExitTarget, len(snap.PBR.Exits))
		for i, e := range snap.PBR.Exits {
			exits[i] = accessmodel.PBRExitTarget{
				ID: e.ID, SetKey: e.SetKey, FWMark: e.FWMark, RouteTableID: e.RouteTableID,
				ViaMeshIP: e.ViaMeshIP, ProbeTarget: e.ProbeTarget,
				SrcV4:         append([]netip.Addr(nil), e.SrcV4...),
				SrcV6:         append([]netip.Addr(nil), e.SrcV6...),
				StaticCIDRsV4: append([]netip.Prefix(nil), e.StaticCIDRsV4...),
				StaticCIDRsV6: append([]netip.Prefix(nil), e.StaticCIDRsV6...),
				DomainSuffix:  append([]string(nil), e.DomainSuffix...),
				Direct:        e.Direct,
				Block:         e.Block,
			}
		}
		out.PBR = &accessmodel.PBRPolicy{Enabled: true, Exits: exits}
	}
	if len(snap.Devices) > 0 {
		out.Devices = make([]accessmodel.DevicePolicy, len(snap.Devices))
		for i, d := range snap.Devices {
			var portRules []valueobject.PortDestination
			if len(d.PortRules) > 0 {
				portRules = make([]valueobject.PortDestination, len(d.PortRules))
				for j, pr := range d.PortRules {
					portRules[j] = valueobject.PortDestination{
						Prefix:   pr.Prefix,
						Protocol: pr.Protocol,
						From:     pr.From,
						To:       pr.To,
					}
				}
			}
			out.Devices[i] = accessmodel.DevicePolicy{
				Protocol:         valueobject.VPNProtocol(d.Protocol),
				TunnelIP:         d.TunnelIP,
				TunnelIPv6:       d.TunnelIPv6,
				Destinations:     d.Destinations,
				PortRules:        portRules,
				ICMPDestinations: d.ICMPDestinations,
				AllowedDomains:   append([]string(nil), d.AllowedDomains...),
				AllowExitNode:    d.AllowExitNode,
				AllowExitNodeV6:  d.AllowExitNodeV6,
				DownlinkKbps:     d.DownlinkKbps,
				UplinkKbps:       d.UplinkKbps,
			}
		}
	}
	return out
}

// ToDomainSnapshot converts access/model.PolicySnapshot back to legacy domain.Snapshot.
func ToDomainSnapshot(snap accessmodel.PolicySnapshot) domain.Snapshot {
	out := domain.Snapshot{
		Version:       snap.Version,
		NAT:           snap.NAT,
		FlowAuditMode: snap.FlowAuditMode,
	}
	if snap.DNSProxy != nil {
		out.DNSProxy = &domain.DNSProxyPolicy{
			Enabled:              snap.DNSProxy.Enabled,
			ListenPort:           snap.DNSProxy.ListenPort,
			Upstreams:            append([]string(nil), snap.DNSProxy.Upstreams...),
			PrivateDomains:       append([]string(nil), snap.DNSProxy.PrivateDomains...),
			EnforceAuthorization: snap.DNSProxy.EnforceAuthorization,
			TunnelGateways:       append([]netip.Addr(nil), snap.DNSProxy.TunnelGateways...),
		}
	}
	if snap.WireGuard != nil {
		var mp *domain.UDPPortRange
		if snap.WireGuard.Config.MappingPorts != nil {
			r := domain.UDPPortRange{
				Start: snap.WireGuard.Config.MappingPorts.Start,
				End:   snap.WireGuard.Config.MappingPorts.End,
			}
			mp = &r
		}
		peers := make([]domain.WireGuardPeer, len(snap.WireGuard.Peers))
		for i, p := range snap.WireGuard.Peers {
			var mappings []domain.PrefixMapping
			if len(p.Mappings) > 0 {
				mappings = make([]domain.PrefixMapping, len(p.Mappings))
				for j, m := range p.Mappings {
					mappings[j] = domain.PrefixMapping{Real: m.Real, Access: m.Access}
				}
			}
			peers[i] = domain.WireGuardPeer{
				Mappings:     mappings,
				MappingPort:  p.MappingPort,
				SiteID:       p.SiteID,
				AccessMode:   domain.SiteAccessMode(p.AccessMode),
				Destinations: p.Destinations,
				DeviceID:     p.DeviceID,
				PublicKey:    p.PublicKey,
				TunnelIP:     p.TunnelIP,
				TunnelIPv6:   p.TunnelIPv6,
				SitePrefixes: p.SitePrefixes,
			}
		}
		out.WireGuard = &domain.WireGuardPolicy{
			Config: domain.WireGuardConfig{
				MappingPorts:    mp,
				Enabled:         snap.WireGuard.Config.Enabled,
				Port:            snap.WireGuard.Config.Port,
				PublicHost:      snap.WireGuard.Config.PublicHost,
				TunnelNetwork:   snap.WireGuard.Config.TunnelNetwork,
				TunnelNetworkV6: snap.WireGuard.Config.TunnelNetworkV6,
				MTU:             snap.WireGuard.Config.MTU,
				SplitDNS:        snap.WireGuard.Config.SplitDNS,
				SplitDNSDomains: snap.WireGuard.Config.SplitDNSDomains,
				EnablePSK:       snap.WireGuard.Config.EnablePSK,
				PSKGeneration:   snap.WireGuard.Config.PSKGeneration,
				WSTunnelEnabled: snap.WireGuard.Config.WSTunnelEnabled,
				WSTunnelPort:    snap.WireGuard.Config.WSTunnelPort,
				WSTunnelPath:    snap.WireGuard.Config.WSTunnelPath,
			},
			Peers: peers,
		}
	}
	if snap.IPsec != nil {
		out.IPsec = &domain.IPsecPolicy{
			Config: domain.IPsecConfig{
				Enabled:         snap.IPsec.Config.Enabled,
				PublicHost:      snap.IPsec.Config.PublicHost,
				ServerID:        snap.IPsec.Config.ServerID,
				IKEPort:         snap.IPsec.Config.IKEPort,
				NATTPort:        snap.IPsec.Config.NATTPort,
				TunnelNetwork:   snap.IPsec.Config.TunnelNetwork,
				TunnelNetworkV6: snap.IPsec.Config.TunnelNetworkV6,
				InterfaceName:   snap.IPsec.Config.InterfaceName,
				XFRMInterfaceID: snap.IPsec.Config.XFRMInterfaceID,
				MTU:             snap.IPsec.Config.MTU,
				DNS:             append([]netip.Addr(nil), snap.IPsec.Config.DNS...),
				DNSDomains:      append([]string(nil), snap.IPsec.Config.DNSDomains...),
			},
		}
	}
	if len(snap.Sites) > 0 {
		out.Sites = make([]domain.SitePolicy, len(snap.Sites))
		for i, s := range snap.Sites {
			var mappings []domain.PrefixMapping
			if len(s.Mappings) > 0 {
				mappings = make([]domain.PrefixMapping, len(s.Mappings))
				for j, m := range s.Mappings {
					mappings[j] = domain.PrefixMapping{Real: m.Real, Access: m.Access}
				}
			}
			out.Sites[i] = domain.SitePolicy{
				Mappings:    mappings,
				MappingPort: s.MappingPort,
				Protocol:    domain.VPNProtocol(s.Protocol),
				AccessMode:  domain.SiteAccessMode(s.AccessMode),
				ID:          s.ID,
				DeviceID:    s.DeviceID,
				TunnelIP:    s.TunnelIP,
				Prefixes:    s.Prefixes,
			}
		}
	}
	if len(snap.SiteRoutes) > 0 {
		out.SiteRoutes = make([]domain.SiteRoutePolicy, len(snap.SiteRoutes))
		for i, sr := range snap.SiteRoutes {
			var ports []domain.PortRule
			if len(sr.Ports) > 0 {
				ports = make([]domain.PortRule, len(sr.Ports))
				for j, pr := range sr.Ports {
					ports[j] = domain.PortRule{Protocol: pr.Protocol, From: pr.From, To: pr.To}
				}
			}
			out.SiteRoutes[i] = domain.SiteRoutePolicy{
				ID:            sr.ID,
				SourceSiteID:  sr.SourceSiteID,
				DestSiteID:    sr.DestSiteID,
				Ports:         ports,
				Bidirectional: sr.Bidirectional,
			}
		}
	}
	if len(snap.ZTNATargets) > 0 {
		out.ZTNATargets = make([]domain.ZTNATargetPolicy, len(snap.ZTNATargets))
		for i, z := range snap.ZTNATargets {
			out.ZTNATargets[i] = domain.ZTNATargetPolicy{Prefix: z.Prefix, Port: z.Port}
		}
	}
	if snap.EdgeMux != nil && snap.EdgeMux.Enabled {
		routes := make([]domain.TLSPassthroughRoute, len(snap.EdgeMux.Routes))
		for i, rt := range snap.EdgeMux.Routes {
			routes[i] = domain.TLSPassthroughRoute{
				ID:             rt.ID,
				Name:           rt.Name,
				SNIHost:        rt.SNIHost,
				TargetKind:     rt.TargetKind,
				TargetAddr:     rt.TargetAddr,
				ConnectorID:    rt.ConnectorID,
				AllowedCIDRs:   append([]string(nil), rt.AllowedCIDRs...),
				MaxConnections: rt.MaxConnections,
				Enabled:        rt.Enabled,
			}
		}
		out.EdgeMux = &domain.EdgeMuxPolicy{
			Enabled:             snap.EdgeMux.Enabled,
			DeployMode:          snap.EdgeMux.DeployMode,
			HandshakeTimeoutSec: snap.EdgeMux.HandshakeTimeoutSec,
			MaxHelloBytes:       snap.EdgeMux.MaxHelloBytes,
			LocalWSTunnelAddr:   snap.EdgeMux.LocalWSTunnelAddr,
			LocalOpenVPNAddr:    snap.EdgeMux.LocalOpenVPNAddr,
			Routes:              routes,
		}
	}
	if snap.MeshBackbone != nil && snap.MeshBackbone.Enabled {
		peers := make([]domain.MeshPeerPolicy, len(snap.MeshBackbone.Peers))
		for i, p := range snap.MeshBackbone.Peers {
			peers[i] = domain.MeshPeerPolicy{
				GatewayID: p.GatewayID, PublicKey: p.PublicKey, Endpoint: p.Endpoint, ProbeAddr: p.ProbeAddr,
				MeshIP: p.MeshIP, MeshIPv6: p.MeshIPv6, AllowedIPs: append([]netip.Prefix(nil), p.AllowedIPs...),
			}
		}
		xroutes := make([]domain.CrossGatewayRoutePolicy, len(snap.MeshBackbone.CrossGatewayRoutes))
		for i, xr := range snap.MeshBackbone.CrossGatewayRoutes {
			xroutes[i] = domain.CrossGatewayRoutePolicy{Destination: xr.Destination, ViaMeshIP: xr.ViaMeshIP}
		}
		out.MeshBackbone = &domain.MeshBackbonePolicy{
			Enabled: true, ListenPort: snap.MeshBackbone.ListenPort, MTU: snap.MeshBackbone.MTU,
			CIDRV4: snap.MeshBackbone.CIDRV4, CIDRV6: snap.MeshBackbone.CIDRV6,
			LocalIP: snap.MeshBackbone.LocalIP, LocalIPv6: snap.MeshBackbone.LocalIPv6,
			Peers: peers, CrossGatewayRoutes: xroutes,
		}
	}
	if snap.PBR != nil && snap.PBR.Enabled {
		exits := make([]domain.PBRExitTarget, len(snap.PBR.Exits))
		for i, e := range snap.PBR.Exits {
			exits[i] = domain.PBRExitTarget{
				ID: e.ID, SetKey: e.SetKey, FWMark: e.FWMark, RouteTableID: e.RouteTableID,
				ViaMeshIP: e.ViaMeshIP, ProbeTarget: e.ProbeTarget,
				SrcV4:         append([]netip.Addr(nil), e.SrcV4...),
				SrcV6:         append([]netip.Addr(nil), e.SrcV6...),
				StaticCIDRsV4: append([]netip.Prefix(nil), e.StaticCIDRsV4...),
				StaticCIDRsV6: append([]netip.Prefix(nil), e.StaticCIDRsV6...),
				DomainSuffix:  append([]string(nil), e.DomainSuffix...),
				Direct:        e.Direct,
				Block:         e.Block,
			}
		}
		out.PBR = &domain.PBRPolicy{Enabled: true, Exits: exits}
	}
	if len(snap.Devices) > 0 {
		out.Devices = make([]domain.DevicePolicy, len(snap.Devices))
		for i, d := range snap.Devices {
			var portRules []domain.PortDestination
			if len(d.PortRules) > 0 {
				portRules = make([]domain.PortDestination, len(d.PortRules))
				for j, pr := range d.PortRules {
					portRules[j] = domain.PortDestination{
						Prefix:   pr.Prefix,
						Protocol: pr.Protocol,
						From:     pr.From,
						To:       pr.To,
					}
				}
			}
			out.Devices[i] = domain.DevicePolicy{
				Protocol:         domain.VPNProtocol(d.Protocol),
				TunnelIP:         d.TunnelIP,
				TunnelIPv6:       d.TunnelIPv6,
				Destinations:     d.Destinations,
				PortRules:        portRules,
				ICMPDestinations: d.ICMPDestinations,
				AllowedDomains:   append([]string(nil), d.AllowedDomains...),
				AllowExitNode:    d.AllowExitNode,
				AllowExitNodeV6:  d.AllowExitNodeV6,
				DownlinkKbps:     d.DownlinkKbps,
				UplinkKbps:       d.UplinkKbps,
			}
		}
	}
	return out
}
