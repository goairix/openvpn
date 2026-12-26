// Package policy is a compatibility bridge forwarding policy compilation to internal/domain/access/service
// until Phase 3 Stage 5 removes legacy top-level packages.
package policy

import (
	"net/netip"
	"slices"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type SubjectKind = domain.SubjectKind
type Grant = domain.Grant

const (
	UserSubject       = domain.UserSubject
	DepartmentSubject = domain.DepartmentSubject
	GroupSubject      = domain.GroupSubject
)

// User is the policy-relevant state of a VPN account.
type User struct {
	ID          string
	Enabled     bool
	Departments []string
	Groups      []string
}

type Device = domain.Device

// State is a consistent view of all inputs used to calculate an authorization snapshot.
type State struct {
	Now                    time.Time
	OpenVPNTunnelNetwork   netip.Prefix
	OpenVPNTunnelNetworkV6 netip.Prefix
	WireGuard              *domain.WireGuardConfig
	QoS                    *domain.QoSPolicy
	ExitNode               *domain.ExitNodeConfig
	SiteRoutes             []domain.SiteRoute
	ActiveHASites          map[string]string
	Sites                  map[string]domain.Site
	ResourceSites          map[string]string
	Users                  []User
	Devices                []Device
	DepartmentParents      map[string]string
	Resources              map[string]domain.ResourceAddresses
	ResourceDomains        map[string][]string
	ResourcePorts          map[string][]domain.PortRule
	ResourceGroups         map[string]domain.ResourceGroup
	ResourceMetadata       map[string]domain.ResourceMeta
	ResolvedDomains        map[string][]netip.Prefix
	Grants                 []Grant
	DeviceEndpoints        map[string]netip.Addr
	CountryLookup          func(netip.Addr) string
	GlobalRequireStepUp    bool
	ActiveStepUp           map[string]time.Time
}

// Resource carries the identity and display name of an authorized network resource.
type Resource struct {
	RealAddresses domain.ResourceAddresses `json:",omitempty"`
	NodeName      string                   `json:",omitempty"`
	AccessMode    domain.SiteAccessMode    `json:",omitempty"`
	ID            string
	Name          string
	Addresses     domain.ResourceAddresses
	Ports         []domain.PortRule `json:",omitempty"`
}

// NormalizeResource parses an IPv4 address or CIDR into a canonical prefix.
func NormalizeResource(value string) (netip.Prefix, error) {
	return accesssvc.NormalizeResource(value)
}

// NormalizeResources validates every entry before returning a deduplicated list.
func NormalizeResources(values []string) (domain.ResourceAddresses, error) {
	addrs, err := accesssvc.NormalizeResources(values)
	if err != nil {
		return nil, err
	}
	return domain.ResourceAddresses(addrs), nil
}

// ParsePortRules parses L4 rule strings into validated, sorted PortRule values.
func ParsePortRules(values []string) ([]domain.PortRule, error) {
	rules, err := accesssvc.ParsePortRules(values)
	if err != nil {
		return nil, err
	}
	return fromVOPortRules(rules), nil
}

// BuildSnapshot delegates to domain/access/service.BuildSnapshot and converts to gateway.Snapshot.
func BuildSnapshot(version uint64, state State) (gateway.Snapshot, error) {
	snap, err := accesssvc.BuildSnapshot(version, toCompileInput(state))
	if err != nil {
		return gateway.Snapshot{}, err
	}
	return toLegacySnapshot(snap), nil
}

// UserResources returns authorized resources at the current UTC time.
func UserResources(state domain.State, user domain.User) ([]Resource, error) {
	return UserResourcesAt(state, user, time.Now().UTC())
}

// UserResourcesAt returns authorized resources evaluated at now.
func UserResourcesAt(state domain.State, user domain.User, now time.Time) ([]Resource, error) {
	simCtx := stateToSimulationContext(state)
	membership := state.Memberships[user.ID]
	rows, err := accesssvc.UserResourcesAt(simCtx, accessmodel.SimulationUser{
		ID:             user.ID,
		Username:       user.Username,
		DisplayName:    user.DisplayName,
		Enabled:        user.Enabled,
		SourceDisabled: user.SourceDisabled,
		NeedsReview:    user.NeedsReview,
		Deleted:        user.Deleted,
		Departments:    membership.Departments,
		Groups:         membership.Groups,
	}, now)
	if err != nil {
		return nil, err
	}
	out := make([]Resource, len(rows))
	for i, r := range rows {
		out[i] = Resource{
			RealAddresses: domain.ResourceAddresses(r.RealAddresses),
			NodeName:      r.NodeName,
			AccessMode:    domain.SiteAccessMode(r.AccessMode),
			ID:            r.ID,
			Name:          r.Name,
			Addresses:     domain.ResourceAddresses(r.Addresses),
			Ports:         fromVOPortRules(r.Ports),
		}
	}
	return out, nil
}

// UserDestinations returns the compacted address union for an account.
func UserDestinations(state domain.State, user domain.User) ([]netip.Prefix, error) {
	simCtx := stateToSimulationContext(state)
	membership := state.Memberships[user.ID]
	return accesssvc.UserDestinations(simCtx, accessmodel.SimulationUser{
		ID:             user.ID,
		Username:       user.Username,
		DisplayName:    user.DisplayName,
		Enabled:        user.Enabled,
		SourceDisabled: user.SourceDisabled,
		NeedsReview:    user.NeedsReview,
		Deleted:        user.Deleted,
		Departments:    membership.Departments,
		Groups:         membership.Groups,
	}, time.Now().UTC())
}

// UserReadyDestinations returns the compacted address union excluding unready sites.
func UserReadyDestinations(state domain.State, user domain.User) ([]netip.Prefix, error) {
	simCtx := stateToSimulationContext(state)
	membership := state.Memberships[user.ID]
	return accesssvc.UserReadyDestinations(simCtx, accessmodel.SimulationUser{
		ID:             user.ID,
		Username:       user.Username,
		DisplayName:    user.DisplayName,
		Enabled:        user.Enabled,
		SourceDisabled: user.SourceDisabled,
		NeedsReview:    user.NeedsReview,
		Deleted:        user.Deleted,
		Departments:    membership.Departments,
		Groups:         membership.Groups,
	}, time.Now().UTC())
}

// UserCanAccessDNS reports whether user is authorized to reach every DNS IP in dnsIPs.
func UserCanAccessDNS(state domain.State, user domain.User, dnsIPs []netip.Addr, now time.Time) bool {
	simCtx := stateToSimulationContext(state)
	membership := state.Memberships[user.ID]
	return accesssvc.UserCanAccessDNS(simCtx, accessmodel.SimulationUser{
		ID:             user.ID,
		Username:       user.Username,
		DisplayName:    user.DisplayName,
		Enabled:        user.Enabled,
		SourceDisabled: user.SourceDisabled,
		NeedsReview:    user.NeedsReview,
		Deleted:        user.Deleted,
		Departments:    membership.Departments,
		Groups:         membership.Groups,
	}, dnsIPs, now)
}

func toCompileInput(state State) accessmodel.CompileInput {
	var wg *accessmodel.WireGuardSettings
	if state.WireGuard != nil {
		w := toWireGuardSettings(*state.WireGuard)
		wg = &w
	}
	sites := make(map[string]accessmodel.SiteView, len(state.Sites))
	for id, s := range state.Sites {
		sites[id] = toSiteView(s)
	}
	users := make([]accessmodel.PolicyUser, len(state.Users))
	for i, u := range state.Users {
		users[i] = accessmodel.PolicyUser{
			ID:          u.ID,
			Enabled:     u.Enabled,
			Departments: u.Departments,
			Groups:      u.Groups,
		}
	}
	devices := make([]accessmodel.PolicyDevice, len(state.Devices))
	for i, d := range state.Devices {
		devices[i] = toPolicyDevice(d)
	}
	resources := make(map[string]valueobject.ResourceAddresses, len(state.Resources))
	for id, addrs := range state.Resources {
		resources[id] = valueobject.ResourceAddresses(addrs)
	}
	ports := make(map[string][]valueobject.PortRule, len(state.ResourcePorts))
	for id, rules := range state.ResourcePorts {
		ports[id] = toVOPortRules(rules)
	}
	groups := toModelResourceGroups(state.ResourceGroups)
	metadata := toModelResourceMetadata(state.ResourceMetadata)
	grants := make([]accessmodel.Grant, len(state.Grants))
	for i, g := range state.Grants {
		grants[i] = accessmodel.Grant{
			Kind:       accessmodel.SubjectKind(g.Kind),
			SubjectID:  g.SubjectID,
			TargetKind: accessmodel.TargetKind(g.TargetKind),
			ResourceID: g.ResourceID,
			ExpiresAt:  g.ExpiresAt,
			TemplateID: g.TemplateID,
			Condition:  toModelCondition(g.Condition),
		}
	}
	var qosCfg *accessmodel.QoSSettings
	if state.QoS != nil {
		q := &accessmodel.QoSSettings{Enabled: state.QoS.Enabled}
		if state.QoS.DefaultLimit != nil {
			q.DefaultLimit = &accessmodel.BandwidthLimit{
				DownlinkKbps: state.QoS.DefaultLimit.DownlinkKbps,
				UplinkKbps:   state.QoS.DefaultLimit.UplinkKbps,
			}
		}
		if len(state.QoS.UserOverrides) > 0 {
			q.UserOverrides = make(map[string]accessmodel.BandwidthLimit, len(state.QoS.UserOverrides))
			for uid, lim := range state.QoS.UserOverrides {
				q.UserOverrides[uid] = accessmodel.BandwidthLimit{
					DownlinkKbps: lim.DownlinkKbps,
					UplinkKbps:   lim.UplinkKbps,
				}
			}
		}
		qosCfg = q
	}
	var exitCfg *accessmodel.ExitNodePolicy
	if state.ExitNode != nil {
		exitCfg = &accessmodel.ExitNodePolicy{
			Enabled:            state.ExitNode.Enabled,
			AllowedUsers:       slices.Clone(state.ExitNode.AllowedUsers),
			AllowedDepartments: slices.Clone(state.ExitNode.AllowedDepartments),
			AllowedGroups:      slices.Clone(state.ExitNode.AllowedGroups),
			EnableIPv6:         state.ExitNode.EnableIPv6,
		}
	}
	var siteRoutes []accessmodel.SiteRouteInput
	if len(state.SiteRoutes) > 0 {
		siteRoutes = make([]accessmodel.SiteRouteInput, len(state.SiteRoutes))
		for i, sr := range state.SiteRoutes {
			siteRoutes[i] = accessmodel.SiteRouteInput{
				ID:            sr.ID,
				SourceSiteID:  sr.SourceSiteID,
				DestSiteID:    sr.DestSiteID,
				Ports:         toVOPortRules(sr.Ports),
				Bidirectional: sr.Bidirectional,
				Enabled:       sr.Enabled,
			}
		}
	}
	return accessmodel.CompileInput{
		Now:                    state.Now,
		OpenVPNTunnelNetwork:   state.OpenVPNTunnelNetwork,
		OpenVPNTunnelNetworkV6: state.OpenVPNTunnelNetworkV6,
		WireGuard:              wg,
		QoS:                    qosCfg,
		ExitNode:               exitCfg,
		SiteRoutes:             siteRoutes,
		ActiveHASites:          state.ActiveHASites,
		Sites:                  sites,
		ResourceSites:          state.ResourceSites,
		Users:                  users,
		Devices:                devices,
		DepartmentParents:      state.DepartmentParents,
		Resources:              resources,
		ResourceDomains:        state.ResourceDomains,
		ResourcePorts:          ports,
		ResourceGroups:         groups,
		ResourceMetadata:       metadata,
		ResolvedDomains:        state.ResolvedDomains,
		Grants:                 grants,
		DeviceEndpoints:        state.DeviceEndpoints,
		CountryLookup:          state.CountryLookup,
		GlobalRequireStepUp:    state.GlobalRequireStepUp,
		ActiveStepUp:           state.ActiveStepUp,
	}
}

func stateToSimulationContext(state domain.State) accessmodel.SimulationContext {
	var wg *accessmodel.WireGuardSettings
	if state.WireGuard != nil {
		w := toWireGuardSettings(*state.WireGuard)
		wg = &w
	}
	sites := make(map[string]accessmodel.SiteView, len(state.Sites))
	for id, s := range state.Sites {
		sites[id] = toSiteView(s)
	}
	users := make([]accessmodel.SimulationUser, len(state.Users))
	for i, u := range state.Users {
		m := state.Memberships[u.ID]
		users[i] = accessmodel.SimulationUser{
			ID:             u.ID,
			Username:       u.Username,
			DisplayName:    u.DisplayName,
			Enabled:        u.Enabled,
			SourceDisabled: u.SourceDisabled,
			NeedsReview:    u.NeedsReview,
			Deleted:        u.Deleted,
			Departments:    m.Departments,
			Groups:         m.Groups,
		}
	}
	devices := make([]accessmodel.PolicyDevice, len(state.Devices))
	for i, d := range state.Devices {
		devices[i] = toPolicyDevice(d)
	}
	resources := make(map[string]valueobject.ResourceAddresses, len(state.Resources))
	for id, addrs := range state.Resources {
		resources[id] = valueobject.ResourceAddresses(addrs)
	}
	ports := make(map[string][]valueobject.PortRule, len(state.ResourcePorts))
	for id, rules := range state.ResourcePorts {
		ports[id] = toVOPortRules(rules)
	}
	groups := toModelResourceGroups(state.ResourceGroups)
	metadata := toModelResourceMetadata(state.ResourceMetadata)
	grants := make([]accessmodel.Grant, len(state.Grants))
	for i, g := range state.Grants {
		grants[i] = accessmodel.Grant{
			Kind:       accessmodel.SubjectKind(g.Kind),
			SubjectID:  g.SubjectID,
			TargetKind: accessmodel.TargetKind(g.TargetKind),
			ResourceID: g.ResourceID,
			ExpiresAt:  g.ExpiresAt,
			TemplateID: g.TemplateID,
			Condition:  toModelCondition(g.Condition),
		}
	}
	var ovpnNet, ovpnNetV6 netip.Prefix
	if state.Instance != nil {
		ovpnNet = state.Instance.TunnelNetwork
		ovpnNetV6 = state.Instance.TunnelNetworkV6
	}
	return accessmodel.SimulationContext{
		OpenVPNTunnelNetwork:   ovpnNet,
		OpenVPNTunnelNetworkV6: ovpnNetV6,
		OpenVPNConfigured:      state.Instance != nil,
		WireGuard:              wg,
		Sites:                  sites,
		ResourceSites:          state.ResourceSites,
		Users:                  users,
		Devices:                devices,
		DepartmentParents:      state.DepartmentParents,
		DepartmentNames:        state.DepartmentNames,
		Groups:                 state.Groups,
		Resources:              resources,
		ResourceDomains:        state.ResourceDomains,
		ResourceNames:          state.ResourceNames,
		ResourcePorts:          ports,
		ResourceGroups:         groups,
		ResourceMetadata:       metadata,
		Grants:                 grants,
	}
}

func toModelCondition(c *domain.AccessCondition) *accessmodel.AccessCondition {
	if c == nil {
		return nil
	}
	out := &accessmodel.AccessCondition{
		AllowedSourceCIDRs: c.AllowedSourceCIDRs,
		DeniedSourceCIDRs:  c.DeniedSourceCIDRs,
		AllowedCountries:   c.AllowedCountries,
		DeniedCountries:    c.DeniedCountries,
	}
	if len(c.TimeWindows) > 0 {
		out.TimeWindows = make([]accessmodel.TimeWindow, len(c.TimeWindows))
		for i, w := range c.TimeWindows {
			out.TimeWindows[i] = accessmodel.TimeWindow{
				Timezone:    w.Timezone,
				Weekdays:    w.Weekdays,
				StartMinute: w.StartMinute,
				EndMinute:   w.EndMinute,
			}
		}
	}
	return out
}

func toModelResourceGroups(src map[string]domain.ResourceGroup) map[string]accessmodel.ResourceGroup {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]accessmodel.ResourceGroup, len(src))
	for id, g := range src {
		out[id] = accessmodel.ResourceGroup{
			ID:               g.ID,
			Name:             g.Name,
			Description:      g.Description,
			ResourceIDs:      g.ResourceIDs,
			Tags:             g.Tags,
			OwnerIDs:         g.OwnerIDs,
			Requestable:      g.Requestable,
			MaxGrantTTLHours: g.MaxGrantTTLHours,
			RequireStepUp:    g.RequireStepUp,
			GatewayGroupID:   g.GatewayGroupID,
		}
	}
	return out
}

func toModelResourceMetadata(src map[string]domain.ResourceMeta) map[string]accessmodel.ResourceMeta {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]accessmodel.ResourceMeta, len(src))
	for id, m := range src {
		out[id] = accessmodel.ResourceMeta{
			Description:      m.Description,
			Tags:             m.Tags,
			OwnerIDs:         m.OwnerIDs,
			Requestable:      m.Requestable,
			MaxGrantTTLHours: m.MaxGrantTTLHours,
			RequireStepUp:    m.RequireStepUp,
			GatewayGroupID:   m.GatewayGroupID,
			AllowICMP:        m.AllowICMP,
		}
	}
	return out
}

func toWireGuardSettings(c domain.WireGuardConfig) accessmodel.WireGuardSettings {
	var mp *valueobject.UDPPortRange
	if c.MappingPorts != nil {
		r := valueobject.UDPPortRange{Start: c.MappingPorts.Start, End: c.MappingPorts.End}
		mp = &r
	}
	return accessmodel.WireGuardSettings{
		MappingPorts:    mp,
		Enabled:         c.Enabled,
		Port:            c.Port,
		PublicHost:      c.PublicHost,
		TunnelNetwork:   c.TunnelNetwork,
		TunnelNetworkV6: c.TunnelNetworkV6,
		MTU:             c.MTU,
		SplitDNS:        c.SplitDNS,
		SplitDNSDomains: c.SplitDNSDomains,
		EnablePSK:       c.EnablePSK,
		PSKGeneration:   c.PSKGeneration,
		WSTunnelEnabled: c.WSTunnelEnabled,
		WSTunnelPort:    c.WSTunnelPort,
		WSTunnelPath:    c.WSTunnelPath,
	}
}

func fromWireGuardSettings(c accessmodel.WireGuardSettings) domain.WireGuardConfig {
	var mp *domain.UDPPortRange
	if c.MappingPorts != nil {
		r := domain.UDPPortRange{Start: c.MappingPorts.Start, End: c.MappingPorts.End}
		mp = &r
	}
	return domain.WireGuardConfig{
		MappingPorts:    mp,
		Enabled:         c.Enabled,
		Port:            c.Port,
		PublicHost:      c.PublicHost,
		TunnelNetwork:   c.TunnelNetwork,
		TunnelNetworkV6: c.TunnelNetworkV6,
		MTU:             c.MTU,
		SplitDNS:        c.SplitDNS,
		SplitDNSDomains: c.SplitDNSDomains,
		EnablePSK:       c.EnablePSK,
		PSKGeneration:   c.PSKGeneration,
		WSTunnelEnabled: c.WSTunnelEnabled,
		WSTunnelPort:    c.WSTunnelPort,
		WSTunnelPath:    c.WSTunnelPath,
	}
}

func toSiteView(s domain.Site) accessmodel.SiteView {
	mappings := make([]valueobject.PrefixMapping, len(s.Mappings))
	for i, m := range s.Mappings {
		mappings[i] = valueobject.PrefixMapping{Real: m.Real, Access: m.Access}
	}
	return accessmodel.SiteView{
		ID:            s.ID,
		Name:          s.Name,
		Protocol:      valueobject.VPNProtocol(s.Protocol),
		AccessMode:    accessmodel.SiteAccessMode(s.AccessMode),
		TunnelAddress: s.TunnelAddress,
		Prefixes:      s.Prefixes,
		Mappings:      mappings,
		MappingPort:   s.MappingPort,
		HAGroupID:     s.HAGroupID,
		HAPriority:    s.HAPriority,
		Enabled:       s.Enabled,
		Deleted:       s.Deleted,
	}
}

func toPolicyDevice(d domain.Device) accessmodel.PolicyDevice {
	return accessmodel.PolicyDevice{
		ID:             d.ID,
		Name:           d.Name,
		UserID:         d.UserID,
		SiteID:         d.SiteID,
		Protocol:       valueobject.VPNProtocol(d.Protocol),
		PublicKey:      d.PublicKey,
		TunnelIP:       d.TunnelIP,
		ExportedRoutes: d.ExportedRoutes,
		Enabled:        d.Enabled,
		Pending:        d.Pending,
		Revoked:        d.Revoked,
	}
}

func toVOPortRules(rules []domain.PortRule) []valueobject.PortRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]valueobject.PortRule, len(rules))
	for i, r := range rules {
		out[i] = valueobject.PortRule{Protocol: r.Protocol, From: r.From, To: r.To}
	}
	return out
}

func fromVOPortRules(rules []valueobject.PortRule) []domain.PortRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]domain.PortRule, len(rules))
	for i, r := range rules {
		out[i] = domain.PortRule{Protocol: r.Protocol, From: r.From, To: r.To}
	}
	return out
}

func toLegacySnapshot(snap accessmodel.PolicySnapshot) gateway.Snapshot {
	out := gateway.Snapshot{
		Version:       snap.Version,
		NAT:           snap.NAT,
		FlowAuditMode: snap.FlowAuditMode,
	}
	if snap.DNSProxy != nil {
		out.DNSProxy = &domain.DNSProxyPolicy{
			Enabled:              snap.DNSProxy.Enabled,
			ListenPort:           snap.DNSProxy.ListenPort,
			Upstreams:            slices.Clone(snap.DNSProxy.Upstreams),
			PrivateDomains:       slices.Clone(snap.DNSProxy.PrivateDomains),
			EnforceAuthorization: snap.DNSProxy.EnforceAuthorization,
			TunnelGateways:       slices.Clone(snap.DNSProxy.TunnelGateways),
		}
	}
	if snap.WireGuard != nil {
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
			Config: fromWireGuardSettings(snap.WireGuard.Config),
			Peers:  peers,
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
			out.SiteRoutes[i] = domain.SiteRoutePolicy{
				ID:            sr.ID,
				SourceSiteID:  sr.SourceSiteID,
				DestSiteID:    sr.DestSiteID,
				Ports:         fromVOPortRules(sr.Ports),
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
				GatewayID:  p.GatewayID,
				PublicKey:  p.PublicKey,
				Endpoint:   p.Endpoint,
				ProbeAddr:  p.ProbeAddr,
				MeshIP:     p.MeshIP,
				MeshIPv6:   p.MeshIPv6,
				AllowedIPs: append([]netip.Prefix(nil), p.AllowedIPs...),
			}
		}
		xroutes := make([]domain.CrossGatewayRoutePolicy, len(snap.MeshBackbone.CrossGatewayRoutes))
		for i, xr := range snap.MeshBackbone.CrossGatewayRoutes {
			xroutes[i] = domain.CrossGatewayRoutePolicy{Destination: xr.Destination, ViaMeshIP: xr.ViaMeshIP}
		}
		out.MeshBackbone = &domain.MeshBackbonePolicy{
			Enabled:            snap.MeshBackbone.Enabled,
			ListenPort:         snap.MeshBackbone.ListenPort,
			MTU:                snap.MeshBackbone.MTU,
			CIDRV4:             snap.MeshBackbone.CIDRV4,
			CIDRV6:             snap.MeshBackbone.CIDRV6,
			LocalIP:            snap.MeshBackbone.LocalIP,
			LocalIPv6:          snap.MeshBackbone.LocalIPv6,
			Peers:              peers,
			CrossGatewayRoutes: xroutes,
		}
	}
	if snap.PBR != nil && snap.PBR.Enabled {
		exits := make([]domain.PBRExitTarget, len(snap.PBR.Exits))
		for i, e := range snap.PBR.Exits {
			exits[i] = domain.PBRExitTarget{
				ID:            e.ID,
				SetKey:        e.SetKey,
				FWMark:        e.FWMark,
				RouteTableID:  e.RouteTableID,
				ViaMeshIP:     e.ViaMeshIP,
				ProbeTarget:   e.ProbeTarget,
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
		out.Devices = make([]gateway.DevicePolicy, len(snap.Devices))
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
			out.Devices[i] = gateway.DevicePolicy{
				Protocol:         domain.VPNProtocol(d.Protocol),
				TunnelIP:         d.TunnelIP,
				TunnelIPv6:       d.TunnelIPv6,
				Destinations:     d.Destinations,
				PortRules:        portRules,
				ICMPDestinations: d.ICMPDestinations,
				AllowedDomains:   slices.Clone(d.AllowedDomains),
				AllowExitNode:    d.AllowExitNode,
				AllowExitNodeV6:  d.AllowExitNodeV6,
				DownlinkKbps:     d.DownlinkKbps,
				UplinkKbps:       d.UplinkKbps,
			}
		}
	}
	return out
}
