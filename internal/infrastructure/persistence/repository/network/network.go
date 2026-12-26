// Package network implements persistence repositories for OpenVPN, WireGuard, and Site aggregates.
package network

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// AuditRecorder appends read-side audit records.
type AuditRecorder interface {
	Record(ctx context.Context, actor, action string) error
}

// APITokenLookup resolves Service Account tokens for module authorization inside transactions.
type APITokenLookup interface {
	GetAPITokenByID(ctx context.Context, id string) (authmodel.APIToken, bool, error)
}

// Repository implements both NetworkConfigRepository and SiteRepository over PolicyCommitter.
type Repository struct {
	committer *uow.PolicyCommitter
	recorder  AuditRecorder
	tokens    APITokenLookup
}

var (
	_ netrepo.NetworkConfigRepository = (*Repository)(nil)
	_ netrepo.SiteRepository          = (*Repository)(nil)
)

// NewRepository constructs a network Repository backed by committer.
func NewRepository(committer *uow.PolicyCommitter, recorder AuditRecorder) *Repository {
	return &Repository{
		committer: committer,
		recorder:  recorder,
	}
}

// SetTokenLookup attaches a Service Account token lookup so CanManageModule honors gax_sa_* principals.
func (r *Repository) SetTokenLookup(lookup APITokenLookup) {
	r.tokens = lookup
}

func (r *Repository) ReadOpenVPN(ctx context.Context) (*netmodel.OpenVPNConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.Instance == nil {
		return nil, err
	}
	c := fromDomainOpenVPN(*state.Instance)
	return &c, nil
}

func (r *Repository) SaveOpenVPN(ctx context.Context, cfg *netmodel.OpenVPNConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveOpenVPN must be called inside WithinPolicyTx")
	}
	if cfg == nil {
		state.Instance = nil
		return nil
	}
	d := toDomainOpenVPN(*cfg)
	state.Instance = &d
	return nil
}

func (r *Repository) ReadWireGuard(ctx context.Context) (*netmodel.WireGuardConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.WireGuard == nil {
		return nil, err
	}
	c := fromDomainWireGuard(*state.WireGuard)
	return &c, nil
}

func (r *Repository) SaveWireGuard(ctx context.Context, cfg *netmodel.WireGuardConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveWireGuard must be called inside WithinPolicyTx")
	}
	if cfg == nil {
		state.WireGuard = nil
		return nil
	}
	d := toDomainWireGuard(*cfg)
	state.WireGuard = &d
	return nil
}

func (r *Repository) ReadIPsec(ctx context.Context) (*netmodel.IPsecConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.IPsec == nil {
		return nil, err
	}
	c := state.IPsec
	out := &netmodel.IPsecConfig{
		Enabled:         c.Enabled,
		PublicHost:      c.PublicHost,
		ServerID:        c.ServerID,
		IKEPort:         c.IKEPort,
		NATTPort:        c.NATTPort,
		TunnelNetwork:   c.TunnelNetwork,
		TunnelNetworkV6: c.TunnelNetworkV6,
		InterfaceName:   c.InterfaceName,
		XFRMInterfaceID: c.XFRMInterfaceID,
		MTU:             c.MTU,
		DNS:             slices.Clone(c.DNS),
		DNSDomains:      slices.Clone(c.DNSDomains),
	}
	out.Normalize()
	return out, nil
}

func (r *Repository) SaveIPsec(ctx context.Context, cfg *netmodel.IPsecConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveIPsec must be called inside WithinPolicyTx")
	}
	if cfg == nil {
		state.IPsec = nil
		return nil
	}
	cp := *cfg
	cp.Normalize()
	state.IPsec = &domain.IPsecConfig{
		Enabled:         cp.Enabled,
		PublicHost:      cp.PublicHost,
		ServerID:        cp.ServerID,
		IKEPort:         cp.IKEPort,
		NATTPort:        cp.NATTPort,
		TunnelNetwork:   cp.TunnelNetwork,
		TunnelNetworkV6: cp.TunnelNetworkV6,
		InterfaceName:   cp.InterfaceName,
		XFRMInterfaceID: cp.XFRMInterfaceID,
		MTU:             cp.MTU,
		DNS:             slices.Clone(cp.DNS),
		DNSDomains:      slices.Clone(cp.DNSDomains),
	}
	return nil
}

func (r *Repository) ReadQoS(ctx context.Context) (netmodel.QoSPolicy, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.QoS == nil {
		return netmodel.QoSPolicy{}, err
	}
	out := netmodel.QoSPolicy{Enabled: state.QoS.Enabled}
	if state.QoS.DefaultLimit != nil {
		out.DefaultLimit = &netmodel.BandwidthLimit{
			DownlinkKbps: state.QoS.DefaultLimit.DownlinkKbps,
			UplinkKbps:   state.QoS.DefaultLimit.UplinkKbps,
		}
	}
	if len(state.QoS.UserOverrides) > 0 {
		out.UserOverrides = make(map[string]netmodel.BandwidthLimit, len(state.QoS.UserOverrides))
		for uid, lim := range state.QoS.UserOverrides {
			out.UserOverrides[uid] = netmodel.BandwidthLimit{
				DownlinkKbps: lim.DownlinkKbps,
				UplinkKbps:   lim.UplinkKbps,
			}
		}
	}
	return out, nil
}

func (r *Repository) SaveQoS(ctx context.Context, policy netmodel.QoSPolicy) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveQoS must be called inside WithinPolicyTx")
	}
	if !policy.Enabled && policy.DefaultLimit == nil && len(policy.UserOverrides) == 0 {
		state.QoS = nil
		return nil
	}
	stored := &domain.QoSPolicy{Enabled: policy.Enabled}
	if policy.DefaultLimit != nil {
		stored.DefaultLimit = &domain.BandwidthLimit{
			DownlinkKbps: policy.DefaultLimit.DownlinkKbps,
			UplinkKbps:   policy.DefaultLimit.UplinkKbps,
		}
	}
	if len(policy.UserOverrides) > 0 {
		stored.UserOverrides = make(map[string]domain.BandwidthLimit, len(policy.UserOverrides))
		for uid, lim := range policy.UserOverrides {
			stored.UserOverrides[uid] = domain.BandwidthLimit{
				DownlinkKbps: lim.DownlinkKbps,
				UplinkKbps:   lim.UplinkKbps,
			}
		}
	}
	state.QoS = stored
	return nil
}

func (r *Repository) ReadSiteHAConfig(ctx context.Context) (netmodel.SiteHAConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.SiteHA == nil {
		return netmodel.DefaultSiteHAConfig(), err
	}
	cfg := netmodel.SiteHAConfig{
		FailoverSeconds:         state.SiteHA.FailoverSeconds,
		AutoFailback:            state.SiteHA.AutoFailback,
		FailbackCooldownSeconds: state.SiteHA.FailbackCooldownSeconds,
	}
	_ = cfg.NormalizeAndValidate()
	return cfg, nil
}

func (r *Repository) SaveSiteHAConfig(ctx context.Context, cfg netmodel.SiteHAConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveSiteHAConfig must be called inside WithinPolicyTx")
	}
	state.SiteHA = &domain.SiteHAConfig{
		FailoverSeconds:         cfg.FailoverSeconds,
		AutoFailback:            cfg.AutoFailback,
		FailbackCooldownSeconds: cfg.FailbackCooldownSeconds,
	}
	return nil
}

func (r *Repository) ReadExitNode(ctx context.Context) (netmodel.ExitNodeConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.ExitNode == nil {
		return netmodel.ExitNodeConfig{}, err
	}
	return netmodel.ExitNodeConfig{
		Enabled:            state.ExitNode.Enabled,
		AllowedUsers:       slices.Clone(state.ExitNode.AllowedUsers),
		AllowedDepartments: slices.Clone(state.ExitNode.AllowedDepartments),
		AllowedGroups:      slices.Clone(state.ExitNode.AllowedGroups),
		EnableIPv6:         state.ExitNode.EnableIPv6,
	}, nil
}

func (r *Repository) SaveExitNode(ctx context.Context, cfg netmodel.ExitNodeConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveExitNode must be called inside WithinPolicyTx")
	}
	cfg.Normalize()
	if !cfg.Enabled && len(cfg.AllowedUsers) == 0 && len(cfg.AllowedDepartments) == 0 && len(cfg.AllowedGroups) == 0 {
		state.ExitNode = nil
		return nil
	}
	state.ExitNode = &domain.ExitNodeConfig{
		Enabled:            cfg.Enabled,
		AllowedUsers:       slices.Clone(cfg.AllowedUsers),
		AllowedDepartments: slices.Clone(cfg.AllowedDepartments),
		AllowedGroups:      slices.Clone(cfg.AllowedGroups),
		EnableIPv6:         cfg.EnableIPv6,
	}
	return nil
}

func (r *Repository) ListSiteRoutes(ctx context.Context) ([]netmodel.SiteRoute, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netmodel.SiteRoute, len(state.SiteRoutes))
	for i, sr := range state.SiteRoutes {
		ports := make([]valueobject.PortRule, len(sr.Ports))
		for j, p := range sr.Ports {
			ports[j] = valueobject.PortRule{Protocol: p.Protocol, From: p.From, To: p.To}
		}
		out[i] = netmodel.SiteRoute{
			ID:            sr.ID,
			Name:          sr.Name,
			SourceSiteID:  sr.SourceSiteID,
			DestSiteID:    sr.DestSiteID,
			Ports:         ports,
			Bidirectional: sr.Bidirectional,
			Enabled:       sr.Enabled,
			Description:   sr.Description,
		}
	}
	return out, nil
}

func (r *Repository) SaveSiteRoute(ctx context.Context, route netmodel.SiteRoute) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveSiteRoute must be called inside WithinPolicyTx")
	}
	ports := make([]domain.PortRule, len(route.Ports))
	for i, p := range route.Ports {
		ports[i] = domain.PortRule{Protocol: p.Protocol, From: p.From, To: p.To}
	}
	stored := domain.SiteRoute{
		ID:            route.ID,
		Name:          route.Name,
		SourceSiteID:  route.SourceSiteID,
		DestSiteID:    route.DestSiteID,
		Ports:         ports,
		Bidirectional: route.Bidirectional,
		Enabled:       route.Enabled,
		Description:   route.Description,
	}
	for i := range state.SiteRoutes {
		if state.SiteRoutes[i].ID == stored.ID {
			state.SiteRoutes[i] = stored
			return nil
		}
	}
	state.SiteRoutes = append(state.SiteRoutes, stored)
	return nil
}

func (r *Repository) DeleteSiteRoute(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.DeleteSiteRoute must be called inside WithinPolicyTx")
	}
	next := state.SiteRoutes[:0]
	for _, sr := range state.SiteRoutes {
		if sr.ID != id {
			next = append(next, sr)
		}
	}
	state.SiteRoutes = next
	return nil
}

func (r *Repository) ReadSNIMux(ctx context.Context) (netmodel.SNIMuxConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.SNIMuxConfig{}, err
	}
	if state.SNIMux == nil {
		cfg := netmodel.SNIMuxConfig{}
		_ = cfg.NormalizeAndValidate()
		return cfg, nil
	}
	cfg := netmodel.SNIMuxConfig{
		Enabled:             state.SNIMux.Enabled,
		DeployMode:          state.SNIMux.DeployMode,
		HandshakeTimeoutSec: state.SNIMux.HandshakeTimeoutSec,
		MaxHelloBytes:       state.SNIMux.MaxHelloBytes,
		LocalWSTunnelAddr:   state.SNIMux.LocalWSTunnelAddr,
		LocalOpenVPNAddr:    state.SNIMux.LocalOpenVPNAddr,
	}
	_ = cfg.NormalizeAndValidate()
	return cfg, nil
}

func (r *Repository) SaveSNIMux(ctx context.Context, cfg netmodel.SNIMuxConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveSNIMux must be called inside WithinPolicyTx")
	}
	isDefault := !cfg.Enabled &&
		cfg.LocalWSTunnelAddr == "" &&
		cfg.LocalOpenVPNAddr == "" &&
		(cfg.DeployMode == "" || cfg.DeployMode == netmodel.SNIDeployUnified) &&
		(cfg.HandshakeTimeoutSec == 0 || cfg.HandshakeTimeoutSec == netmodel.DefaultSNIHandshakeTimeoutSec) &&
		(cfg.MaxHelloBytes == 0 || cfg.MaxHelloBytes == netmodel.DefaultSNIMaxHelloBytes)
	if isDefault {
		state.SNIMux = nil
		return nil
	}
	state.SNIMux = &domain.SNIMuxConfig{
		Enabled:             cfg.Enabled,
		DeployMode:          cfg.DeployMode,
		HandshakeTimeoutSec: cfg.HandshakeTimeoutSec,
		MaxHelloBytes:       cfg.MaxHelloBytes,
		LocalWSTunnelAddr:   cfg.LocalWSTunnelAddr,
		LocalOpenVPNAddr:    cfg.LocalOpenVPNAddr,
	}
	return nil
}

func (r *Repository) ListSNIRoutes(ctx context.Context) ([]netmodel.TLSPassthroughRoute, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netmodel.TLSPassthroughRoute, len(state.TLSPassthroughRoutes))
	for i, rt := range state.TLSPassthroughRoutes {
		out[i] = netmodel.TLSPassthroughRoute{
			ID:             rt.ID,
			Name:           rt.Name,
			SNIHost:        rt.SNIHost,
			TargetKind:     rt.TargetKind,
			TargetAddr:     rt.TargetAddr,
			ConnectorID:    rt.ConnectorID,
			AllowedCIDRs:   slices.Clone(rt.AllowedCIDRs),
			MaxConnections: rt.MaxConnections,
			Enabled:        rt.Enabled,
			Description:    rt.Description,
		}
	}
	return out, nil
}

func (r *Repository) SaveSNIRoute(ctx context.Context, route netmodel.TLSPassthroughRoute) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveSNIRoute must be called inside WithinPolicyTx")
	}
	stored := domain.TLSPassthroughRoute{
		ID:             route.ID,
		Name:           route.Name,
		SNIHost:        route.SNIHost,
		TargetKind:     route.TargetKind,
		TargetAddr:     route.TargetAddr,
		ConnectorID:    route.ConnectorID,
		AllowedCIDRs:   slices.Clone(route.AllowedCIDRs),
		MaxConnections: route.MaxConnections,
		Enabled:        route.Enabled,
		Description:    route.Description,
	}
	for i := range state.TLSPassthroughRoutes {
		if state.TLSPassthroughRoutes[i].ID == stored.ID {
			state.TLSPassthroughRoutes[i] = stored
			return nil
		}
	}
	state.TLSPassthroughRoutes = append(state.TLSPassthroughRoutes, stored)
	return nil
}

func (r *Repository) DeleteSNIRoute(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.DeleteSNIRoute must be called inside WithinPolicyTx")
	}
	next := state.TLSPassthroughRoutes[:0]
	for _, rt := range state.TLSPassthroughRoutes {
		if rt.ID != id {
			next = append(next, rt)
		}
	}
	state.TLSPassthroughRoutes = next
	return nil
}

func (r *Repository) ReadEdgeTunnelPolicy(ctx context.Context) (netmodel.EdgeTunnelPolicy, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.EdgeTunnelPolicy{}, err
	}
	if state.EdgeTunnelPolicy == nil {
		p := netmodel.EdgeTunnelPolicy{}
		_ = p.NormalizeAndValidate()
		return p, nil
	}
	p := netmodel.EdgeTunnelPolicy{
		AllowPublicTunnels: state.EdgeTunnelPolicy.AllowPublicTunnels,
		PortRangeStart:     state.EdgeTunnelPolicy.PortRangeStart,
		PortRangeEnd:       state.EdgeTunnelPolicy.PortRangeEnd,
	}
	_ = p.NormalizeAndValidate()
	return p, nil
}

func (r *Repository) SaveEdgeTunnelPolicy(ctx context.Context, policy netmodel.EdgeTunnelPolicy) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveEdgeTunnelPolicy must be called inside WithinPolicyTx")
	}
	state.EdgeTunnelPolicy = &domain.EdgeTunnelPolicy{
		AllowPublicTunnels: policy.AllowPublicTunnels,
		PortRangeStart:     policy.PortRangeStart,
		PortRangeEnd:       policy.PortRangeEnd,
	}
	return nil
}

func (r *Repository) ReadManagedProxy(ctx context.Context) (netmodel.ManagedProxyConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.ManagedProxyConfig{}, err
	}
	if state.ManagedProxy == nil {
		cfg := netmodel.ManagedProxyConfig{
			AllowPersonalToken: true,
			AllowServiceToken:  true,
		}
		_ = cfg.NormalizeAndValidate()
		return cfg, nil
	}
	cfg := netmodel.ManagedProxyConfig{
		HTTPEnabled:          state.ManagedProxy.HTTPEnabled,
		HTTPListenAddr:       state.ManagedProxy.HTTPListenAddr,
		SOCKS5Enabled:        state.ManagedProxy.SOCKS5Enabled,
		SOCKS5ListenAddr:     state.ManagedProxy.SOCKS5ListenAddr,
		AllowPersonalToken:   state.ManagedProxy.AllowPersonalToken,
		AllowServiceToken:    state.ManagedProxy.AllowServiceToken,
		MaxConnsPerUser:      state.ManagedProxy.MaxConnsPerUser,
		IdleTimeoutSec:       state.ManagedProxy.IdleTimeoutSec,
		DefaultExitProfileID: state.ManagedProxy.DefaultExitProfileID,
	}
	_ = cfg.NormalizeAndValidate()
	return cfg, nil
}

func (r *Repository) SaveManagedProxy(ctx context.Context, cfg netmodel.ManagedProxyConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveManagedProxy must be called inside WithinPolicyTx")
	}
	state.ManagedProxy = &domain.ManagedProxyConfig{
		HTTPEnabled:          cfg.HTTPEnabled,
		HTTPListenAddr:       cfg.HTTPListenAddr,
		SOCKS5Enabled:        cfg.SOCKS5Enabled,
		SOCKS5ListenAddr:     cfg.SOCKS5ListenAddr,
		AllowPersonalToken:   cfg.AllowPersonalToken,
		AllowServiceToken:    cfg.AllowServiceToken,
		MaxConnsPerUser:      cfg.MaxConnsPerUser,
		IdleTimeoutSec:       cfg.IdleTimeoutSec,
		DefaultExitProfileID: cfg.DefaultExitProfileID,
	}
	return nil
}

func (r *Repository) ReadMeshBackbone(ctx context.Context) (netmodel.MeshBackboneConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.MeshBackboneConfig{}, err
	}
	if state.MeshBackbone == nil {
		cfg := netmodel.MeshBackboneConfig{}
		_ = cfg.NormalizeAndValidate()
		return cfg, nil
	}
	cfg := netmodel.MeshBackboneConfig{
		Enabled:    state.MeshBackbone.Enabled,
		CIDRV4:     state.MeshBackbone.CIDRV4,
		CIDRV6:     state.MeshBackbone.CIDRV6,
		ListenPort: state.MeshBackbone.ListenPort,
		MTU:        state.MeshBackbone.MTU,
	}
	_ = cfg.NormalizeAndValidate()
	return cfg, nil
}

func (r *Repository) SaveMeshBackbone(ctx context.Context, cfg netmodel.MeshBackboneConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveMeshBackbone must be called inside WithinPolicyTx")
	}
	state.MeshBackbone = &domain.MeshBackboneConfig{
		Enabled:    cfg.Enabled,
		CIDRV4:     cfg.CIDRV4,
		CIDRV6:     cfg.CIDRV6,
		ListenPort: cfg.ListenPort,
		MTU:        cfg.MTU,
	}
	return nil
}

func (r *Repository) ListExitProfiles(ctx context.Context) ([]netmodel.ExitProfile, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netmodel.ExitProfile, len(state.ExitProfiles))
	for i, ep := range state.ExitProfiles {
		out[i] = netmodel.ExitProfile{
			ID:           ep.ID,
			Name:         ep.Name,
			GatewayID:    ep.GatewayID,
			TargetType:   ep.TargetType,
			SiteID:       ep.SiteID,
			RouteTableID: ep.RouteTableID,
			FWMark:       ep.FWMark,
			EnableIPv6:   ep.EnableIPv6,
			Priority:     ep.Priority,
			FallbackID:   ep.FallbackID,
			ProbeTarget:  ep.ProbeTarget,
			Enabled:      ep.Enabled,
			Description:  ep.Description,
		}
	}
	return out, nil
}

func (r *Repository) SaveExitProfile(ctx context.Context, ep netmodel.ExitProfile) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveExitProfile must be called inside WithinPolicyTx")
	}
	stored := domain.ExitProfile{
		ID:           ep.ID,
		Name:         ep.Name,
		GatewayID:    ep.GatewayID,
		TargetType:   ep.TargetType,
		SiteID:       ep.SiteID,
		RouteTableID: ep.RouteTableID,
		FWMark:       ep.FWMark,
		EnableIPv6:   ep.EnableIPv6,
		Priority:     ep.Priority,
		FallbackID:   ep.FallbackID,
		ProbeTarget:  ep.ProbeTarget,
		Enabled:      ep.Enabled,
		Description:  ep.Description,
	}
	for i := range state.ExitProfiles {
		if state.ExitProfiles[i].ID == stored.ID {
			state.ExitProfiles[i] = stored
			return nil
		}
	}
	state.ExitProfiles = append(state.ExitProfiles, stored)
	return nil
}

func (r *Repository) DeleteExitProfile(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.DeleteExitProfile must be called inside WithinPolicyTx")
	}
	next := state.ExitProfiles[:0]
	for _, ep := range state.ExitProfiles {
		if ep.ID != id {
			next = append(next, ep)
		}
	}
	state.ExitProfiles = next
	return nil
}

func (r *Repository) ListEgressRules(ctx context.Context) ([]netmodel.EgressRouteRule, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netmodel.EgressRouteRule, len(state.EgressRules))
	for i, rule := range state.EgressRules {
		out[i] = netmodel.EgressRouteRule{
			ID:            rule.ID,
			Priority:      rule.Priority,
			Name:          rule.Name,
			MatchType:     rule.MatchType,
			MatchValues:   slices.Clone(rule.MatchValues),
			Users:         slices.Clone(rule.Users),
			Departments:   slices.Clone(rule.Departments),
			Groups:        slices.Clone(rule.Groups),
			Action:        rule.Action,
			ExitProfileID: rule.ExitProfileID,
			Enabled:       rule.Enabled,
			Description:   rule.Description,
		}
	}
	return out, nil
}

func (r *Repository) SaveEgressRule(ctx context.Context, rule netmodel.EgressRouteRule) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveEgressRule must be called inside WithinPolicyTx")
	}
	stored := domain.EgressRouteRule{
		ID:            rule.ID,
		Priority:      rule.Priority,
		Name:          rule.Name,
		MatchType:     rule.MatchType,
		MatchValues:   slices.Clone(rule.MatchValues),
		Users:         slices.Clone(rule.Users),
		Departments:   slices.Clone(rule.Departments),
		Groups:        slices.Clone(rule.Groups),
		Action:        rule.Action,
		ExitProfileID: rule.ExitProfileID,
		Enabled:       rule.Enabled,
		Description:   rule.Description,
	}
	for i := range state.EgressRules {
		if state.EgressRules[i].ID == stored.ID {
			state.EgressRules[i] = stored
			return nil
		}
	}
	state.EgressRules = append(state.EgressRules, stored)
	return nil
}

func (r *Repository) DeleteEgressRule(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.DeleteEgressRule must be called inside WithinPolicyTx")
	}
	next := state.EgressRules[:0]
	for _, rule := range state.EgressRules {
		if rule.ID != id {
			next = append(next, rule)
		}
	}
	state.EgressRules = next
	return nil
}

func (r *Repository) ReadSLAPolicy(ctx context.Context) (netmodel.SLAPolicy, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.SLAPolicy{}, err
	}
	if state.SLAPolicy == nil {
		p := netmodel.SLAPolicy{AutoFailback: true, FailbackMarginPct: 20}
		_ = p.NormalizeAndValidate()
		return p, nil
	}
	p := netmodel.SLAPolicy{
		Enabled:             state.SLAPolicy.Enabled,
		ProbeIntervalSec:    state.SLAPolicy.ProbeIntervalSec,
		RTTThresholdMs:      state.SLAPolicy.RTTThresholdMs,
		LossThresholdPct:    state.SLAPolicy.LossThresholdPct,
		ConsecutiveFailures: state.SLAPolicy.ConsecutiveFailures,
		ConsecutiveHealthy:  state.SLAPolicy.ConsecutiveHealthy,
		CooldownSec:         state.SLAPolicy.CooldownSec,
		AutoFailback:        state.SLAPolicy.AutoFailback,
		FailbackMarginPct:   state.SLAPolicy.FailbackMarginPct,
		RetentionDays:       state.SLAPolicy.RetentionDays,
	}
	_ = p.NormalizeAndValidate()
	return p, nil
}

func (r *Repository) SaveSLAPolicy(ctx context.Context, policy netmodel.SLAPolicy) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveSLAPolicy must be called inside WithinPolicyTx")
	}
	state.SLAPolicy = &domain.SLAPolicy{
		Enabled:             policy.Enabled,
		ProbeIntervalSec:    policy.ProbeIntervalSec,
		RTTThresholdMs:      policy.RTTThresholdMs,
		LossThresholdPct:    policy.LossThresholdPct,
		ConsecutiveFailures: policy.ConsecutiveFailures,
		ConsecutiveHealthy:  policy.ConsecutiveHealthy,
		CooldownSec:         policy.CooldownSec,
		AutoFailback:        policy.AutoFailback,
		FailbackMarginPct:   policy.FailbackMarginPct,
		RetentionDays:       policy.RetentionDays,
	}
	return nil
}

func (r *Repository) HasReservedSiteAddresses(ctx context.Context) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range state.Sites {
		if n.TunnelAddress.IsValid() {
			return true, nil
		}
	}
	return false, nil
}

func (r *Repository) HasUnrevokedWireGuardDevices(ctx context.Context) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(state.Devices, func(d domain.Device) bool {
		return d.Protocol == domain.ProtocolWireGuard && !d.Revoked
	}), nil
}

func (r *Repository) CanManageModule(ctx context.Context, actorID, module string) (bool, error) {
	if strings.HasPrefix(actorID, "sa:") && r.tokens != nil {
		tokID := strings.TrimPrefix(actorID, "sa:")
		tok, found, err := r.tokens.GetAPITokenByID(ctx, tokID)
		if err != nil {
			return false, err
		}
		if !found || tok.Kind != authmodel.TokenKindServiceAccount || tok.ReadOnly {
			return false, nil
		}
		now := time.Now().UTC()
		if tok.RevokedAt != nil && !tok.RevokedAt.IsZero() {
			return false, nil
		}
		if tok.ExpiresAt != nil && !tok.ExpiresAt.IsZero() && now.After(*tok.ExpiresAt) {
			return false, nil
		}
		return slices.Contains(tok.Modules, idmodel.Module(module)), nil
	}
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	return state.User(actorID).Can(domain.Module(module)), nil
}

func (r *Repository) CanUserUseExitNode(ctx context.Context, userID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	if state.ExitNode == nil || !state.ExitNode.Enabled {
		return false, nil
	}
	return userMatchesStateSubjects(state, userID, state.ExitNode.AllowedUsers, state.ExitNode.AllowedDepartments, state.ExitNode.AllowedGroups), nil
}

func (r *Repository) UserMatchesSubjects(ctx context.Context, userID string, users, departments, groups []string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	return userMatchesStateSubjects(state, userID, users, departments, groups), nil
}

func userMatchesStateSubjects(state domain.State, userID string, users, departments, groups []string) bool {
	if userID == "" {
		return false
	}
	u := state.User(userID)
	if u.ID == "" || !u.Enabled {
		return false
	}
	if slices.Contains(users, u.ID) {
		return true
	}
	mem := state.Memberships[u.ID]
	for _, g := range mem.Groups {
		if slices.Contains(groups, g) {
			return true
		}
	}
	if len(departments) > 0 {
		for _, dept := range mem.Departments {
			cur := dept
			seen := make(map[string]bool)
			for cur != "" && !seen[cur] {
				seen[cur] = true
				if slices.Contains(departments, cur) {
					return true
				}
				cur = state.DepartmentParents[cur]
			}
		}
	}
	return false
}

func (r *Repository) HasPublicHostConflict(ctx context.Context, host string) (string, error) {
	host = netmodel.NormalizeSNIHost(host)
	if host == "" {
		return "", nil
	}
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return "", err
	}
	for _, app := range state.ZTNAApps {
		if app.PublicHost != "" && strings.EqualFold(netmodel.NormalizeSNIHost(app.PublicHost), host) {
			return "ZTNA 应用 (" + app.Name + ")", nil
		}
	}
	for _, rt := range state.TLSPassthroughRoutes {
		if rt.SNIHost != "" && strings.EqualFold(netmodel.NormalizeSNIHost(rt.SNIHost), host) {
			return "443 SNI 透传路由 (" + rt.Name + ")", nil
		}
	}
	return "", nil
}

func (r *Repository) HasResource(ctx context.Context, resourceID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	if len(state.Resources[resourceID]) > 0 || len(state.ResourceDomains[resourceID]) > 0 {
		return true, nil
	}
	return false, nil
}

func (r *Repository) RecordAudit(ctx context.Context, actor, action string) error {
	if r.recorder == nil {
		return nil
	}
	return r.recorder.Record(ctx, actor, action)
}

func (r *Repository) NodeVersion(ctx context.Context) (int, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return 0, err
	}
	return state.NodeVersion, nil
}

func (r *Repository) SetNodeVersion(ctx context.Context, version int) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SetNodeVersion must be called inside WithinPolicyTx")
	}
	state.NodeVersion = version
	return nil
}

func (r *Repository) ListSites(ctx context.Context) (map[string]netmodel.Site, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]netmodel.Site, len(state.Sites))
	for id, s := range state.Sites {
		out[id] = fromDomainSite(s)
	}
	return out, nil
}

func (r *Repository) FindSite(ctx context.Context, id string) (netmodel.Site, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.Site{}, false, err
	}
	s, ok := state.Sites[id]
	if !ok {
		return netmodel.Site{}, false, nil
	}
	return fromDomainSite(s), true, nil
}

func (r *Repository) SaveSite(ctx context.Context, site netmodel.Site) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.SaveSite must be called inside WithinPolicyTx")
	}
	if state.Sites == nil {
		state.Sites = make(map[string]domain.Site)
	}
	state.Sites[site.ID] = toDomainSite(site)
	return nil
}

func (r *Repository) ReadTopologySnapshot(ctx context.Context) (netmodel.TopologySnapshot, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netmodel.TopologySnapshot{}, err
	}
	return BuildTopologySnapshot(state), nil
}

func (r *Repository) HasReferencingResources(ctx context.Context, siteID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	for _, owner := range state.ResourceSites {
		if owner == siteID {
			return true, nil
		}
	}
	return false, nil
}

func (r *Repository) HasUnrevokedSiteDevices(ctx context.Context, siteID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(state.Devices, func(d domain.Device) bool {
		return d.SiteID == siteID && !d.Revoked
	}), nil
}

func (r *Repository) FindExistingSiteDeviceIP(ctx context.Context, siteID string) (netip.Addr, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netip.Addr{}, false, err
	}
	for _, d := range state.Devices {
		if d.SiteID == siteID && !d.Revoked {
			return d.TunnelIP, true, nil
		}
	}
	return netip.Addr{}, false, nil
}

func (r *Repository) DisableSiteDevices(ctx context.Context, siteID string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("network.Repository.DisableSiteDevices must be called inside WithinPolicyTx")
	}
	for i := range state.Devices {
		if state.Devices[i].SiteID == siteID {
			state.Devices[i].Enabled = false
			state.Devices[i].Pending = false
		}
	}
	return nil
}

func (r *Repository) ListUnrevokedSiteDeviceIDs(ctx context.Context, siteID string) ([]string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, d := range state.Devices {
		if d.SiteID == siteID && !d.Revoked {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func (r *Repository) AllocateWireGuardIP(ctx context.Context) (netip.Addr, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	return domain.AllocateWireGuardIP(state)
}

func (r *Repository) DeploymentIDExists(ctx context.Context, deploymentID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range state.Sites {
		if n.DeploymentID == deploymentID {
			return true, nil
		}
	}
	return false, nil
}

// BuildTopologySnapshot converts a legacy domain.State into a pure network.TopologySnapshot.
func BuildTopologySnapshot(state domain.State) netmodel.TopologySnapshot {
	var inst *netmodel.OpenVPNConfig
	if state.Instance != nil {
		c := fromDomainOpenVPN(*state.Instance)
		inst = &c
	}
	var wg *netmodel.WireGuardConfig
	if state.WireGuard != nil {
		c := fromDomainWireGuard(*state.WireGuard)
		wg = &c
	}
	sites := make(map[string]netmodel.Site, len(state.Sites))
	for id, s := range state.Sites {
		sites[id] = fromDomainSite(s)
	}
	resources := make(map[string]valueobject.ResourceAddresses, len(state.Resources))
	for id, addrs := range state.Resources {
		resources[id] = valueobject.ResourceAddresses(addrs)
	}
	devices := make([]netmodel.DeviceBinding, len(state.Devices))
	for i, d := range state.Devices {
		devices[i] = netmodel.DeviceBinding{
			ID:        d.ID,
			UserID:    d.UserID,
			SiteID:    d.SiteID,
			Protocol:  valueobject.VPNProtocol(d.Protocol),
			PublicKey: d.PublicKey,
			TunnelIP:  d.TunnelIP,
			Enabled:   d.Enabled,
			Revoked:   d.Revoked,
		}
	}
	return netmodel.TopologySnapshot{
		Instance:      inst,
		WireGuard:     wg,
		Sites:         sites,
		Resources:     resources,
		ResourceSites: state.ResourceSites,
		Devices:       devices,
	}
}

func fromDomainOpenVPN(c domain.Config) netmodel.OpenVPNConfig {
	var extras []netmodel.RemoteEndpoint
	if len(c.ExtraRemotes) > 0 {
		extras = make([]netmodel.RemoteEndpoint, len(c.ExtraRemotes))
		for i, r := range c.ExtraRemotes {
			extras[i] = netmodel.RemoteEndpoint{Host: r.Host, Port: r.Port, Protocol: r.Protocol}
		}
	}
	return netmodel.OpenVPNConfig{
		ListenIP:          c.ListenIP,
		Port:              c.Port,
		TunnelNetwork:     c.TunnelNetwork,
		TunnelNetworkV6:   c.TunnelNetworkV6,
		Routes:            slices.Clone(c.Routes),
		DNS:               slices.Clone(c.DNS),
		Protocol:          c.Protocol,
		PublicHost:        c.PublicHost,
		Forwarding:        c.Forwarding,
		DNSSearch:         slices.Clone(c.DNSSearch),
		TLSMinimum:        c.TLSMinimum,
		DataCiphers:       slices.Clone(c.DataCiphers),
		KeepaliveInterval: c.KeepaliveInterval,
		KeepaliveTimeout:  c.KeepaliveTimeout,
		SessionTimeout:    c.SessionTimeout,
		MaxClients:        c.MaxClients,
		MTU:               c.MTU,
		TLSCryptV2:        c.TLSCryptV2,
		ExtraRemotes:      extras,
	}
}

func toDomainOpenVPN(c netmodel.OpenVPNConfig) domain.Config {
	var extras []domain.RemoteEndpoint
	if len(c.ExtraRemotes) > 0 {
		extras = make([]domain.RemoteEndpoint, len(c.ExtraRemotes))
		for i, r := range c.ExtraRemotes {
			extras[i] = domain.RemoteEndpoint{Host: r.Host, Port: r.Port, Protocol: r.Protocol}
		}
	}
	return domain.Config{
		ListenIP:          c.ListenIP,
		Port:              c.Port,
		TunnelNetwork:     c.TunnelNetwork,
		TunnelNetworkV6:   c.TunnelNetworkV6,
		Routes:            slices.Clone(c.Routes),
		DNS:               slices.Clone(c.DNS),
		Protocol:          c.Protocol,
		PublicHost:        c.PublicHost,
		Forwarding:        c.Forwarding,
		DNSSearch:         slices.Clone(c.DNSSearch),
		TLSMinimum:        c.TLSMinimum,
		DataCiphers:       slices.Clone(c.DataCiphers),
		KeepaliveInterval: c.KeepaliveInterval,
		KeepaliveTimeout:  c.KeepaliveTimeout,
		SessionTimeout:    c.SessionTimeout,
		MaxClients:        c.MaxClients,
		MTU:               c.MTU,
		TLSCryptV2:        c.TLSCryptV2,
		ExtraRemotes:      extras,
	}
}

func fromDomainWireGuard(c domain.WireGuardConfig) netmodel.WireGuardConfig {
	var mp *valueobject.UDPPortRange
	if c.MappingPorts != nil {
		rng := valueobject.UDPPortRange{Start: c.MappingPorts.Start, End: c.MappingPorts.End}
		mp = &rng
	}
	return netmodel.WireGuardConfig{
		MappingPorts:    mp,
		Enabled:         c.Enabled,
		Port:            c.Port,
		PublicHost:      c.PublicHost,
		TunnelNetwork:   c.TunnelNetwork,
		TunnelNetworkV6: c.TunnelNetworkV6,
		MTU:             c.MTU,
		SplitDNS:        slices.Clone(c.SplitDNS),
		SplitDNSDomains: slices.Clone(c.SplitDNSDomains),
		EnablePSK:       c.EnablePSK,
		PSKGeneration:   c.PSKGeneration,
		WSTunnelEnabled: c.WSTunnelEnabled,
		WSTunnelPort:    c.WSTunnelPort,
		WSTunnelPath:    c.WSTunnelPath,
	}
}

func toDomainWireGuard(c netmodel.WireGuardConfig) domain.WireGuardConfig {
	var mp *domain.UDPPortRange
	if c.MappingPorts != nil {
		rng := domain.UDPPortRange{Start: c.MappingPorts.Start, End: c.MappingPorts.End}
		mp = &rng
	}
	return domain.WireGuardConfig{
		MappingPorts:    mp,
		Enabled:         c.Enabled,
		Port:            c.Port,
		PublicHost:      c.PublicHost,
		TunnelNetwork:   c.TunnelNetwork,
		TunnelNetworkV6: c.TunnelNetworkV6,
		MTU:             c.MTU,
		SplitDNS:        slices.Clone(c.SplitDNS),
		SplitDNSDomains: slices.Clone(c.SplitDNSDomains),
		EnablePSK:       c.EnablePSK,
		PSKGeneration:   c.PSKGeneration,
		WSTunnelEnabled: c.WSTunnelEnabled,
		WSTunnelPort:    c.WSTunnelPort,
		WSTunnelPath:    c.WSTunnelPath,
	}
}

func fromDomainSite(s domain.Site) netmodel.Site {
	var mappings []valueobject.PrefixMapping
	if len(s.Mappings) > 0 {
		mappings = make([]valueobject.PrefixMapping, len(s.Mappings))
		for i, m := range s.Mappings {
			mappings[i] = valueobject.PrefixMapping{Real: m.Real, Access: m.Access}
		}
	}
	return netmodel.Site{
		Mappings:      mappings,
		MappingPort:   s.MappingPort,
		AccessMode:    netmodel.SiteAccessMode(s.AccessMode),
		TunnelAddress: s.TunnelAddress,
		DeploymentID:  s.DeploymentID,
		Protocol:      valueobject.VPNProtocol(s.Protocol),
		HAGroupID:     s.HAGroupID,
		HAPriority:    s.HAPriority,
		ID:            s.ID,
		Name:          s.Name,
		Prefixes:      slices.Clone(s.Prefixes),
		Enabled:       s.Enabled,
		Deleted:       s.Deleted,
	}
}

func toDomainSite(s netmodel.Site) domain.Site {
	var mappings []domain.PrefixMapping
	if len(s.Mappings) > 0 {
		mappings = make([]domain.PrefixMapping, len(s.Mappings))
		for i, m := range s.Mappings {
			mappings[i] = domain.PrefixMapping{Real: m.Real, Access: m.Access}
		}
	}
	return domain.Site{
		Mappings:      mappings,
		MappingPort:   s.MappingPort,
		AccessMode:    domain.SiteAccessMode(s.AccessMode),
		TunnelAddress: s.TunnelAddress,
		DeploymentID:  s.DeploymentID,
		Protocol:      domain.VPNProtocol(s.Protocol),
		HAGroupID:     s.HAGroupID,
		HAPriority:    s.HAPriority,
		ID:            s.ID,
		Name:          s.Name,
		Prefixes:      slices.Clone(s.Prefixes),
		Enabled:       s.Enabled,
		Deleted:       s.Deleted,
	}
}
