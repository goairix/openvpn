package service

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// GeoIPCountryLookup resolves a public IP to its 2-letter ISO country code.
type GeoIPCountryLookup func(netip.Addr) string

// MeshTopologyNode summarizes one gateway's backbone identity and carried sites for topology visualization.
type MeshTopologyNode struct {
	GatewayID  string   `json:"GatewayID"`
	Name       string   `json:"Name"`
	Region     string   `json:"Region,omitempty"`
	PublicHost string   `json:"PublicHost,omitempty"`
	MeshIP     string   `json:"MeshIP"`
	Role       string   `json:"Role"`
	Status     string   `json:"Status"`
	Sites      []string `json:"Sites,omitempty"`
}

// MeshTopologyLink summarizes live quality metrics between two mesh gateways.
type MeshTopologyLink struct {
	ID        string  `json:"ID"`
	FromID    string  `json:"FromID"`
	ToID      string  `json:"ToID"`
	RTTMs     float64 `json:"RTTMs"`
	JitterMs  float64 `json:"JitterMs"`
	LossPct   float64 `json:"LossPct"`
	Reachable bool    `json:"Reachable"`
	Status    string  `json:"Status"`
	SampledAt string  `json:"SampledAt,omitempty"`
}

// MeshTopologyView aggregates MeshBackboneConfig, gateway nodes, and live link quality.
type MeshTopologyView struct {
	Config netmodel.MeshBackboneConfig `json:"Config"`
	Nodes  []MeshTopologyNode          `json:"Nodes"`
	Links  []MeshTopologyLink          `json:"Links"`
}

// SDWANService orchestrates wg-mesh backbone, multi-exit profiles, PBR rules,
// egress routing simulation, and SLA link quality / failover management.
type SDWANService struct {
	configs  netrepo.NetworkConfigRepository
	sites    netrepo.SiteRepository
	sdwan    netrepo.SDWANRepository
	clusters gwrepo.ClusterRepository
	uow      sharedport.PolicyUnitOfWork
	ids      sharedport.IDGenerator
	clock    sharedport.Clock
	geoip    GeoIPCountryLookup
}

// NewSDWANService constructs an SDWANService.
func NewSDWANService(
	configs netrepo.NetworkConfigRepository,
	sites netrepo.SiteRepository,
	sdwan netrepo.SDWANRepository,
	clusters gwrepo.ClusterRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	geoip GeoIPCountryLookup,
) *SDWANService {
	return &SDWANService{
		configs:  configs,
		sites:    sites,
		sdwan:    sdwan,
		clusters: clusters,
		uow:      uow,
		ids:      ids,
		clock:    clock,
		geoip:    geoip,
	}
}

func (s *SDWANService) now() time.Time {
	if s.clock != nil {
		return s.clock.Now().UTC()
	}
	return time.Now().UTC()
}

// ReadMesh returns the current wg-mesh backbone configuration.
func (s *SDWANService) ReadMesh(ctx context.Context) (netmodel.MeshBackboneConfig, error) {
	return s.configs.ReadMeshBackbone(ctx)
}

// SaveMesh validates and persists wg-mesh backbone settings inside a policy transaction.
func (s *SDWANService) SaveMesh(ctx context.Context, actorID string, cfg netmodel.MeshBackboneConfig) (netmodel.MeshBackboneConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return netmodel.MeshBackboneConfig{}, err
	}
	action := fmt.Sprintf("sdwan.mesh.save enabled=%t cidr=%s port=%d mtu=%d", cfg.Enabled, cfg.CIDRV4, cfg.ListenPort, cfg.MTU)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.SaveMeshBackbone(txCtx, cfg)
	})
	if err != nil {
		return netmodel.MeshBackboneConfig{}, wrapNetworkTxError(err)
	}
	return cfg, nil
}

// Topology builds the live gateway mesh backbone node & link topology view.
func (s *SDWANService) Topology(ctx context.Context) (MeshTopologyView, error) {
	cfg, err := s.configs.ReadMeshBackbone(ctx)
	if err != nil {
		return MeshTopologyView{}, err
	}
	var gateways []gwmodel.GatewayNode
	var groups []gwmodel.GatewayGroup
	if s.clusters != nil {
		gateways, _ = s.clusters.ListGateways(ctx)
		groups, _ = s.clusters.ListGroups(ctx)
	}
	regionByGroup := make(map[string]string, len(groups))
	for _, g := range groups {
		regionByGroup[g.ID] = g.Region
	}
	basePrefix, err := netip.ParsePrefix(cfg.CIDRV4)
	if err != nil {
		basePrefix = netip.MustParsePrefix(netmodel.DefaultMeshCIDRV4)
	}

	nodes := make([]MeshTopologyNode, 0, len(gateways))
	addrCursor := basePrefix.Masked().Addr().Next()
	for _, gw := range gateways {
		if !gw.Enabled {
			continue
		}
		nodes = append(nodes, MeshTopologyNode{
			GatewayID:  gw.ID,
			Name:       gw.Name,
			Region:     regionByGroup[gw.GroupID],
			PublicHost: gw.PublicHost,
			MeshIP:     addrCursor.String(),
			Role:       gw.Role,
			Status:     gw.Status,
		})
		addrCursor = addrCursor.Next()
	}

	// Overlay latest link_quality_samples onto pairwise mesh links.
	latestByPair := make(map[string]netmodel.LinkQualitySample)
	if s.sdwan != nil {
		if samples, err := s.sdwan.ListRecentLinkQuality(ctx, "", netmodel.LinkKindMesh, 200); err == nil {
			for _, sm := range samples {
				k := sm.GatewayID + "->" + sm.TargetID
				if _, exists := latestByPair[k]; !exists {
					latestByPair[k] = sm
				}
			}
		}
	}

	links := make([]MeshTopologyLink, 0)
	for i := 0; i < len(nodes); i++ {
		for j := i + 1; j < len(nodes); j++ {
			a, b := nodes[i], nodes[j]
			link := MeshTopologyLink{
				ID:        a.GatewayID + "__" + b.GatewayID,
				FromID:    a.GatewayID,
				ToID:      b.GatewayID,
				Reachable: a.Status == gwmodel.GatewayStatusOnline && b.Status == gwmodel.GatewayStatusOnline,
				Status:    "healthy",
			}
			if sm, ok := latestByPair[a.GatewayID+"->"+b.GatewayID]; ok {
				link.RTTMs = sm.RTTMs
				link.JitterMs = sm.JitterMs
				link.LossPct = sm.LossPct
				link.Reachable = sm.Reachable
				link.Status = sm.Status
				link.SampledAt = sm.SampledAt.Format(time.RFC3339)
			} else if !link.Reachable {
				link.Status = "unknown"
			}
			links = append(links, link)
		}
	}
	return MeshTopologyView{Config: cfg, Nodes: nodes, Links: links}, nil
}

// ListExitProfiles lists all configured named public egress ExitProfiles.
func (s *SDWANService) ListExitProfiles(ctx context.Context) ([]netmodel.ExitProfile, error) {
	items, err := s.configs.ListExitProfiles(ctx)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b netmodel.ExitProfile) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		return strings.Compare(a.ID, b.ID)
	})
	return items, nil
}

// SaveExitProfile validates and persists an ExitProfile, auto-allocating unique RouteTableID & FWMark.
func (s *SDWANService) SaveExitProfile(ctx context.Context, actorID string, ep netmodel.ExitProfile) (netmodel.ExitProfile, error) {
	if err := ep.NormalizeAndValidate(); err != nil {
		return netmodel.ExitProfile{}, err
	}
	var saved netmodel.ExitProfile
	err := s.uow.WithinPolicyTx(ctx, actorID, "sdwan.exit.save name="+ep.Name, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		existing, err := s.configs.ListExitProfiles(txCtx)
		if err != nil {
			return err
		}
		var prev *netmodel.ExitProfile
		for i := range existing {
			if existing[i].ID == ep.ID && ep.ID != "" {
				cp := existing[i]
				prev = &cp
				break
			}
		}
		if ep.ID == "" {
			hexID, err := s.ids.NewHex(5)
			if err != nil {
				return err
			}
			ep.ID = "exit-" + hexID
		}
		if prev != nil {
			if ep.RouteTableID == 0 {
				ep.RouteTableID = prev.RouteTableID
			}
			if ep.FWMark == 0 {
				ep.FWMark = prev.FWMark
			}
		}
		if ep.RouteTableID == 0 || ep.FWMark == 0 {
			tbl, mark, err := netmodel.AllocateExitTableAndMark(existing)
			if err != nil {
				return err
			}
			ep.RouteTableID = tbl
			ep.FWMark = mark
		} else {
			for _, other := range existing {
				if other.ID != ep.ID && (other.RouteTableID == ep.RouteTableID || other.FWMark == ep.FWMark) {
					return sharederr.ErrConflict.WithMessage("路由表号或 fwmark 与其他出口节点冲突")
				}
			}
		}
		saved = ep
		return s.configs.SaveExitProfile(txCtx, ep)
	})
	if err != nil {
		return netmodel.ExitProfile{}, wrapNetworkTxError(err)
	}
	return saved, nil
}

// DeleteExitProfile deletes an ExitProfile if no PBR rule references it.
func (s *SDWANService) DeleteExitProfile(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return sharederr.ErrValidation.WithMessage("缺少出口 ID")
	}
	err := s.uow.WithinPolicyTx(ctx, actorID, "sdwan.exit.delete id="+id, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		rules, err := s.configs.ListEgressRules(txCtx)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if r.ExitProfileID == id {
				return sharederr.ErrConflict.WithMessage("该出口节点正被分流规则引用，请先修改或删除对应规则")
			}
		}
		return s.configs.DeleteExitProfile(txCtx, id)
	})
	return wrapNetworkTxError(err)
}

// ListEgressRules lists all PBR rules sorted by Priority ascending.
func (s *SDWANService) ListEgressRules(ctx context.Context) ([]netmodel.EgressRouteRule, error) {
	items, err := s.configs.ListEgressRules(ctx)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b netmodel.EgressRouteRule) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		return strings.Compare(a.ID, b.ID)
	})
	return items, nil
}

// SaveEgressRule validates and persists one Policy-Based Routing rule.
func (s *SDWANService) SaveEgressRule(ctx context.Context, actorID string, rule netmodel.EgressRouteRule) (netmodel.EgressRouteRule, error) {
	if err := rule.NormalizeAndValidate(); err != nil {
		return netmodel.EgressRouteRule{}, err
	}
	var saved netmodel.EgressRouteRule
	err := s.uow.WithinPolicyTx(ctx, actorID, fmt.Sprintf("sdwan.pbr.save name=%s pri=%d action=%s", rule.Name, rule.Priority, rule.Action), func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		if rule.Action == netmodel.PBRActionExitProfile {
			exits, err := s.configs.ListExitProfiles(txCtx)
			if err != nil {
				return err
			}
			found := false
			for _, ep := range exits {
				if ep.ID == rule.ExitProfileID {
					found = true
					break
				}
			}
			if !found {
				return sharederr.ErrNotFound.WithMessage("目标出口节点不存在: " + rule.ExitProfileID)
			}
		}
		if rule.ID == "" {
			hexID, err := s.ids.NewHex(5)
			if err != nil {
				return err
			}
			rule.ID = "pbr-" + hexID
		}
		saved = rule
		return s.configs.SaveEgressRule(txCtx, rule)
	})
	if err != nil {
		return netmodel.EgressRouteRule{}, wrapNetworkTxError(err)
	}
	return saved, nil
}

// DeleteEgressRule removes one PBR rule inside a policy transaction.
func (s *SDWANService) DeleteEgressRule(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return sharederr.ErrValidation.WithMessage("缺少规则 ID")
	}
	err := s.uow.WithinPolicyTx(ctx, actorID, "sdwan.pbr.delete id="+id, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.DeleteEgressRule(txCtx, id)
	})
	return wrapNetworkTxError(err)
}

// SimulateEgress evaluates how target (domain or IP) would be routed by the gateway PBR engine.
func (s *SDWANService) SimulateEgress(ctx context.Context, userID, rawTarget string) (netmodel.EgressSimulationResult, error) {
	target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawTarget)), ".")
	if target == "" {
		return netmodel.EgressSimulationResult{}, sharederr.ErrValidation.WithMessage("请输入要模拟的目标域名或 IP")
	}
	res := netmodel.EgressSimulationResult{Target: target, UserID: userID}

	ip, isIP := parseAddrMaybe(target)
	if isIP && netmodel.IsPrivateOrReservedPrefix(netip.PrefixFrom(ip, ip.BitLen())) {
		res.PrivateBypassed = true
		res.Action = "private_resource_policy"
		res.Reason = "目标属于 RFC 1918 / CGNAT / 链路本地 / ULA 保留地址，强制跳过出口策略路由并由 nftables 内网资源授权链逐包裁决"
		return res, nil
	}
	if isIP && s.geoip != nil {
		res.Country = strings.ToUpper(strings.TrimSpace(s.geoip(ip)))
	}

	rules, err := s.ListEgressRules(ctx)
	if err != nil {
		return netmodel.EgressSimulationResult{}, err
	}
	exits, err := s.configs.ListExitProfiles(ctx)
	if err != nil {
		return netmodel.EgressSimulationResult{}, err
	}
	exitByID := make(map[string]netmodel.ExitProfile, len(exits))
	for _, ep := range exits {
		exitByID[ep.ID] = ep
	}

	for i := range rules {
		r := rules[i]
		if !r.Enabled {
			continue
		}
		if userID != "" && len(r.Users) > 0 && !slices.Contains(r.Users, userID) {
			continue
		}
		matched := false
		switch r.MatchType {
		case netmodel.PBRMatchDomainSuffix:
			if !isIP {
				for _, sf := range r.MatchValues {
					sf = strings.TrimPrefix(sf, ".")
					if target == sf || strings.HasSuffix(target, "."+sf) {
						matched = true
						break
					}
				}
			}
		case netmodel.PBRMatchCIDR:
			if isIP {
				for _, raw := range r.MatchValues {
					if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(ip) {
						matched = true
						break
					}
				}
			}
		case netmodel.PBRMatchGeoIPCountry:
			if res.Country != "" && slices.Contains(r.MatchValues, res.Country) {
				matched = true
			}
		case netmodel.PBRMatchDefault:
			matched = true
		}
		if !matched {
			continue
		}
		cp := r
		res.MatchedRule = &cp
		res.Action = r.Action
		switch r.Action {
		case netmodel.PBRActionExitProfile:
			if ep, ok := exitByID[r.ExitProfileID]; ok {
				epCopy := ep
				res.ExitProfile = &epCopy
				res.Reason = fmt.Sprintf("命中规则 #%d「%s」→ 打标 0x%x 查路由表 %d → 经网关 %s 出口转发",
					r.Priority, r.Name, ep.FWMark, ep.RouteTableID, ep.GatewayID)
			} else {
				res.Reason = fmt.Sprintf("命中规则 #%d「%s」，但目标出口 %s 不存在", r.Priority, r.Name, r.ExitProfileID)
			}
		case netmodel.PBRActionDirect:
			res.Reason = fmt.Sprintf("命中规则 #%d「%s」→ 当前接入网关默认公网直出", r.Priority, r.Name)
		case netmodel.PBRActionBlock:
			res.Reason = fmt.Sprintf("命中规则 #%d「%s」→ 策略阻断", r.Priority, r.Name)
		}
		return res, nil
	}

	res.Action = netmodel.PBRActionDirect
	res.Reason = "未命中专用出口分流规则，按当前接入网关默认策略处理"
	return res, nil
}

func parseAddrMaybe(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// ReadSLAPolicy returns the active link quality probe & failover policy.
func (s *SDWANService) ReadSLAPolicy(ctx context.Context) (netmodel.SLAPolicy, error) {
	return s.configs.ReadSLAPolicy(ctx)
}

// SaveSLAPolicy validates and persists SLA probing & cooldown thresholds.
func (s *SDWANService) SaveSLAPolicy(ctx context.Context, actorID string, policy netmodel.SLAPolicy) (netmodel.SLAPolicy, error) {
	if err := policy.NormalizeAndValidate(); err != nil {
		return netmodel.SLAPolicy{}, err
	}
	action := fmt.Sprintf("sdwan.sla.save enabled=%t rtt>%dms loss>=%.1f%% cooldown=%ds",
		policy.Enabled, policy.RTTThresholdMs, policy.LossThresholdPct, policy.CooldownSec)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.SaveSLAPolicy(txCtx, policy)
	})
	if err != nil {
		return netmodel.SLAPolicy{}, wrapNetworkTxError(err)
	}
	return policy, nil
}

// ListLinkQuality queries recent link quality probe telemetry samples.
func (s *SDWANService) ListLinkQuality(ctx context.Context, gatewayID, targetKind string, limit int) ([]netmodel.LinkQualitySample, error) {
	if s.sdwan == nil {
		return []netmodel.LinkQualitySample{}, nil
	}
	return s.sdwan.ListRecentLinkQuality(ctx, gatewayID, targetKind, limit)
}

// ListFailoverEvents lists recent automatic and manual SD-WAN route switch events.
func (s *SDWANService) ListFailoverEvents(ctx context.Context, limit int) ([]netmodel.LinkFailoverEvent, error) {
	if s.sdwan == nil {
		return []netmodel.LinkFailoverEvent{}, nil
	}
	return s.sdwan.ListFailoverEvents(ctx, limit)
}

// RecordFailover persists a manual or automatic route failover audit event.
func (s *SDWANService) RecordFailover(ctx context.Context, actorID, scope, fromID, toID, kind, reason string) (netmodel.LinkFailoverEvent, error) {
	scope = strings.TrimSpace(scope)
	fromID = strings.TrimSpace(fromID)
	toID = strings.TrimSpace(toID)
	if scope == "" || fromID == "" || toID == "" {
		return netmodel.LinkFailoverEvent{}, sharederr.ErrValidation.WithMessage("切路范围、原节点与目标节点均不能为空")
	}
	if kind == "" {
		kind = "manual"
	}
	ev := netmodel.LinkFailoverEvent{
		CreatedAt: s.now(),
		Scope:     scope,
		FromID:    fromID,
		ToID:      toID,
		Kind:      kind,
		Reason:    strings.TrimSpace(reason),
		Actor:     actorID,
	}
	if s.sdwan != nil {
		if err := s.sdwan.InsertFailoverEvent(ctx, ev); err != nil {
			return netmodel.LinkFailoverEvent{}, err
		}
	}
	_ = s.configs.RecordAudit(ctx, actorID, fmt.Sprintf("sdwan.failover scope=%s %s->%s kind=%s", scope, fromID, toID, kind))
	return ev, nil
}
