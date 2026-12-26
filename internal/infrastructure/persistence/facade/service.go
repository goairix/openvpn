// Package application coordinates management transactions independently of the database.
package facade

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// DynamicPolicyInputs supplies live runtime context shared by both normal writes and dynamic reconcile.
type DynamicPolicyInputs struct {
	Now             time.Time
	DeviceEndpoints map[string]netip.Addr
	ActiveStepUp    map[string]time.Time
	ResolvedDomains map[string][]netip.Prefix
	ActiveHASites   map[string]string
	CountryLookup   func(netip.Addr) string
}

// DynamicPolicyProvider resolves live runtime inputs for policy snapshot compilation.
type DynamicPolicyProvider func(ctx context.Context) DynamicPolicyInputs

type dynamicSnapshotStore interface {
	AppendDynamicSnapshot(
		ctx context.Context,
		actor, action string,
		build func(state domain.State, latest domain.Snapshot, nextVersion uint64) (domain.Snapshot, bool, error),
	) (bool, uint64, error)
}

// Service exposes management use cases over a repository.
type Service struct {
	repo domain.Repository

	dynMu       sync.RWMutex
	dynProvider DynamicPolicyProvider
	endpoints   map[string]netip.Addr
}

// New wires the application to a persistence adapter.
func New(repo domain.Repository) *Service { return &Service{repo: repo} }

// SetDynamicProvider installs the shared runtime dynamic context provider used during policy compilation.
func (s *Service) SetDynamicProvider(provider DynamicPolicyProvider) {
	s.dynMu.Lock()
	s.dynProvider = provider
	s.dynMu.Unlock()
}

// UpdateDeviceEndpoints stores the latest gateway-observed device public IP map without holding MutationMu.
func (s *Service) UpdateDeviceEndpoints(endpoints map[string]netip.Addr) {
	cloned := make(map[string]netip.Addr, len(endpoints))
	for k, v := range endpoints {
		if v.IsValid() {
			cloned[k] = v.Unmap()
		}
	}
	s.dynMu.Lock()
	s.endpoints = cloned
	s.dynMu.Unlock()
}

// HasSourceConditionGrants reports whether any active grant in State depends on client public IP / GeoIP.
func (s *Service) HasSourceConditionGrants(ctx context.Context) (bool, error) {
	state, err := s.repo.State(ctx)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC()
	for _, g := range state.Grants {
		if g.IsExpired(now) || g.Condition == nil {
			continue
		}
		if len(g.Condition.AllowedSourceCIDRs) > 0 ||
			len(g.Condition.DeniedSourceCIDRs) > 0 ||
			len(g.Condition.AllowedCountries) > 0 ||
			len(g.Condition.DeniedCountries) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) loadDynamicInputs(ctx context.Context) DynamicPolicyInputs {
	s.dynMu.RLock()
	provider := s.dynProvider
	endpoints := s.endpoints
	s.dynMu.RUnlock()

	var inputs DynamicPolicyInputs
	if provider != nil {
		inputs = provider(ctx)
	}
	if inputs.Now.IsZero() {
		inputs.Now = time.Now().UTC()
	}
	if len(inputs.DeviceEndpoints) == 0 && len(endpoints) > 0 {
		inputs.DeviceEndpoints = endpoints
	}
	return inputs
}

func compileStateSnapshot(state domain.State, version uint64, inputs DynamicPolicyInputs) (domain.Snapshot, error) {
	users := make([]policy.User, 0, len(state.Users))
	for _, user := range state.Users {
		membership := state.Memberships[user.ID]
		users = append(users, policy.User{
			ID:          user.ID,
			Enabled:     user.Enabled && !user.Deleted && !user.SourceDisabled,
			Departments: membership.Departments,
			Groups:      membership.Groups,
		})
	}
	var ovpnNet, ovpnNetV6 netip.Prefix
	if state.Instance != nil {
		ovpnNet = state.Instance.TunnelNetwork
		ovpnNetV6 = state.Instance.TunnelNetworkV6
	}
	snapshot, err := policy.BuildSnapshot(version, policy.State{
		Now:                    inputs.Now,
		OpenVPNTunnelNetwork:   ovpnNet,
		OpenVPNTunnelNetworkV6: ovpnNetV6,
		WireGuard:              state.WireGuard,
		QoS:                    state.QoS,
		ExitNode:               state.ExitNode,
		SiteRoutes:             state.SiteRoutes,
		ActiveHASites:          inputs.ActiveHASites,
		Users:                  users,
		Devices:                state.Devices,
		DepartmentParents:      state.DepartmentParents,
		Resources:              state.Resources,
		ResourceDomains:        state.ResourceDomains,
		ResourcePorts:          state.ResourcePorts,
		ResourceGroups:         state.ResourceGroups,
		ResourceMetadata:       state.ResourceMetadata,
		ResolvedDomains:        inputs.ResolvedDomains,
		Grants:                 state.Grants,
		Sites:                  state.Sites,
		ResourceSites:          state.ResourceSites,
		DeviceEndpoints:        inputs.DeviceEndpoints,
		CountryLookup:          inputs.CountryLookup,
		GlobalRequireStepUp:    state.SecurityPolicy.DataPlaneReAuthHours > 0,
		ActiveStepUp:           inputs.ActiveStepUp,
	})
	snapshot.NAT = state.Instance != nil && state.Instance.Forwarding == "nat"
	if state.FlowAudit != nil && (state.FlowAudit.Mode == "deny" || state.FlowAudit.Mode == "all") {
		snapshot.FlowAuditMode = state.FlowAudit.Mode
	}
	if state.DNSProxy != nil && state.DNSProxy.Enabled {
		port := state.DNSProxy.ListenPort
		if port == 0 {
			port = 53
		}
		var gateways []netip.Addr
		if state.Instance != nil {
			if state.Instance.TunnelNetwork.IsValid() {
				gateways = append(gateways, state.Instance.TunnelNetwork.Addr().Next())
			}
			if state.Instance.TunnelNetworkV6.IsValid() {
				if gw6, ok := valueobject.TunnelGatewayIPv6(state.Instance.TunnelNetworkV6); ok {
					gateways = append(gateways, gw6)
				}
			}
		}
		if state.WireGuard != nil && state.WireGuard.Enabled {
			if state.WireGuard.TunnelNetwork.IsValid() {
				gateways = append(gateways, state.WireGuard.TunnelNetwork.Addr().Next())
			}
			if state.WireGuard.TunnelNetworkV6.IsValid() {
				if gw6, ok := valueobject.TunnelGatewayIPv6(state.WireGuard.TunnelNetworkV6); ok {
					gateways = append(gateways, gw6)
				}
			}
		}
		snapshot.DNSProxy = &domain.DNSProxyPolicy{
			Enabled:              true,
			ListenPort:           port,
			Upstreams:            slices.Clone(state.DNSProxy.Upstreams),
			PrivateDomains:       slices.Clone(state.DNSProxy.PrivateDomains),
			EnforceAuthorization: state.DNSProxy.EnforceAuthorization,
			TunnelGateways:       gateways,
		}
	}
	if state.IPsec != nil && state.IPsec.Enabled {
		cp := *state.IPsec
		cp.DNS = slices.Clone(cp.DNS)
		cp.DNSDomains = slices.Clone(cp.DNSDomains)
		snapshot.IPsec = &domain.IPsecPolicy{Config: cp}
	}
	if targets := compileZTNATargets(state, inputs); len(targets) > 0 {
		snapshot.ZTNATargets = targets
	}
	if state.SNIMux != nil && state.SNIMux.Enabled {
		var routes []domain.TLSPassthroughRoute
		for _, rt := range state.TLSPassthroughRoutes {
			if !rt.Enabled {
				continue
			}
			cp := rt
			cp.AllowedCIDRs = slices.Clone(rt.AllowedCIDRs)
			routes = append(routes, cp)
		}
		snapshot.EdgeMux = &domain.EdgeMuxPolicy{
			Enabled:             true,
			DeployMode:          state.SNIMux.DeployMode,
			HandshakeTimeoutSec: state.SNIMux.HandshakeTimeoutSec,
			MaxHelloBytes:       state.SNIMux.MaxHelloBytes,
			LocalWSTunnelAddr:   state.SNIMux.LocalWSTunnelAddr,
			LocalOpenVPNAddr:    state.SNIMux.LocalOpenVPNAddr,
			Routes:              routes,
		}
	}
	var meshCIDRV4 netip.Prefix
	if state.MeshBackbone != nil && state.MeshBackbone.Enabled {
		c4, _ := netip.ParsePrefix(state.MeshBackbone.CIDRV4)
		c6, _ := netip.ParsePrefix(state.MeshBackbone.CIDRV6)
		meshCIDRV4 = c4
		snapshot.MeshBackbone = &domain.MeshBackbonePolicy{
			Enabled:    true,
			ListenPort: state.MeshBackbone.ListenPort,
			MTU:        state.MeshBackbone.MTU,
			CIDRV4:     c4,
			CIDRV6:     c6,
			LocalIP:    deterministicMeshIPv4(c4, "default"),
			LocalIPv6:  deterministicMeshIPv6(c6, "default"),
		}
	}
	if pbr := compilePBRPolicy(state, snapshot.Devices, meshCIDRV4); pbr != nil {
		snapshot.PBR = pbr
	}
	return snapshot, err
}

func deterministicMeshIPv4(basePrefix netip.Prefix, gatewayID string) netip.Addr {
	if !basePrefix.IsValid() || !basePrefix.Addr().Is4() {
		return netip.Addr{}
	}
	hostBits := 32 - basePrefix.Bits()
	if hostBits < 2 {
		return netip.Addr{}
	}
	if gatewayID == "" || gatewayID == "default" {
		return basePrefix.Masked().Addr().Next()
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(gatewayID))
	span := uint32(1)<<hostBits - 3
	if span < 1 {
		span = 1
	}
	offset := 2 + (h.Sum32() % span)
	b := basePrefix.Masked().Addr().As4()
	val := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	val += offset
	return netip.AddrFrom4([4]byte{byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)})
}

func deterministicMeshIPv6(basePrefix netip.Prefix, gatewayID string) netip.Addr {
	if !basePrefix.IsValid() || !basePrefix.Addr().Is6() {
		return netip.Addr{}
	}
	if gatewayID == "" || gatewayID == "default" {
		return basePrefix.Masked().Addr().Next()
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(gatewayID))
	b := basePrefix.Masked().Addr().As16()
	id := 2 + (h.Sum32() % 65000)
	b[14] = byte(id >> 8)
	b[15] = byte(id)
	return netip.AddrFrom16(b)
}

func compilePBRPolicy(state domain.State, snapshotDevices []domain.DevicePolicy, meshCIDRV4 netip.Prefix) *domain.PBRPolicy {
	if len(state.EgressRules) == 0 {
		return nil
	}
	exitByID := make(map[string]domain.ExitProfile, len(state.ExitProfiles))
	for _, ep := range state.ExitProfiles {
		if ep.Enabled {
			exitByID[ep.ID] = ep
		}
	}

	rules := append([]domain.EgressRouteRule(nil), state.EgressRules...)
	slices.SortFunc(rules, func(a, b domain.EgressRouteRule) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		return strings.Compare(a.ID, b.ID)
	})

	exits := make([]domain.PBRExitTarget, 0, len(rules))
	for idx, rule := range rules {
		if !rule.Enabled {
			continue
		}
		var srcV4, srcV6 []netip.Addr
		if len(rule.Users) > 0 || len(rule.Departments) > 0 || len(rule.Groups) > 0 {
			srcV4, srcV6 = resolveRuleDeviceIPs(state, snapshotDevices, rule.Users, rule.Departments, rule.Groups)
			if len(srcV4) == 0 && len(srcV6) == 0 {
				continue
			}
		}

		var target domain.PBRExitTarget
		switch rule.Action {
		case "exit_profile":
			ep, ok := exitByID[rule.ExitProfileID]
			if !ok || ep.FWMark == 0 {
				continue
			}
			var viaMesh netip.Addr
			if meshCIDRV4.IsValid() && ep.GatewayID != "" && ep.GatewayID != "default" {
				viaMesh = deterministicMeshIPv4(meshCIDRV4, ep.GatewayID)
			}
			target = domain.PBRExitTarget{
				ID:           ep.ID,
				SetKey:       fmt.Sprintf("r%d_%x", idx, ep.FWMark),
				FWMark:       ep.FWMark,
				RouteTableID: ep.RouteTableID,
				ViaMeshIP:    viaMesh,
				ProbeTarget:  ep.ProbeTarget,
				SrcV4:        srcV4,
				SrcV6:        srcV6,
			}
		case "direct":
			target = domain.PBRExitTarget{
				ID:     "__direct__",
				SetKey: fmt.Sprintf("r%d_direct", idx),
				Direct: true,
				SrcV4:  srcV4,
				SrcV6:  srcV6,
			}
		case "block":
			target = domain.PBRExitTarget{
				ID:     "__block__",
				SetKey: fmt.Sprintf("r%d_1ff", idx),
				FWMark: 0x1ff,
				Block:  true,
				SrcV4:  srcV4,
				SrcV6:  srcV6,
			}
		default:
			continue
		}

		switch rule.MatchType {
		case "cidr":
			for _, raw := range rule.MatchValues {
				if p, err := netip.ParsePrefix(raw); err == nil {
					if p.Addr().Is4() {
						target.StaticCIDRsV4 = append(target.StaticCIDRsV4, p.Masked())
					} else if p.Addr().Is6() {
						target.StaticCIDRsV6 = append(target.StaticCIDRsV6, p.Masked())
					}
				}
			}
		case "domain_suffix":
			target.DomainSuffix = append(target.DomainSuffix, rule.MatchValues...)
		case "default":
			target.StaticCIDRsV4 = append(target.StaticCIDRsV4, netip.MustParsePrefix("0.0.0.0/0"))
			target.StaticCIDRsV6 = append(target.StaticCIDRsV6, netip.MustParsePrefix("::/0"))
		default:
			continue
		}
		if len(target.StaticCIDRsV4) == 0 && len(target.StaticCIDRsV6) == 0 && len(target.DomainSuffix) == 0 {
			continue
		}
		exits = append(exits, target)
	}
	if len(exits) == 0 {
		return nil
	}
	return &domain.PBRPolicy{Enabled: true, Exits: exits}
}

func resolveRuleDeviceIPs(state domain.State, snapshotDevices []domain.DevicePolicy, users, departments, groups []string) ([]netip.Addr, []netip.Addr) {
	matchedUsers := make(map[string]bool)
	for _, u := range state.Users {
		if !u.Enabled {
			continue
		}
		if slices.Contains(users, u.ID) {
			matchedUsers[u.ID] = true
			continue
		}
		mem := state.Memberships[u.ID]
		matched := false
		for _, g := range mem.Groups {
			if slices.Contains(groups, g) {
				matched = true
				break
			}
		}
		if !matched && len(departments) > 0 {
			for _, dept := range mem.Departments {
				cur := dept
				seen := make(map[string]bool)
				for cur != "" && !seen[cur] {
					seen[cur] = true
					if slices.Contains(departments, cur) {
						matched = true
						break
					}
					cur = state.DepartmentParents[cur]
				}
				if matched {
					break
				}
			}
		}
		if matched {
			matchedUsers[u.ID] = true
		}
	}
	v6ByV4 := make(map[netip.Addr]netip.Addr, len(snapshotDevices))
	for _, dp := range snapshotDevices {
		if dp.TunnelIP.IsValid() && dp.TunnelIPv6.IsValid() {
			v6ByV4[dp.TunnelIP] = dp.TunnelIPv6
		}
	}
	var v4, v6 []netip.Addr
	for _, dev := range state.Devices {
		if !dev.Enabled || !matchedUsers[dev.UserID] {
			continue
		}
		if dev.TunnelIP.IsValid() && dev.TunnelIP.Is4() {
			v4 = append(v4, dev.TunnelIP)
			if ip6, ok := v6ByV4[dev.TunnelIP]; ok {
				v6 = append(v6, ip6)
			}
		}
	}
	return v4, v6
}

func isSafeZTNATargetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

// compileZTNATargets derives least-privilege TCP egress targets for enabled Clientless ZTNA apps
// so gateway-local reverse proxy traffic can traverse managed VPN interfaces through vpn_output/vpn_input.
func compileZTNATargets(state domain.State, inputs DynamicPolicyInputs) []domain.ZTNATargetPolicy {
	if len(state.ZTNAApps) == 0 {
		return nil
	}
	var targets []domain.ZTNATargetPolicy
	addPrefix := func(pfx netip.Prefix, port uint16) {
		if !pfx.IsValid() || pfx.Bits() == 0 || !isSafeZTNATargetIP(pfx.Addr()) {
			return
		}
		targets = append(targets, domain.ZTNATargetPolicy{Prefix: pfx.Masked(), Port: port})
	}
	for _, app := range state.ZTNAApps {
		if !app.Enabled {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(app.UpstreamURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		port := uint16(80)
		if u.Scheme == "https" {
			port = 443
		}
		if rawPort := strings.TrimSpace(u.Port()); rawPort != "" {
			p, err := strconv.ParseUint(rawPort, 10, 16)
			if err != nil || p == 0 {
				continue
			}
			port = uint16(p)
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			if isSafeZTNATargetIP(ip) {
				targets = append(targets, domain.ZTNATargetPolicy{
					Prefix: netip.PrefixFrom(ip, ip.BitLen()),
					Port:   port,
				})
			}
			continue
		}
		trimmedHost := strings.TrimSuffix(host, ".")
		for _, pfx := range inputs.ResolvedDomains[trimmedHost] {
			addPrefix(pfx, port)
		}
		for _, pfx := range state.Resources[app.ResourceID] {
			addPrefix(pfx, port)
		}
		for _, dom := range state.ResourceDomains[app.ResourceID] {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
			for _, pfx := range inputs.ResolvedDomains[norm] {
				addPrefix(pfx, port)
			}
		}
	}
	return targets
}

// SyncDynamicPolicy recompiles the desired policy with live dynamic inputs and persists a new version
// ONLY when the normalized content digest differs from the latest persisted snapshot.
func (s *Service) SyncDynamicPolicy(ctx context.Context, actor, reason string) (bool, uint64, error) {
	ds, ok := s.repo.(dynamicSnapshotStore)
	if !ok {
		return false, 0, nil
	}
	inputs := s.loadDynamicInputs(ctx)
	action := "policy.dynamic.sync"
	if strings.TrimSpace(reason) != "" {
		action += " reason=" + strings.TrimSpace(reason)
	}
	return ds.AppendDynamicSnapshot(ctx, actor, action, func(state domain.State, latest domain.Snapshot, nextVersion uint64) (domain.Snapshot, bool, error) {
		cand, err := compileStateSnapshot(state, nextVersion, inputs)
		if err != nil {
			return domain.Snapshot{}, false, err
		}
		candCmp := cand
		candCmp.Version = 1
		latestCmp := latest
		latestCmp.Version = 1
		candDigest, err := firewall.SnapshotDigest(candCmp)
		if err != nil {
			return domain.Snapshot{}, false, err
		}
		latestDigest, err := firewall.SnapshotDigest(latestCmp)
		if err != nil {
			// Latest snapshot unreadable/bootstrap -> force sync.
			return cand, true, nil
		}
		if latest.Version > 0 && candDigest == latestDigest {
			return latest, false, nil
		}
		return cand, true, nil
	})
}

// SessionStore exposes the repository's durable session backend when supported.
func (s *Service) SessionStore() domain.SessionStore {
	ss, _ := s.repo.(domain.SessionStore)
	return ss
}

// MFAStore exposes the repository's durable MFA backend when supported.
func (s *Service) MFAStore() domain.MFAStore {
	ms, _ := s.repo.(domain.MFAStore)
	return ms
}

// SessionHistoryStore exposes the repository's durable session history backend when supported.
func (s *Service) SessionHistoryStore() domain.SessionHistoryStore {
	hs, _ := s.repo.(domain.SessionHistoryStore)
	return hs
}

func (s *Service) State(ctx context.Context) (domain.State, error)     { return s.repo.State(ctx) }
func (s *Service) Latest(ctx context.Context) (domain.Snapshot, error) { return s.repo.Latest(ctx) }
func (s *Service) Policy(ctx context.Context, version uint64) (domain.Snapshot, error) {
	return s.repo.Policy(ctx, version)
}
func (s *Service) Audit(ctx context.Context) ([]domain.Event, error) { return s.repo.Audit(ctx) }
func (s *Service) AuditPage(ctx context.Context, page, pageSize int) ([]domain.Event, int, error) {
	if pager, ok := s.repo.(interface {
		AuditPage(context.Context, int, int) ([]domain.Event, int, error)
	}); ok {
		return pager.AuditPage(ctx, page, pageSize)
	}
	events, err := s.repo.Audit(ctx)
	if err != nil {
		return nil, 0, err
	}
	total := len(events)
	if total == 0 || page < 1 || pageSize < 1 || page-1 > (total-1)/pageSize {
		return []domain.Event{}, total, nil
	}
	start := (page - 1) * pageSize
	end := min(start+pageSize, total)
	out := make([]domain.Event, 0, end-start)
	for i := total - 1 - start; i >= total-end; i-- {
		out = append(out, events[i])
	}
	return out, total, nil
}
func (s *Service) AuditRecent(ctx context.Context, limit int) ([]domain.Event, error) {
	if recent, ok := s.repo.(interface {
		AuditRecent(context.Context, int) ([]domain.Event, error)
	}); ok {
		return recent.AuditRecent(ctx, limit)
	}
	events, err := s.repo.Audit(ctx)
	if err != nil || limit <= 0 || len(events) <= limit {
		return events, err
	}
	return events[len(events)-limit:], nil
}
func (s *Service) AuditQuery(ctx context.Context, filter domain.AuditFilter) ([]domain.Event, int, error) {
	if querier, ok := s.repo.(interface {
		AuditQuery(context.Context, domain.AuditFilter) ([]domain.Event, int, error)
	}); ok {
		return querier.AuditQuery(ctx, filter)
	}
	events, err := s.repo.Audit(ctx)
	if err != nil {
		return nil, 0, err
	}
	out := make([]domain.Event, 0, len(events))
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if filter.Actor != "" && ev.Actor != filter.Actor {
			continue
		}
		if filter.ActionPrefix != "" && !strings.HasPrefix(strings.ToLower(ev.Action), strings.ToLower(filter.ActionPrefix)) {
			continue
		}
		out = append(out, ev)
	}
	total := len(out)
	if filter.Offset >= total {
		return []domain.Event{}, total, nil
	}
	out = out[max(filter.Offset, 0):]
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, total, nil
}
func (s *Service) PrunePolicies(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error) {
	if pruner, ok := s.repo.(interface {
		PrunePolicies(context.Context, int, uint64) (int64, error)
	}); ok {
		return pruner.PrunePolicies(ctx, keepRecent, keepVersion)
	}
	return 0, nil
}
func (s *Service) Record(ctx context.Context, actor, action string) error {
	return s.repo.Record(ctx, actor, action)
}

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)

// Update applies a business mutation and generates the corresponding desired policy.
func (s *Service) Update(ctx context.Context, actor, action string, mutate func(*domain.State) error) error {
	inputs := s.loadDynamicInputs(ctx)
	return s.repo.Commit(ctx, actor, action, func(state *domain.State, version uint64) (domain.Snapshot, error) {
		if err := mutate(state); err != nil {
			return domain.Snapshot{}, err
		}
		if err := state.ValidateVPNs(); err != nil {
			return domain.Snapshot{}, err
		}
		return compileStateSnapshot(*state, version, inputs)
	})
}

// CreateLocalUser saves an enabled local identity.
func (s *Service) CreateLocalUser(ctx context.Context, username, displayName string) (domain.User, error) {
	username, displayName = strings.TrimSpace(username), strings.TrimSpace(displayName)
	if !usernamePattern.MatchString(username) || displayName == "" || len(displayName) > 256 {
		return domain.User{}, fmt.Errorf("invalid username or display name")
	}
	user := domain.User{ID: "local:" + strings.ToLower(username), Username: username, DisplayName: displayName, Enabled: true}
	err := s.Update(ctx, "admin", "local-user.create "+user.ID, func(state *domain.State) error {
		for _, existing := range state.Users {
			if existing.ID == user.ID {
				return fmt.Errorf("local username already exists")
			}
		}
		state.Users = append(state.Users, user)
		return nil
	})
	if err != nil {
		return domain.User{}, err
	}
	return user, nil
}
