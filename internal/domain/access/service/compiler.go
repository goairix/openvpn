// Package service implements pure domain services for policy compilation, port rule parsing, and access simulation.
package service

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

type subjectKey struct {
	kind model.SubjectKind
	id   string
}

// NormalizeResource parses an IPv4 address or CIDR into a canonical masked prefix.
func NormalizeResource(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil && address.Is4() {
		return netip.PrefixFrom(address, 32), nil
	}
	if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is4() {
		return prefix.Masked(), nil
	}
	return netip.Prefix{}, accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("invalid IPv4 resource %q", value))
}

// NormalizeResources validates every entry before returning a deduplicated list.
func NormalizeResources(values []string) (valueobject.ResourceAddresses, error) {
	if len(values) == 0 {
		return nil, accesserr.ErrInvalidResource.WithMessage("资源至少需要一个 IPv4 地址或 CIDR")
	}
	result := make(valueobject.ResourceAddresses, 0, len(values))
	for _, value := range values {
		prefix, err := NormalizeResource(value)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(result, prefix) {
			result = append(result, prefix)
		}
	}
	return result, nil
}

// ParsePortRules parses optional L4 rule strings such as "tcp:5432", "tcp:8000-8080",
// "udp:53", or "5432/tcp" into a validated, deduplicated, deterministically sorted slice.
func ParsePortRules(values []string) ([]valueobject.PortRule, error) {
	if len(values) == 0 {
		return nil, nil
	}
	var rules []valueobject.PortRule
	for _, raw := range values {
		token := strings.ToLower(strings.TrimSpace(raw))
		if token == "" {
			continue
		}
		var proto, portSpec string
		switch {
		case strings.Contains(token, ":"):
			parts := strings.SplitN(token, ":", 2)
			proto, portSpec = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		case strings.Contains(token, "/"):
			parts := strings.SplitN(token, "/", 2)
			portSpec, proto = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		default:
			return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("invalid port rule %q (use tcp:5432 or udp:53)", raw))
		}
		if proto != "tcp" && proto != "udp" {
			return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("unsupported protocol %q (expected tcp or udp)", proto))
		}
		if portSpec == "" {
			return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("missing port in rule %q", raw))
		}
		segments := strings.Split(portSpec, ",")
		added := 0
		for _, segment := range segments {
			segment = strings.TrimSpace(segment)
			if segment == "" {
				return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("empty port entry in rule %q", raw))
			}
			var from, to uint16
			if strings.Contains(segment, "-") {
				bounds := strings.SplitN(segment, "-", 2)
				f, err1 := parsePort(bounds[0])
				t, err2 := parsePort(bounds[1])
				if err1 != nil || err2 != nil || f > t {
					return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("invalid port range %q", raw))
				}
				from, to = f, t
			} else {
				p, err := parsePort(segment)
				if err != nil {
					return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("invalid port %q", raw))
				}
				from, to = p, p
			}
			rule := valueobject.PortRule{Protocol: proto, From: from, To: to}
			if !slices.Contains(rules, rule) {
				rules = append(rules, rule)
			}
			added++
		}
		if added == 0 {
			return nil, accesserr.ErrInvalidPortRule.WithMessage(fmt.Sprintf("invalid port rule %q", raw))
		}
	}
	slices.SortFunc(rules, func(a, b valueobject.PortRule) int {
		if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		if a.From != b.From {
			return int(a.From) - int(b.From)
		}
		return int(a.To) - int(b.To)
	})
	return rules, nil
}

func parsePort(raw string) (uint16, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	return uint16(v), nil
}

func indexGrants(input model.CompileInput) (map[subjectKey][]string, error) {
	for department := range input.DepartmentParents {
		if err := walkDepartments(input.DepartmentParents, department, func(string) {}); err != nil {
			return nil, err
		}
	}
	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	granted := make(map[subjectKey][]string)
	validateResource := func(resID string) error {
		addresses, ok := input.Resources[resID]
		if !ok || len(addresses) == 0 {
			return accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("invalid resource %q", resID))
		}
		for _, prefix := range addresses {
			if !prefix.IsValid() || !prefix.Addr().Is4() {
				return accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("invalid resource %q", resID))
			}
		}
		return nil
	}
	for _, grant := range input.Grants {
		if grant.IsExpired(now) {
			continue
		}
		switch grant.Kind {
		case model.UserSubject, model.DepartmentSubject, model.GroupSubject:
		default:
			return nil, accesserr.ErrInvalidSubjectKind.WithMessage(fmt.Sprintf("invalid subject kind %q", grant.Kind))
		}
		key := subjectKey{kind: grant.Kind, id: grant.SubjectID}
		switch grant.TargetKind.Effective() {
		case model.TargetResource:
			if err := validateResource(grant.ResourceID); err != nil {
				return nil, err
			}
			granted[key] = append(granted[key], grant.ResourceID)
		case model.TargetGroup:
			group, ok := input.ResourceGroups[grant.ResourceID]
			if !ok {
				return nil, accesserr.ErrResourceGroupNotFound.WithMessage(fmt.Sprintf("invalid resource group %q", grant.ResourceID))
			}
			for _, resID := range group.ResourceIDs {
				if err := validateResource(resID); err != nil {
					return nil, err
				}
				granted[key] = append(granted[key], resID)
			}
		default:
			return nil, accesserr.ErrInvalidTargetKind.WithMessage(fmt.Sprintf("invalid target kind %q", grant.TargetKind))
		}
	}
	return granted, nil
}

func resourceIDs(granted map[subjectKey][]string, parents map[string]string, user model.PolicyUser) ([]string, error) {
	ids := slices.Clone(granted[subjectKey{model.UserSubject, user.ID}])
	for _, group := range user.Groups {
		ids = append(ids, granted[subjectKey{model.GroupSubject, group}]...)
	}
	for _, department := range user.Departments {
		if err := walkDepartments(parents, department, func(id string) {
			ids = append(ids, granted[subjectKey{model.DepartmentSubject, id}]...)
		}); err != nil {
			return nil, err
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// BuildSnapshot evaluates direct and inherited grants for every enabled credential,
// returning a pure domain PolicySnapshot with zero gateway transport dependency.
func BuildSnapshot(version uint64, input model.CompileInput) (model.PolicySnapshot, error) {
	activeSites := make(map[string]model.SitePolicy)
	protocolEnabled := func(d model.PolicyDevice) bool {
		return d.Protocol.Effective() == valueobject.ProtocolOpenVPN ||
			(d.Protocol == valueobject.ProtocolWireGuard && input.WireGuard != nil && input.WireGuard.Enabled)
	}
	for _, d := range input.Devices {
		if !d.Protocol.Valid() {
			return model.PolicySnapshot{}, accesserr.ErrUnknownProtocol
		}
	}
	for _, d := range input.Devices {
		if d.SiteID != "" && d.Enabled && !d.Pending && !d.Revoked && protocolEnabled(d) {
			site := input.Sites[d.SiteID]
			if site.Enabled && !site.Deleted {
				activeSites[d.SiteID] = model.SitePolicy{
					Mappings:    site.Mappings,
					MappingPort: site.MappingPort,
					Protocol:    d.Protocol,
					AccessMode:  site.AccessMode,
					ID:          site.ID,
					DeviceID:    d.ID,
					TunnelIP:    d.TunnelIP,
					Prefixes:    site.Prefixes,
				}
			}
		}
	}
	granted, err := indexGrants(input)
	if err != nil {
		return model.PolicySnapshot{}, err
	}
	userAccess := make(map[string][]netip.Prefix)
	userPorts := make(map[string][]valueobject.PortDestination)
	userRoutes := make(map[string][]netip.Prefix)
	for _, user := range input.Users {
		if !user.Enabled {
			continue
		}
		ids, err := resourceIDs(granted, input.DepartmentParents, user)
		if err != nil {
			return model.PolicySnapshot{}, err
		}
		destinations := make([]netip.Prefix, 0, len(ids))
		var portRules []valueobject.PortDestination
		allPrefixes := make([]netip.Prefix, 0, len(ids))
		for _, id := range ids {
			if owner := input.ResourceSites[id]; owner != "" {
				site := input.Sites[owner]
				if _, ready := activeSites[owner]; !site.Enabled || site.Deleted || !ready {
					continue
				}
			}
			rules := input.ResourcePorts[id]
			for _, rule := range rules {
				if err := rule.Validate(); err != nil {
					return model.PolicySnapshot{}, accesserr.ErrInvalidPortRule.WithMessageWrap(err.Error(), err)
				}
			}
			for _, real := range input.Resources[id] {
				access, err := input.Sites[input.ResourceSites[id]].AccessPrefix(real)
				if err != nil {
					return model.PolicySnapshot{}, err
				}
				allPrefixes = append(allPrefixes, access)
				if len(rules) == 0 {
					destinations = append(destinations, access)
					continue
				}
				for _, rule := range rules {
					portRules = append(portRules, valueobject.PortDestination{
						Prefix:   access,
						Protocol: rule.Protocol,
						From:     rule.From,
						To:       rule.To,
					})
				}
			}
		}
		compactedL3 := compactPrefixes(destinations)
		filteredL4 := make([]valueobject.PortDestination, 0, len(portRules))
		for _, rule := range portRules {
			if prefixCoveredByAny(rule.Prefix, compactedL3) {
				continue
			}
			filteredL4 = append(filteredL4, rule)
		}
		userAccess[user.ID] = compactedL3
		userPorts[user.ID] = compactPortDestinations(filteredL4)
		userRoutes[user.ID] = compactPrefixes(allPrefixes)
	}
	snapshot := model.PolicySnapshot{
		Version: version,
		NAT:     input.NAT,
	}
	if input.WireGuard != nil {
		snapshot.WireGuard = &model.WireGuardPolicy{Config: *input.WireGuard}
	}
	for _, site := range activeSites {
		snapshot.Sites = append(snapshot.Sites, site)
	}
	slices.SortFunc(snapshot.Sites, func(a, b model.SitePolicy) int { return strings.Compare(a.ID, b.ID) })
	for _, device := range input.Devices {
		if destinations, enabled := userAccess[device.UserID]; device.SiteID == "" &&
			device.Enabled && !device.Pending && !device.Revoked && protocolEnabled(device) && enabled {
			snapshot.Devices = append(snapshot.Devices, model.DevicePolicy{
				Protocol:     device.Protocol,
				TunnelIP:     device.TunnelIP,
				Destinations: destinations,
				PortRules:    userPorts[device.UserID],
			})
		}
	}
	if snapshot.WireGuard != nil && snapshot.WireGuard.Config.Enabled {
		for _, d := range input.Devices {
			if d.Protocol != valueobject.ProtocolWireGuard || !d.Enabled || d.Pending || d.Revoked {
				continue
			}
			peer := model.WireGuardPeer{DeviceID: d.ID, PublicKey: d.PublicKey, TunnelIP: d.TunnelIP}
			if d.SiteID != "" {
				site, ok := activeSites[d.SiteID]
				if !ok {
					continue
				}
				peer.Mappings = site.Mappings
				peer.MappingPort = site.MappingPort
				peer.SiteID = site.ID
				peer.AccessMode = site.AccessMode
				peer.SitePrefixes = site.Prefixes
			} else {
				peer.Destinations = slices.Clone(userRoutes[d.UserID])
				if _, enabled := userAccess[d.UserID]; !enabled {
					continue
				}
			}
			snapshot.WireGuard.Peers = append(snapshot.WireGuard.Peers, peer)
		}
	}
	slices.SortFunc(snapshot.Devices, func(a, b model.DevicePolicy) int { return a.TunnelIP.Compare(b.TunnelIP) })
	return snapshot, nil
}

// UserResourcesAt returns authorized resources evaluated at now without merging distinct resource IDs.
func UserResourcesAt(simCtx model.SimulationContext, user model.SimulationUser, now time.Time) ([]model.AuthorizedResource, error) {
	resources := make([]model.AuthorizedResource, 0)
	if !user.Enabled || user.SourceDisabled || user.Deleted {
		return resources, nil
	}
	grants, err := indexGrants(model.CompileInput{
		Now:               now,
		DepartmentParents: simCtx.DepartmentParents,
		Resources:         simCtx.Resources,
		ResourceGroups:    simCtx.ResourceGroups,
		Grants:            simCtx.Grants,
	})
	if err != nil {
		return nil, err
	}
	ids, err := resourceIDs(grants, simCtx.DepartmentParents, model.PolicyUser{
		ID:          user.ID,
		Departments: user.Departments,
		Groups:      user.Groups,
	})
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if owner := simCtx.ResourceSites[id]; owner != "" {
			site := simCtx.Sites[owner]
			if !site.Enabled || site.Deleted {
				continue
			}
		}
		addresses := simCtx.Resources[id]
		name := simCtx.ResourceNames[id]
		if name == "" {
			name = id
		}
		row := model.AuthorizedResource{
			ID:        id,
			Name:      name,
			Addresses: slices.Clone(addresses),
			Ports:     slices.Clone(simCtx.ResourcePorts[id]),
		}
		if owner := simCtx.ResourceSites[id]; owner != "" {
			site := simCtx.Sites[owner]
			if len(site.Mappings) > 0 {
				row.RealAddresses = slices.Clone(addresses)
				for i, p := range addresses {
					access, err := site.AccessPrefix(p)
					if err != nil {
						return nil, err
					}
					row.Addresses[i] = access
				}
			}
			row.NodeName = site.Name
			row.AccessMode = site.AccessMode.Effective()
		}
		resources = append(resources, row)
	}
	return resources, nil
}

func readySitesFromContext(simCtx model.SimulationContext) map[string]bool {
	ready := make(map[string]bool)
	protocolEnabled := func(d model.PolicyDevice) bool {
		return d.Protocol.Effective() == valueobject.ProtocolOpenVPN ||
			(d.Protocol == valueobject.ProtocolWireGuard && simCtx.WireGuard != nil && simCtx.WireGuard.Enabled)
	}
	for _, d := range simCtx.Devices {
		if d.SiteID != "" && d.Enabled && !d.Pending && !d.Revoked && protocolEnabled(d) {
			site := simCtx.Sites[d.SiteID]
			if site.Enabled && !site.Deleted {
				ready[d.SiteID] = true
			}
		}
	}
	return ready
}

// UserDestinations returns the compacted address union for user evaluated at now.
func UserDestinations(simCtx model.SimulationContext, user model.SimulationUser, now time.Time) ([]netip.Prefix, error) {
	resources, err := UserResourcesAt(simCtx, user, now)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(resources))
	for _, resource := range resources {
		prefixes = append(prefixes, resource.Addresses...)
	}
	return compactPrefixes(prefixes), nil
}

// UserReadyDestinations returns the compacted address union excluding resources bound to unready sites.
func UserReadyDestinations(simCtx model.SimulationContext, user model.SimulationUser, now time.Time) ([]netip.Prefix, error) {
	resources, err := UserResourcesAt(simCtx, user, now)
	if err != nil {
		return nil, err
	}
	ready := readySitesFromContext(simCtx)
	prefixes := make([]netip.Prefix, 0, len(resources))
	for _, resource := range resources {
		if owner := simCtx.ResourceSites[resource.ID]; owner != "" && !ready[owner] {
			continue
		}
		prefixes = append(prefixes, resource.Addresses...)
	}
	return compactPrefixes(prefixes), nil
}

// UserCanAccessDNS reports whether user is authorized to reach every DNS server in dnsIPs via L3 or udp:53.
func UserCanAccessDNS(simCtx model.SimulationContext, user model.SimulationUser, dnsIPs []netip.Addr, now time.Time) bool {
	if len(dnsIPs) == 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	resources, err := UserResourcesAt(simCtx, user, now)
	if err != nil || len(resources) == 0 {
		return false
	}
	ready := readySitesFromContext(simCtx)
	for _, dnsIP := range dnsIPs {
		allowed := false
		for _, res := range resources {
			if owner := simCtx.ResourceSites[res.ID]; owner != "" && !ready[owner] {
				continue
			}
			addrMatched := false
			for _, prefix := range res.Addresses {
				if prefix.Contains(dnsIP) {
					addrMatched = true
					break
				}
			}
			if !addrMatched {
				continue
			}
			if len(res.Ports) == 0 {
				allowed = true
				break
			}
			for _, rule := range res.Ports {
				if rule.Protocol == "udp" && rule.From <= 53 && 53 <= rule.To {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func walkDepartments(parents map[string]string, id string, visit func(string)) error {
	seen := make(map[string]bool)
	for id != "" {
		parent, ok := parents[id]
		if !ok || seen[id] {
			return accesserr.ErrDepartmentCycle.WithMessage(fmt.Sprintf("missing or cyclic department %q", id))
		}
		seen[id] = true
		visit(id)
		id = parent
	}
	return nil
}

func compactPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if comparison := a.Addr().Compare(b.Addr()); comparison != 0 {
			return comparison
		}
		return a.Bits() - b.Bits()
	})
	compacted := prefixes[:0]
	for _, prefix := range prefixes {
		if len(compacted) == 0 || !compacted[len(compacted)-1].Contains(prefix.Addr()) {
			compacted = append(compacted, prefix)
		}
	}
	return compacted
}

func prefixCoveredByAny(target netip.Prefix, allowed []netip.Prefix) bool {
	for _, candidate := range allowed {
		if candidate.Bits() <= target.Bits() && candidate.Contains(target.Addr()) {
			return true
		}
	}
	return false
}

func compactPortDestinations(rules []valueobject.PortDestination) []valueobject.PortDestination {
	if len(rules) == 0 {
		return nil
	}
	slices.SortFunc(rules, func(a, b valueobject.PortDestination) int {
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c
		}
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return a.Prefix.Bits() - b.Prefix.Bits()
		}
		if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		if a.From != b.From {
			return int(a.From) - int(b.From)
		}
		return int(a.To) - int(b.To)
	})
	out := make([]valueobject.PortDestination, 0, len(rules))
	for _, rule := range rules {
		if len(out) > 0 {
			last := &out[len(out)-1]
			if last.Prefix == rule.Prefix && last.Protocol == rule.Protocol && int(rule.From) <= int(last.To)+1 {
				if rule.To > last.To {
					last.To = rule.To
				}
				continue
			}
		}
		out = append(out, rule)
	}
	return out
}
