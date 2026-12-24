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

// NormalizeResource parses an IPv4 or IPv6 address or CIDR into a canonical masked prefix.
func NormalizeResource(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		if address.Is4() {
			return netip.PrefixFrom(address, 32), nil
		}
		if address.Is6() && !address.IsUnspecified() && !address.IsMulticast() && !address.IsLinkLocalUnicast() && !address.IsLoopback() {
			return netip.PrefixFrom(address, 128), nil
		}
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		prefix = prefix.Masked()
		if prefix.Addr().Is4() {
			return prefix, nil
		}
		if prefix.Addr().Is6() && prefix.Bits() > 0 && !prefix.Addr().IsUnspecified() && !prefix.Addr().IsMulticast() && !prefix.Addr().IsLinkLocalUnicast() && !prefix.Addr().IsLoopback() {
			return prefix, nil
		}
	}
	return netip.Prefix{}, accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("invalid IPv4/IPv6 resource %q", value))
}

// NormalizeResources validates every entry before returning a deduplicated list.
func NormalizeResources(values []string) (valueobject.ResourceAddresses, error) {
	if len(values) == 0 {
		return nil, accesserr.ErrInvalidResource.WithMessage("资源至少需要一个 IPv4/IPv6 地址或 CIDR")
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

type grantedResourceEntry struct {
	resourceID    string
	condition     *model.AccessCondition
	requireStepUp bool
}

func indexGrantEntries(input model.CompileInput) (map[subjectKey][]grantedResourceEntry, error) {
	for department := range input.DepartmentParents {
		if err := walkDepartments(input.DepartmentParents, department, func(string) {}); err != nil {
			return nil, err
		}
	}
	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	granted := make(map[subjectKey][]grantedResourceEntry)
	validateResource := func(resID string) error {
		addresses, ok := input.Resources[resID]
		domains := input.ResourceDomains[resID]
		if (!ok || len(addresses) == 0) && len(domains) == 0 {
			return accesserr.ErrInvalidResource.WithMessage(fmt.Sprintf("invalid resource %q", resID))
		}
		for _, prefix := range addresses {
			if !prefix.IsValid() || (!prefix.Addr().Is4() && !prefix.Addr().Is6()) {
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
			reqStepUp := input.GlobalRequireStepUp || input.ResourceMetadata[grant.ResourceID].RequireStepUp
			granted[key] = append(granted[key], grantedResourceEntry{
				resourceID:    grant.ResourceID,
				condition:     grant.Condition,
				requireStepUp: reqStepUp,
			})
		case model.TargetGroup:
			group, ok := input.ResourceGroups[grant.ResourceID]
			if !ok {
				return nil, accesserr.ErrResourceGroupNotFound.WithMessage(fmt.Sprintf("invalid resource group %q", grant.ResourceID))
			}
			for _, resID := range group.ResourceIDs {
				if err := validateResource(resID); err != nil {
					return nil, err
				}
				reqStepUp := input.GlobalRequireStepUp || group.RequireStepUp || input.ResourceMetadata[resID].RequireStepUp
				granted[key] = append(granted[key], grantedResourceEntry{
					resourceID:    resID,
					condition:     grant.Condition,
					requireStepUp: reqStepUp,
				})
			}
		default:
			return nil, accesserr.ErrInvalidTargetKind.WithMessage(fmt.Sprintf("invalid target kind %q", grant.TargetKind))
		}
	}
	return granted, nil
}

func userGrantEntries(granted map[subjectKey][]grantedResourceEntry, parents map[string]string, user model.PolicyUser) ([]grantedResourceEntry, error) {
	entries := slices.Clone(granted[subjectKey{model.UserSubject, user.ID}])
	for _, group := range user.Groups {
		entries = append(entries, granted[subjectKey{model.GroupSubject, group}]...)
	}
	for _, department := range user.Departments {
		if err := walkDepartments(parents, department, func(id string) {
			entries = append(entries, granted[subjectKey{model.DepartmentSubject, id}]...)
		}); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

func distinctResourceIDs(entries []grantedResourceEntry) []string {
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.resourceID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func effectiveResourcePrefixes(
	resID string,
	static map[string]valueobject.ResourceAddresses,
	domains map[string][]string,
	resolved map[string][]netip.Prefix,
	siteID string,
	site model.SiteView,
) []netip.Prefix {
	out := slices.Clone(static[resID])
	for _, dom := range domains[resID] {
		for _, p := range resolved[dom] {
			if !p.IsValid() || (!p.Addr().Is4() && !p.Addr().Is6()) {
				continue
			}
			// If bound to a site, restrict dynamically resolved IPs to the site's declared prefixes.
			if siteID != "" {
				allowed := false
				if site.AccessMode.Effective() == model.SiteAccessTunnel {
					allowed = site.TunnelAddress.IsValid() && p == netip.PrefixFrom(site.TunnelAddress, 32)
				} else {
					for _, sp := range site.Prefixes {
						if sp.Bits() <= p.Bits() && sp.Contains(p.Addr()) {
							allowed = true
							break
						}
					}
				}
				if !allowed {
					continue
				}
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func compileResourceIDsForPolicy(
	ids []string,
	input model.CompileInput,
	activeSites map[string]model.SitePolicy,
) ([]netip.Prefix, []valueobject.PortDestination, []netip.Prefix, []netip.Prefix, error) {
	destinations := make([]netip.Prefix, 0, len(ids))
	var portRules []valueobject.PortDestination
	var icmpDests []netip.Prefix
	allPrefixes := make([]netip.Prefix, 0, len(ids))
	for _, id := range ids {
		siteID := input.ResourceSites[id]
		site := input.Sites[siteID]
		if siteID != "" {
			if site.HAGroupID != "" {
				// Route resources attached to any HA member through the group's currently elected Active site.
				resolved := false
				for activeID, activePolicy := range activeSites {
					if input.Sites[activeID].HAGroupID == site.HAGroupID {
						siteID = activePolicy.ID
						site = input.Sites[activeID]
						resolved = true
						break
					}
				}
				if !resolved {
					continue
				}
			}
			if _, ready := activeSites[siteID]; !site.Enabled || site.Deleted || !ready {
				continue
			}
		}
		rules := input.ResourcePorts[id]
		for _, rule := range rules {
			if err := rule.Validate(); err != nil {
				return nil, nil, nil, nil, accesserr.ErrInvalidPortRule.WithMessageWrap(err.Error(), err)
			}
		}
		allowICMP := input.ResourceMetadata[id].AllowICMP
		for _, real := range effectiveResourcePrefixes(id, input.Resources, input.ResourceDomains, input.ResolvedDomains, siteID, site) {
			access, err := site.AccessPrefix(real)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			allPrefixes = append(allPrefixes, access)
			if len(rules) == 0 {
				destinations = append(destinations, access)
				continue
			}
			if allowICMP {
				icmpDests = append(icmpDests, access)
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
	var filteredICMP []netip.Prefix
	for _, p := range compactPrefixes(icmpDests) {
		if prefixCoveredByAny(p, compactedL3) {
			continue
		}
		filteredICMP = append(filteredICMP, p)
	}
	return compactedL3, compactPortDestinations(filteredL4), filteredICMP, compactPrefixes(allPrefixes), nil
}

// BuildSnapshot evaluates direct and inherited grants (including dynamic conditions) for every enabled credential,
// returning a pure domain PolicySnapshot with zero gateway transport dependency.
func BuildSnapshot(version uint64, input model.CompileInput) (model.PolicySnapshot, error) {
	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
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
	haCandidates := make(map[string][]model.SitePolicy)
	for _, d := range input.Devices {
		if d.SiteID != "" && d.Enabled && !d.Pending && !d.Revoked && protocolEnabled(d) {
			site := input.Sites[d.SiteID]
			if site.Enabled && !site.Deleted {
				sp := model.SitePolicy{
					Mappings:    site.Mappings,
					MappingPort: site.MappingPort,
					Protocol:    d.Protocol,
					AccessMode:  site.AccessMode,
					ID:          site.ID,
					DeviceID:    d.ID,
					TunnelIP:    d.TunnelIP,
					Prefixes:    site.Prefixes,
				}
				if site.HAGroupID != "" {
					haCandidates[site.HAGroupID] = append(haCandidates[site.HAGroupID], sp)
				} else {
					activeSites[d.SiteID] = sp
				}
			}
		}
	}
	for gid, members := range haCandidates {
		slices.SortFunc(members, func(a, b model.SitePolicy) int {
			pa, pb := input.Sites[a.ID].HAPriority, input.Sites[b.ID].HAPriority
			if pa <= 0 {
				pa = 100
			}
			if pb <= 0 {
				pb = 100
			}
			if pa != pb {
				return pa - pb
			}
			return strings.Compare(a.ID, b.ID)
		})
		chosen := members[0]
		if preferred := input.ActiveHASites[gid]; preferred != "" {
			for _, m := range members {
				if m.ID == preferred {
					chosen = m
					break
				}
			}
		}
		activeSites[chosen.ID] = chosen
	}
	granted, err := indexGrantEntries(input)
	if err != nil {
		return model.PolicySnapshot{}, err
	}

	type compiledAccess struct {
		l3      []netip.Prefix
		l4      []valueobject.PortDestination
		icmp    []netip.Prefix
		domains []string
		routes  []netip.Prefix
	}
	userEntries := make(map[string][]grantedResourceEntry, len(input.Users))
	userBaseAccess := make(map[string]compiledAccess, len(input.Users))
	userHasSourceCond := make(map[string]bool, len(input.Users))
	userExitAllowed := make(map[string]bool, len(input.Users))
	for _, user := range input.Users {
		if !user.Enabled {
			continue
		}
		if userAllowsExitNode(input.ExitNode, input.DepartmentParents, user) {
			userExitAllowed[user.ID] = true
		}
		entries, err := userGrantEntries(granted, input.DepartmentParents, user)
		if err != nil {
			return model.PolicySnapshot{}, err
		}
		userEntries[user.ID] = entries

		// Routes stay stable across temporary conditions so clients do not churn routes;
		// nftables DevicePolicy enforces the active condition set packet-by-packet.
		_, _, _, allRoutes, err := compileResourceIDsForPolicy(distinctResourceIDs(entries), input, activeSites)
		if err != nil {
			return model.PolicySnapshot{}, err
		}

		needsPerDevice := false
		for _, e := range entries {
			if e.condition != nil && e.condition.RequiresSourceIP() {
				needsPerDevice = true
				break
			}
		}
		userHasSourceCond[user.ID] = needsPerDevice
		if !needsPerDevice {
			stepUpActive := input.ActiveStepUp[user.ID].After(now)
			activeIDs := make([]string, 0, len(entries))
			for _, e := range entries {
				if e.requireStepUp && !stepUpActive {
					continue
				}
				if ok, _ := EvaluateCondition(e.condition, now, netip.Addr{}, input.CountryLookup); ok {
					activeIDs = append(activeIDs, e.resourceID)
				}
			}
			slices.Sort(activeIDs)
			activeIDs = slices.Compact(activeIDs)
			l3, l4, icmp, _, err := compileResourceIDsForPolicy(activeIDs, input, activeSites)
			if err != nil {
				return model.PolicySnapshot{}, err
			}
			userBaseAccess[user.ID] = compiledAccess{l3: l3, l4: l4, icmp: icmp, domains: collectResourceDomains(activeIDs, input.ResourceDomains), routes: allRoutes}
		} else {
			userBaseAccess[user.ID] = compiledAccess{routes: allRoutes}
		}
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
	for _, sr := range input.SiteRoutes {
		if !sr.Enabled || sr.SourceSiteID == "" || sr.DestSiteID == "" || sr.SourceSiteID == sr.DestSiteID {
			continue
		}
		srcSite, ok1 := activeSites[sr.SourceSiteID]
		dstSite, ok2 := activeSites[sr.DestSiteID]
		if !ok1 || !ok2 {
			continue
		}
		if len(srcSite.Prefixes) == 0 && len(srcSite.Mappings) == 0 {
			continue
		}
		if len(dstSite.Prefixes) == 0 && len(dstSite.Mappings) == 0 {
			continue
		}
		snapshot.SiteRoutes = append(snapshot.SiteRoutes, model.SiteRoutePolicy{
			ID:            sr.ID,
			SourceSiteID:  sr.SourceSiteID,
			DestSiteID:    sr.DestSiteID,
			Ports:         slices.Clone(sr.Ports),
			Bidirectional: sr.Bidirectional,
		})
	}
	slices.SortFunc(snapshot.SiteRoutes, func(a, b model.SiteRoutePolicy) int { return strings.Compare(a.ID, b.ID) })
	for _, device := range input.Devices {
		base, enabled := userBaseAccess[device.UserID]
		if device.SiteID != "" || !device.Enabled || device.Pending || device.Revoked || !protocolEnabled(device) || !enabled {
			continue
		}
		l3, l4, icmp, allowedDomains := base.l3, base.l4, base.icmp, base.domains
		if userHasSourceCond[device.UserID] {
			endpoint := input.DeviceEndpoints[device.ID]
			entries := userEntries[device.UserID]
			stepUpActive := input.ActiveStepUp[device.UserID].After(now)
			activeIDs := make([]string, 0, len(entries))
			for _, e := range entries {
				if e.requireStepUp && !stepUpActive {
					continue
				}
				if ok, _ := EvaluateCondition(e.condition, now, endpoint, input.CountryLookup); ok {
					activeIDs = append(activeIDs, e.resourceID)
				}
			}
			slices.Sort(activeIDs)
			activeIDs = slices.Compact(activeIDs)
			var err error
			l3, l4, icmp, _, err = compileResourceIDsForPolicy(activeIDs, input, activeSites)
			if err != nil {
				return model.PolicySnapshot{}, err
			}
			allowedDomains = collectResourceDomains(activeIDs, input.ResourceDomains)
		}
		var downKbps, upKbps uint32
		if input.QoS != nil && input.QoS.Enabled {
			if ov, ok := input.QoS.UserOverrides[device.UserID]; ok {
				downKbps, upKbps = ov.DownlinkKbps, ov.UplinkKbps
			} else if input.QoS.DefaultLimit != nil {
				downKbps, upKbps = input.QoS.DefaultLimit.DownlinkKbps, input.QoS.DefaultLimit.UplinkKbps
			}
		}
		var tunnelIPv6 netip.Addr
		switch device.Protocol.Effective() {
		case valueobject.ProtocolWireGuard:
			if input.WireGuard != nil {
				tunnelIPv6, _ = valueobject.DeriveTunnelIPv6(input.WireGuard.TunnelNetworkV6, input.WireGuard.TunnelNetwork, device.TunnelIP)
			}
		default:
			tunnelIPv6, _ = valueobject.DeriveTunnelIPv6(input.OpenVPNTunnelNetworkV6, input.OpenVPNTunnelNetwork, device.TunnelIP)
		}
		if !tunnelIPv6.IsValid() {
			l3 = filterIPv4Prefixes(l3)
			l4 = filterIPv4PortRules(l4)
			icmp = filterIPv4Prefixes(icmp)
		}
		allowExit := userExitAllowed[device.UserID]
		allowExitV6 := allowExit && input.ExitNode != nil && input.ExitNode.EnableIPv6 && tunnelIPv6.IsValid()
		snapshot.Devices = append(snapshot.Devices, model.DevicePolicy{
			Protocol:         device.Protocol,
			TunnelIP:         device.TunnelIP,
			TunnelIPv6:       tunnelIPv6,
			Destinations:     l3,
			PortRules:        l4,
			ICMPDestinations: icmp,
			AllowedDomains:   allowedDomains,
			AllowExitNode:    allowExit,
			AllowExitNodeV6:  allowExitV6,
			DownlinkKbps:     downKbps,
			UplinkKbps:       upKbps,
		})
	}
	if snapshot.WireGuard != nil && snapshot.WireGuard.Config.Enabled {
		for _, d := range input.Devices {
			if d.Protocol != valueobject.ProtocolWireGuard || !d.Enabled || d.Pending || d.Revoked {
				continue
			}
			peerV6, _ := valueobject.DeriveTunnelIPv6(input.WireGuard.TunnelNetworkV6, input.WireGuard.TunnelNetwork, d.TunnelIP)
			peer := model.WireGuardPeer{DeviceID: d.ID, PublicKey: d.PublicKey, TunnelIP: d.TunnelIP, TunnelIPv6: peerV6}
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
				base, enabled := userBaseAccess[d.UserID]
				if !enabled {
					continue
				}
				routes := slices.Clone(base.routes)
				if !peerV6.IsValid() {
					routes = filterIPv4Prefixes(routes)
				}
				peer.Destinations = routes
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
	grants, err := indexGrantEntries(model.CompileInput{
		Now:               now,
		DepartmentParents: simCtx.DepartmentParents,
		Resources:         simCtx.Resources,
		ResourceDomains:   simCtx.ResourceDomains,
		ResourceGroups:    simCtx.ResourceGroups,
		Grants:            simCtx.Grants,
	})
	if err != nil {
		return nil, err
	}
	entries, err := userGrantEntries(grants, simCtx.DepartmentParents, model.PolicyUser{
		ID:          user.ID,
		Departments: user.Departments,
		Groups:      user.Groups,
	})
	if err != nil {
		return nil, err
	}
	ids := distinctResourceIDs(entries)
	for _, id := range ids {
		if owner := simCtx.ResourceSites[id]; owner != "" {
			site := simCtx.Sites[owner]
			if !site.Enabled || site.Deleted {
				continue
			}
		}
		siteID := simCtx.ResourceSites[id]
		site := simCtx.Sites[siteID]
		addresses := effectiveResourcePrefixes(id, simCtx.Resources, simCtx.ResourceDomains, simCtx.ResolvedDomains, siteID, site)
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
		if siteID != "" {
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

func filterIPv4Prefixes(in []netip.Prefix) []netip.Prefix {
	hasV6 := false
	for _, p := range in {
		if !p.Addr().Is4() {
			hasV6 = true
			break
		}
	}
	if !hasV6 {
		return in
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

func filterIPv4PortRules(in []valueobject.PortDestination) []valueobject.PortDestination {
	hasV6 := false
	for _, r := range in {
		if !r.Prefix.Addr().Is4() {
			hasV6 = true
			break
		}
	}
	if !hasV6 {
		return in
	}
	out := make([]valueobject.PortDestination, 0, len(in))
	for _, r := range in {
		if r.Prefix.Addr().Is4() {
			out = append(out, r)
		}
	}
	return out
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

func collectResourceDomains(resourceIDs []string, resourceDomains map[string][]string) []string {
	if len(resourceIDs) == 0 || len(resourceDomains) == 0 {
		return nil
	}
	var out []string
	for _, id := range resourceIDs {
		for _, raw := range resourceDomains[id] {
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
			if d != "" {
				out = append(out, d)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func userAllowsExitNode(cfg *model.ExitNodePolicy, parents map[string]string, user model.PolicyUser) bool {
	if cfg == nil || !cfg.Enabled {
		return false
	}
	if slices.Contains(cfg.AllowedUsers, user.ID) {
		return true
	}
	for _, g := range user.Groups {
		if slices.Contains(cfg.AllowedGroups, g) {
			return true
		}
	}
	if len(cfg.AllowedDepartments) > 0 {
		matched := false
		for _, dept := range user.Departments {
			_ = walkDepartments(parents, dept, func(id string) {
				if slices.Contains(cfg.AllowedDepartments, id) {
					matched = true
				}
			})
			if matched {
				return true
			}
		}
	}
	return false
}
