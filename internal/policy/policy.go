// Package policy computes resource access from users, devices, and directory memberships.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/gateway"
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
	// Now overrides the clock used to filter expired grants; zero defaults to time.Now().
	Now           time.Time
	WireGuard     *domain.WireGuardConfig
	Sites         map[string]domain.Site
	ResourceSites map[string]string
	Users         []User
	Devices       []Device
	// DepartmentParents maps each known department to its parent. Roots use an empty parent.
	DepartmentParents map[string]string
	Resources         map[string]domain.ResourceAddresses
	ResourcePorts     map[string][]domain.PortRule
	Grants            []Grant
}

// NormalizeResource parses an IPv4 address or CIDR into a canonical prefix.
func NormalizeResource(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil && address.Is4() {
		return netip.PrefixFrom(address, 32), nil
	}
	if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is4() {
		return prefix.Masked(), nil
	}
	return netip.Prefix{}, fmt.Errorf("invalid IPv4 resource %q", value)
}

type subject struct {
	kind SubjectKind
	id   string
}

func indexGrants(state State) (map[subject][]string, error) {
	for department := range state.DepartmentParents {
		if err := walkDepartments(state.DepartmentParents, department, func(string) {}); err != nil {
			return nil, err
		}
	}
	now := state.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	granted := make(map[subject][]string)
	for _, grant := range state.Grants {
		if grant.IsExpired(now) {
			continue
		}
		addresses, ok := state.Resources[grant.ResourceID]
		if !ok || len(addresses) == 0 {
			return nil, fmt.Errorf("invalid resource %q", grant.ResourceID)
		}
		for _, prefix := range addresses {
			if !prefix.IsValid() || !prefix.Addr().Is4() {
				return nil, fmt.Errorf("invalid resource %q", grant.ResourceID)
			}
		}
		switch grant.Kind {
		case UserSubject, DepartmentSubject, GroupSubject:
		default:
			return nil, fmt.Errorf("invalid subject kind %q", grant.Kind)
		}
		key := subject{grant.Kind, grant.SubjectID}
		granted[key] = append(granted[key], grant.ResourceID)
	}
	return granted, nil
}

func resourceIDs(granted map[subject][]string, parents map[string]string, user User) ([]string, error) {
	ids := slices.Clone(granted[subject{UserSubject, user.ID}])
	for _, group := range user.Groups {
		ids = append(ids, granted[subject{GroupSubject, group}]...)
	}
	for _, department := range user.Departments {
		if err := walkDepartments(parents, department, func(id string) { ids = append(ids, granted[subject{DepartmentSubject, id}]...) }); err != nil {
			return nil, err
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// BuildSnapshot evaluates direct and inherited grants for every enabled credential.
func BuildSnapshot(version uint64, state State) (gateway.Snapshot, error) {
	activeSites := make(map[string]domain.SitePolicy)
	protocolEnabled := func(d Device) bool {
		return d.Protocol.Effective() == domain.ProtocolOpenVPN || (d.Protocol == domain.ProtocolWireGuard && state.WireGuard != nil && state.WireGuard.Enabled)
	}
	for _, d := range state.Devices {
		if !d.Protocol.Valid() {
			return gateway.Snapshot{}, fmt.Errorf("unknown VPN protocol")
		}
	}
	for _, d := range state.Devices {
		if d.SiteID != "" && d.Enabled && !d.Pending && !d.Revoked && protocolEnabled(d) {
			site := state.Sites[d.SiteID]
			if site.Enabled && !site.Deleted {
				activeSites[d.SiteID] = domain.SitePolicy{Mappings: site.Mappings, MappingPort: site.MappingPort, Protocol: d.Protocol, AccessMode: site.AccessMode, ID: site.ID, DeviceID: d.ID, TunnelIP: d.TunnelIP, Prefixes: site.Prefixes}
			}
		}
	}
	granted, err := indexGrants(state)
	if err != nil {
		return gateway.Snapshot{}, err
	}
	userAccess := make(map[string][]netip.Prefix)
	userPorts := make(map[string][]domain.PortDestination)
	userRoutes := make(map[string][]netip.Prefix)
	for _, user := range state.Users {
		if !user.Enabled {
			continue
		}
		ids, err := resourceIDs(granted, state.DepartmentParents, user)
		if err != nil {
			return gateway.Snapshot{}, err
		}
		destinations := make([]netip.Prefix, 0, len(ids))
		var portRules []domain.PortDestination
		allPrefixes := make([]netip.Prefix, 0, len(ids))
		for _, id := range ids {
			if owner := state.ResourceSites[id]; owner != "" {
				site := state.Sites[owner]
				if _, ready := activeSites[owner]; !site.Enabled || site.Deleted || !ready {
					continue
				}
			}
			rules := state.ResourcePorts[id]
			for _, rule := range rules {
				if err := rule.Validate(); err != nil {
					return gateway.Snapshot{}, err
				}
			}
			for _, real := range state.Resources[id] {
				access, err := state.Sites[state.ResourceSites[id]].AccessPrefix(real)
				if err != nil {
					return gateway.Snapshot{}, err
				}
				allPrefixes = append(allPrefixes, access)
				if len(rules) == 0 {
					destinations = append(destinations, access)
					continue
				}
				for _, rule := range rules {
					portRules = append(portRules, domain.PortDestination{
						Prefix:   access,
						Protocol: rule.Protocol,
						From:     rule.From,
						To:       rule.To,
					})
				}
			}
		}
		compactedL3 := compactPrefixes(destinations)
		filteredL4 := make([]domain.PortDestination, 0, len(portRules))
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
	snapshot := gateway.Snapshot{Version: version}
	if state.WireGuard != nil {
		snapshot.WireGuard = &domain.WireGuardPolicy{Config: *state.WireGuard}
	}
	for _, site := range activeSites {
		snapshot.Sites = append(snapshot.Sites, site)
	}
	slices.SortFunc(snapshot.Sites, func(a, b domain.SitePolicy) int { return strings.Compare(a.ID, b.ID) })
	for _, device := range state.Devices {
		if destinations, enabled := userAccess[device.UserID]; device.SiteID == "" && device.Enabled && !device.Pending && !device.Revoked && protocolEnabled(device) && enabled {
			snapshot.Devices = append(snapshot.Devices, gateway.DevicePolicy{
				Protocol:     device.Protocol,
				TunnelIP:     device.TunnelIP,
				Destinations: destinations,
				PortRules:    userPorts[device.UserID],
			})
		}
	}
	if snapshot.WireGuard != nil && snapshot.WireGuard.Config.Enabled {
		for _, d := range state.Devices {
			if d.Protocol != domain.ProtocolWireGuard || !d.Enabled || d.Pending || d.Revoked {
				continue
			}
			peer := domain.WireGuardPeer{DeviceID: d.ID, PublicKey: d.PublicKey, TunnelIP: d.TunnelIP}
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
	slices.SortFunc(snapshot.Devices, func(a, b gateway.DevicePolicy) int { return a.TunnelIP.Compare(b.TunnelIP) })
	return snapshot, nil
}

func walkDepartments(parents map[string]string, id string, visit func(string)) error {
	seen := make(map[string]bool)
	for id != "" {
		parent, ok := parents[id]
		if !ok || seen[id] {
			return fmt.Errorf("missing or cyclic department %q", id)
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

// Resource carries the identity and display name of an authorized network resource.
type Resource struct {
	RealAddresses domain.ResourceAddresses `json:",omitempty"` // Retained only when VPN access addresses differ.
	// NodeName and AccessMode describe the authorized target, without exposing credentials.
	NodeName   string                `json:",omitempty"`
	AccessMode domain.SiteAccessMode `json:",omitempty"`
	ID         string
	Name       string
	Addresses  domain.ResourceAddresses
	Ports      []domain.PortRule `json:",omitempty"`
}

// UserResources returns authorized resources without merging distinct resource IDs.
func UserResources(state domain.State, user domain.User) ([]Resource, error) {
	return UserResourcesAt(state, user, time.Now().UTC())
}

// UserResourcesAt returns authorized resources evaluated at the supplied timestamp.
func UserResourcesAt(state domain.State, user domain.User, now time.Time) ([]Resource, error) {
	resources := make([]Resource, 0)
	if !user.Enabled || user.SourceDisabled || user.Deleted {
		return resources, nil
	}
	grants, err := indexGrants(State{Now: now, DepartmentParents: state.DepartmentParents, Resources: state.Resources, Grants: state.Grants})
	if err != nil {
		return nil, err
	}
	membership := state.Memberships[user.ID]
	ids, err := resourceIDs(grants, state.DepartmentParents, User{ID: user.ID, Departments: membership.Departments, Groups: membership.Groups})
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if owner := state.ResourceSites[id]; owner != "" {
			site := state.Sites[owner]
			if !site.Enabled || site.Deleted {
				continue
			}
		}
		addresses := state.Resources[id]
		name := state.ResourceNames[id]
		if name == "" {
			name = id
		}
		row := Resource{ID: id, Name: name, Addresses: slices.Clone(addresses), Ports: slices.Clone(state.ResourcePorts[id])}
		if owner := state.ResourceSites[id]; owner != "" {
			if len(state.Sites[owner].Mappings) > 0 {
				row.RealAddresses = slices.Clone(addresses)
				for i, p := range addresses {
					access, err := state.Sites[owner].AccessPrefix(p)
					if err != nil {
						return nil, err
					}
					row.Addresses[i] = access
				}
			}
			row.NodeName = state.Sites[owner].Name
			row.AccessMode = state.Sites[owner].AccessMode.Effective()
		}
		resources = append(resources, row)
	}
	return resources, nil
}

func readySites(state domain.State) map[string]bool {
	ready := make(map[string]bool)
	protocolEnabled := func(d domain.Device) bool {
		return d.Protocol.Effective() == domain.ProtocolOpenVPN || (d.Protocol == domain.ProtocolWireGuard && state.WireGuard != nil && state.WireGuard.Enabled)
	}
	for _, d := range state.Devices {
		if d.SiteID != "" && d.Enabled && !d.Pending && !d.Revoked && protocolEnabled(d) {
			site := state.Sites[d.SiteID]
			if site.Enabled && !site.Deleted {
				ready[d.SiteID] = true
			}
		}
	}
	return ready
}

// UserDestinations returns the compacted address union for an account.
func UserDestinations(state domain.State, user domain.User) ([]netip.Prefix, error) {
	resources, err := UserResources(state, user)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(resources))
	for _, resource := range resources {
		prefixes = append(prefixes, resource.Addresses...)
	}
	return compactPrefixes(prefixes), nil
}

// UserReadyDestinations returns the compacted address union for resources that are active
// in gateway policy snapshots (excluding resources bound to access nodes without an active
// gateway credential, matching BuildSnapshot).
func UserReadyDestinations(state domain.State, user domain.User) ([]netip.Prefix, error) {
	resources, err := UserResources(state, user)
	if err != nil {
		return nil, err
	}
	ready := readySites(state)
	prefixes := make([]netip.Prefix, 0, len(resources))
	for _, resource := range resources {
		if owner := state.ResourceSites[resource.ID]; owner != "" && !ready[owner] {
			continue
		}
		prefixes = append(prefixes, resource.Addresses...)
	}
	return compactPrefixes(prefixes), nil
}

// UserCanAccessDNS reports whether user is authorized to reach every DNS IP in dnsIPs
// via either L3 full access or an L4 rule permitting udp:53 on ready resources.
func UserCanAccessDNS(state domain.State, user domain.User, dnsIPs []netip.Addr, now time.Time) bool {
	if len(dnsIPs) == 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	resources, err := UserResourcesAt(state, user, now)
	if err != nil || len(resources) == 0 {
		return false
	}
	ready := readySites(state)
	for _, dnsIP := range dnsIPs {
		allowed := false
		for _, res := range resources {
			if owner := state.ResourceSites[res.ID]; owner != "" && !ready[owner] {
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

// NormalizeResources validates every entry before returning a deduplicated list.
func NormalizeResources(values []string) (domain.ResourceAddresses, error) {
	if len(values) == 0 {
		return nil, fmt.Errorf("资源至少需要一个 IPv4 地址或 CIDR")
	}
	result := make(domain.ResourceAddresses, 0, len(values))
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
// "udp:53", or "5432/tcp" into a validated, deduplicated slice.
func ParsePortRules(values []string) ([]domain.PortRule, error) {
	if len(values) == 0 {
		return nil, nil
	}
	var rules []domain.PortRule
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
			return nil, fmt.Errorf("invalid port rule %q (use tcp:5432 or udp:53)", raw)
		}
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("unsupported protocol %q (expected tcp or udp)", proto)
		}
		if portSpec == "" {
			return nil, fmt.Errorf("missing port in rule %q", raw)
		}
		segments := strings.Split(portSpec, ",")
		added := 0
		for _, segment := range segments {
			segment = strings.TrimSpace(segment)
			if segment == "" {
				return nil, fmt.Errorf("empty port entry in rule %q", raw)
			}
			var from, to uint16
			if strings.Contains(segment, "-") {
				bounds := strings.SplitN(segment, "-", 2)
				f, err1 := parsePort(bounds[0])
				t, err2 := parsePort(bounds[1])
				if err1 != nil || err2 != nil || f > t {
					return nil, fmt.Errorf("invalid port range %q", raw)
				}
				from, to = f, t
			} else {
				p, err := parsePort(segment)
				if err != nil {
					return nil, fmt.Errorf("invalid port %q", raw)
				}
				from, to = p, p
			}
			rule := domain.PortRule{Protocol: proto, From: from, To: to}
			if !slices.Contains(rules, rule) {
				rules = append(rules, rule)
			}
			added++
		}
		if added == 0 {
			return nil, fmt.Errorf("invalid port rule %q", raw)
		}
	}
	slices.SortFunc(rules, func(a, b domain.PortRule) int {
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

func prefixCoveredByAny(target netip.Prefix, allowed []netip.Prefix) bool {
	for _, candidate := range allowed {
		if candidate.Bits() <= target.Bits() && candidate.Contains(target.Addr()) {
			return true
		}
	}
	return false
}

func compactPortDestinations(rules []domain.PortDestination) []domain.PortDestination {
	if len(rules) == 0 {
		return nil
	}
	slices.SortFunc(rules, func(a, b domain.PortDestination) int {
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
	out := make([]domain.PortDestination, 0, len(rules))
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
