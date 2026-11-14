// Package policy computes resource access from users, devices, and directory memberships.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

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
	WireGuard     *domain.WireGuardConfig
	Sites         map[string]domain.Site
	ResourceSites map[string]string
	Users         []User
	Devices       []Device
	// DepartmentParents maps each known department to its parent. Roots use an empty parent.
	DepartmentParents map[string]string
	Resources         map[string]domain.ResourceAddresses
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
	granted := make(map[subject][]string)
	for _, grant := range state.Grants {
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
	for _, user := range state.Users {
		if !user.Enabled {
			continue
		}
		ids, err := resourceIDs(granted, state.DepartmentParents, user)
		if err != nil {
			return gateway.Snapshot{}, err
		}
		destinations := make([]netip.Prefix, 0, len(ids))
		for _, id := range ids {
			if owner := state.ResourceSites[id]; owner != "" {
				site := state.Sites[owner]
				if _, ready := activeSites[owner]; !site.Enabled || site.Deleted || !ready {
					continue
				}
			}
			for _, real := range state.Resources[id] {
				access, err := state.Sites[state.ResourceSites[id]].AccessPrefix(real)
				if err != nil {
					return gateway.Snapshot{}, err
				}
				destinations = append(destinations, access)
			}
		}
		userAccess[user.ID] = compactPrefixes(destinations)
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
			snapshot.Devices = append(snapshot.Devices, gateway.DevicePolicy{Protocol: device.Protocol, TunnelIP: device.TunnelIP, Destinations: destinations})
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
				peer.Destinations = slices.Clone(userAccess[d.UserID])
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
}

// UserResources returns authorized resources without merging distinct resource IDs.
func UserResources(state domain.State, user domain.User) ([]Resource, error) {
	resources := make([]Resource, 0)
	if !user.Enabled || user.SourceDisabled || user.Deleted {
		return resources, nil
	}
	grants, err := indexGrants(State{DepartmentParents: state.DepartmentParents, Resources: state.Resources, Grants: state.Grants})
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
		row := Resource{ID: id, Name: name, Addresses: slices.Clone(addresses)}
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
