// Package policy computes resource access from users, devices, and directory memberships.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"openvpn-management/internal/gateway"

	"openvpn-management/internal/domain"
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
	Users   []User
	Devices []Device
	// DepartmentParents maps each known department to its parent. Roots use an empty parent.
	DepartmentParents map[string]string
	Resources         map[string]netip.Prefix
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
		prefix, ok := state.Resources[grant.ResourceID]
		if !ok || !prefix.IsValid() || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid resource %q", grant.ResourceID)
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
			destinations = append(destinations, state.Resources[id].Masked())
		}
		userAccess[user.ID] = compactPrefixes(destinations)
	}
	snapshot := gateway.Snapshot{Version: version}
	for _, device := range state.Devices {
		if destinations, enabled := userAccess[device.UserID]; device.Enabled && enabled {
			snapshot.Devices = append(snapshot.Devices, gateway.DevicePolicy{TunnelIP: device.TunnelIP, Destinations: destinations})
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
	ID      string
	Name    string
	Address netip.Prefix
}

// UserResources returns authorized resources without merging distinct resource IDs.
func UserResources(state domain.State, user domain.User) ([]Resource, error) {
	resources := make([]Resource, 0)
	if !user.Enabled || user.SourceDisabled {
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
		address := state.Resources[id].Masked()
		name := state.ResourceNames[id]
		if name == "" {
			name = address.String()
		}
		resources = append(resources, Resource{ID: id, Name: name, Address: address})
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
		prefixes = append(prefixes, resource.Address)
	}
	return compactPrefixes(prefixes), nil
}
