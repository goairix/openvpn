// Package policy computes resource access from users, devices, and directory memberships.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"openvpn-management/internal/gateway"
)

// SubjectKind identifies the type of principal receiving a resource grant.
type SubjectKind string

const (
	// UserSubject grants access directly to a VPN user.
	UserSubject SubjectKind = "user"
	// DepartmentSubject grants access to members of the department and its descendants.
	DepartmentSubject SubjectKind = "department"
	// GroupSubject grants access to members of a directory group.
	GroupSubject SubjectKind = "group"
)

// Grant relates a principal to a resource by stable IDs.
type Grant struct {
	Kind       SubjectKind
	SubjectID  string
	ResourceID string
}

// User is the policy-relevant state of a VPN account.
type User struct {
	ID          string
	Enabled     bool
	Departments []string
	Groups      []string
}

// Device is a user's credential binding and assigned tunnel address.
type Device struct {
	UserID   string
	TunnelIP netip.Addr
	Enabled  bool
	ID       string
	Name     string
	// Pending marks reserved addresses whose credential binding has not completed.
	Pending bool
	// DeliveryUntil bounds the time an administrator can retrieve a newly issued profile.
	DeliveryUntil time.Time
	// Revoked records completion of both gateway and certificate revocation.
	Revoked bool
}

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

// BuildSnapshot evaluates direct and inherited grants for every enabled device.
func BuildSnapshot(version uint64, state State) (gateway.Snapshot, error) {
	for department := range state.DepartmentParents {
		if err := walkDepartments(state.DepartmentParents, department, func(string) {}); err != nil {
			return gateway.Snapshot{}, err
		}
	}
	type subject struct {
		kind SubjectKind
		id   string
	}
	granted := make(map[subject][]netip.Prefix)
	for _, grant := range state.Grants {
		prefix, ok := state.Resources[grant.ResourceID]
		if !ok || !prefix.IsValid() || !prefix.Addr().Is4() {
			return gateway.Snapshot{}, fmt.Errorf("invalid resource %q", grant.ResourceID)
		}
		switch grant.Kind {
		case UserSubject, DepartmentSubject, GroupSubject:
		default:
			return gateway.Snapshot{}, fmt.Errorf("invalid subject kind %q", grant.Kind)
		}
		key := subject{grant.Kind, grant.SubjectID}
		granted[key] = append(granted[key], prefix.Masked())
	}
	userAccess := make(map[string][]netip.Prefix)
	for _, user := range state.Users {
		if !user.Enabled {
			continue
		}
		destinations := slices.Clone(granted[subject{UserSubject, user.ID}])
		for _, group := range user.Groups {
			destinations = append(destinations, granted[subject{GroupSubject, group}]...)
		}
		for _, department := range user.Departments {
			err := walkDepartments(state.DepartmentParents, department, func(ancestor string) {
				destinations = append(destinations, granted[subject{DepartmentSubject, ancestor}]...)
			})
			if err != nil {
				return gateway.Snapshot{}, err
			}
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
