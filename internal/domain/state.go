// Package domain contains the management state shared by application use cases.
package domain

import (
	"net/netip"
	"openvpn-management/internal/instance"
	"openvpn-management/internal/policy"
)

// User has a stable internal ID independent of usernames and directory identifiers.
type User struct {
	ID          string
	Username    string
	DisplayName string
	// Source and ExternalID are empty for locally managed accounts.
	Source     string
	ExternalID string
	Enabled    bool
	Eligible   bool
	// SourceDisabled holds the last explicit upstream account lock.
	SourceDisabled bool
	NeedsReview    bool
}

// State is the consistent business view used to build the next policy snapshot.
type State struct {
	Users             []User
	Devices           []policy.Device
	DepartmentParents map[string]string
	DepartmentNames   map[string]string
	Groups            map[string]string
	Memberships       map[string]Membership
	Resources         map[string]netip.Prefix
	Grants            []policy.Grant
	ResourceNames     map[string]string
	Instance          *instance.Config
}

// Membership holds internal IDs for one user's directory memberships.
type Membership struct {
	Departments []string
	Groups      []string
}

// Event records an administrative action without storing credentials.
type Event struct {
	At     string
	Actor  string
	Action string
}
