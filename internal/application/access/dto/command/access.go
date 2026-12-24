// Package command defines input commands for access management and simulation use cases.
package command

import (
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// SaveResourceCommand creates (ID=="" and UpdateExisting==false) or updates an IPv4 resource.
type SaveResourceCommand struct {
	ID             string
	UpdateExisting bool
	Name           string
	Address        string
	Addresses      []string
	SiteID         string
	Ports          []string
	Meta           *accessmodel.ResourceMeta
}

// AddGrantCommand grants a principal access to a resource or resource group, optionally bounded by ExpiresAt.
type AddGrantCommand struct {
	Kind       accessmodel.SubjectKind
	SubjectID  string
	TargetKind accessmodel.TargetKind
	ResourceID string
	ExpiresAt  *time.Time
}

// RevokeGrantCommand revokes one (Kind, SubjectID, TargetKind, ResourceID) grant.
type RevokeGrantCommand struct {
	Kind       accessmodel.SubjectKind
	SubjectID  string
	TargetKind accessmodel.TargetKind
	ResourceID string
}

// SimulatePolicyCommand evaluates read-only access for one user and IPv4 destination.
type SimulatePolicyCommand struct {
	UserID            string
	TargetIP          string
	Protocol          string
	Port              uint16
	CallerIsSuper     bool
	CallerCanAccounts bool
}
