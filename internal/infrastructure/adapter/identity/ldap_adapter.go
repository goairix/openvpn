package identity

import (
	"context"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
)

type ldapAdapter struct{}

var _ idport.LDAPSource = (*ldapAdapter)(nil)

// NewLDAPAdapter returns an LDAPSource backed by internal/directory.LDAP.
func NewLDAPAdapter() idport.LDAPSource {
	return ldapAdapter{}
}

func (ldapAdapter) Validate(cfg idmodel.LDAPConfig) error {
	return toLegacyLDAP(cfg).Validate()
}

func (ldapAdapter) Fetch(ctx context.Context, cfg idmodel.LDAPConfig) (idmodel.DirectorySnapshot, error) {
	snap, err := toLegacyLDAP(cfg).Fetch(ctx)
	if err != nil {
		return idmodel.DirectorySnapshot{}, err
	}
	users := make([]idmodel.DirectoryUser, len(snap.Users))
	for i, u := range snap.Users {
		users[i] = idmodel.DirectoryUser{
			ID:          u.ID,
			Username:    u.Username,
			DisplayName: u.DisplayName,
			Disabled:    u.Disabled,
			Departments: u.Departments,
			Groups:      u.Groups,
		}
	}
	return idmodel.DirectorySnapshot{
		Source:          snap.Source,
		Users:           users,
		Departments:     snap.Departments,
		DepartmentNames: snap.DepartmentNames,
		Groups:          snap.Groups,
	}, nil
}

func (ldapAdapter) Authenticate(ctx context.Context, cfg idmodel.LDAPConfig, username, externalID, password string) error {
	return toLegacyLDAP(cfg).Authenticate(ctx, username, externalID, password)
}

func toLegacyLDAP(c idmodel.LDAPConfig) directory.LDAP {
	return directory.LDAP{
		ID:               c.ID,
		URL:              c.URL,
		StartTLS:         c.StartTLS,
		BindDN:           c.BindDN,
		Password:         c.Password,
		PasswordFile:     c.PasswordFile,
		BaseDN:           c.BaseDN,
		UserFilter:       c.UserFilter,
		GroupFilter:      c.GroupFilter,
		DepartmentFilter: c.DepartmentFilter,
		Fields: directory.LDAPFields{
			UserID:           c.Fields.UserID,
			Username:         c.Fields.Username,
			UserName:         c.Fields.UserName,
			UserDepartment:   c.Fields.UserDepartment,
			DepartmentID:     c.Fields.DepartmentID,
			DepartmentName:   c.Fields.DepartmentName,
			DepartmentParent: c.Fields.DepartmentParent,
			GroupID:          c.Fields.GroupID,
			GroupName:        c.Fields.GroupName,
			GroupMember:      c.Fields.GroupMember,
			GroupMemberBy:    c.Fields.GroupMemberBy,
			Disabled:         c.Fields.Disabled,
			DisabledValue:    c.Fields.DisabledValue,
		},
		SyncIntervalMinutes: c.SyncIntervalMinutes,
	}
}
