package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/credential"
	"github.com/goairix/openvpn/internal/directory"
	"github.com/goairix/openvpn/internal/domain"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/policy"
)

// DirectorySyncStatus aliases the domain model until Stage 5 removes internal/admin.
type DirectorySyncStatus = idmodel.DirectorySyncStatus

type principalKey struct{}

func principal(r *http.Request) domain.User {
	user, _ := r.Context().Value(principalKey{}).(domain.User)
	return user
}

func (a *app) myVPN(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	destinations, err := policy.UserDestinations(state, user)
	if err != nil {
		fail(w, 500, err)
		return
	}
	resources, err := policy.UserResources(state, user)
	if err != nil {
		fail(w, 500, err)
		return
	}
	devices := a.listUserDeviceViews(r.Context(), state, user.ID, true)
	openVPN := map[string]any{}
	for _, d := range devices {
		if d.Protocol == valueobject.ProtocolOpenVPN && d.CertExpiresAt != "" {
			openVPN["CertExpiresAt"] = d.CertExpiresAt
			openVPN["ExpiringSoon"] = d.ExpiringSoon
			break
		}
	}
	splitDNSConfigured := state.WireGuard != nil && len(state.WireGuard.SplitDNS) > 0 && len(state.WireGuard.SplitDNSDomains) > 0
	canIncludeDNS := false
	var splitDNSDomains []string
	if splitDNSConfigured {
		canIncludeDNS = policy.UserCanAccessDNS(state, user, state.WireGuard.SplitDNS, time.Now().UTC())
		splitDNSDomains = state.WireGuard.SplitDNSDomains
	}
	write(w, 200, map[string]any{
		"User":                  user,
		"Destinations":          destinations,
		"Resources":             resources,
		"VPNConfigured":         state.Instance != nil,
		"MaxDevicesPerProtocol": state.EffectiveMaxDevicesPerProtocol(),
		"Devices":               devices,
		"OpenVPN":               openVPN,
		"WireGuard": map[string]any{
			"Configured":         state.WireGuard != nil && state.WireGuard.Enabled,
			"CredentialState":    wireGuardCredentialState(state, user.ID),
			"RoutesNeedUpdate":   credential.WireGuardRoutesNeedUpdate(state, user.ID),
			"SplitDNSConfigured": splitDNSConfigured,
			"SplitDNSDomains":    splitDNSDomains,
			"CanIncludeDNS":      canIncludeDNS,
		},
	})
}

func (a *app) ldapSettingsRaw(ctx context.Context) (directory.LDAP, error) {
	cfg, err := a.directoryService.ReadConfigRaw(ctx)
	if err != nil {
		return directory.LDAP{}, err
	}
	return toAdminLDAP(cfg), nil
}

func (a *app) ldapSettings(ctx context.Context) (directory.LDAP, error) {
	cfg, err := a.directoryService.ReadConfigDecrypted(ctx)
	if err != nil {
		return directory.LDAP{}, err
	}
	return toAdminLDAP(cfg), nil
}

func (a *app) readLDAP(w http.ResponseWriter, r *http.Request) {
	a.directoryHandler.Read(w, r)
}

func (a *app) testLDAP(w http.ResponseWriter, r *http.Request) {
	a.directoryHandler.Test(w, r)
}

func (a *app) saveLDAP(w http.ResponseWriter, r *http.Request) {
	a.directoryHandler.Save(w, r, principal(r).ID)
}

func (a *app) currentDirectorySyncStatus() DirectorySyncStatus {
	return a.directoryService.SyncStatus()
}

func (a *app) RunScheduledDirectorySync(ctx context.Context) {
	a.directoryService.RunScheduledSync(ctx)
}

func toAdminLDAP(c idmodel.LDAPConfig) directory.LDAP {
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
