package access

import (
	"context"
	"slices"
	"time"

	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
)

// PortalViewRepository implements domain/access/repository.PortalViewRepository over PolicyCommitter.
type PortalViewRepository struct {
	committer *uow.PolicyCommitter
}

var _ accessrepo.PortalViewRepository = (*PortalViewRepository)(nil)

// NewPortalViewRepository constructs a PortalViewRepository.
func NewPortalViewRepository(committer *uow.PolicyCommitter) *PortalViewRepository {
	return &PortalViewRepository{committer: committer}
}

func (r *PortalViewRepository) ManagementData(ctx context.Context, actor idmodel.User) (map[string]any, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	data := make(map[string]any)
	if actor.Can(idmodel.ModuleAccounts) {
		users := make([]domain.User, 0)
		for _, u := range state.Users {
			if !u.Deleted {
				users = append(users, u)
			}
		}
		data["Users"] = users
	} else if actor.Can(idmodel.ModuleResources) {
		users := make([]map[string]string, 0)
		for _, u := range state.Users {
			if !u.Deleted {
				users = append(users, map[string]string{"ID": u.ID, "Username": u.Username, "DisplayName": u.DisplayName})
			}
		}
		data["Users"] = users
	}
	if actor.Can(idmodel.ModuleAccounts) || actor.Can(idmodel.ModuleResources) {
		data["DepartmentParents"], data["DepartmentNames"], data["Groups"] = state.DepartmentParents, state.DepartmentNames, state.Groups
	}
	if actor.Can(idmodel.ModuleResources) {
		now := time.Now().UTC()
		activeGrants := make([]domain.Grant, 0, len(state.Grants))
		for _, g := range state.Grants {
			if !g.IsExpired(now) {
				activeGrants = append(activeGrants, g)
			}
		}
		data["Resources"], data["ResourceNames"], data["Grants"] = state.Resources, state.ResourceNames, activeGrants
		if len(state.ResourceDomains) > 0 {
			data["ResourceDomains"] = state.ResourceDomains
		}
		if len(state.ResourcePorts) > 0 {
			data["ResourcePorts"] = state.ResourcePorts
		}
		if len(state.ResourceMetadata) > 0 {
			data["ResourceMetadata"] = state.ResourceMetadata
		}
		if len(state.ResourceGroups) > 0 {
			data["ResourceGroups"] = state.ResourceGroups
		}
		if len(state.AccessTemplates) > 0 {
			data["AccessTemplates"] = state.AccessTemplates
		}
		names := map[string]string{}
		options := make([]map[string]any, 0)
		for id, site := range state.Sites {
			if !site.Deleted {
				names[id] = site.Name
				options = append(options, map[string]any{
					"ID":            id,
					"Name":          site.Name,
					"Protocol":      site.Protocol.Effective(),
					"AccessMode":    site.AccessMode.Effective(),
					"TunnelAddress": site.TunnelAddress,
					"Enabled":       site.Enabled,
				})
			}
		}
		data["SiteNames"], data["ResourceSites"] = names, state.ResourceSites
		access := make(map[string]any)
		for id, prefixes := range state.Resources {
			site, ok := state.Sites[state.ResourceSites[id]]
			if !ok || len(site.Mappings) == 0 {
				continue
			}
			addresses := make([]string, 0, len(prefixes))
			for _, prefix := range prefixes {
				if address, err := site.AccessPrefix(prefix); err == nil {
					addresses = append(addresses, address.String())
				}
			}
			access[id] = addresses
		}
		data["ResourceAccessAddresses"] = access
		data["SiteOptions"] = options
	}
	if actor.Can(idmodel.ModuleVPN) {
		data["Instance"] = state.Instance
	}
	if actor.Can(idmodel.ModuleWireGuard) {
		data["WireGuard"] = state.WireGuard
	}
	if actor.IsSuperAdmin() {
		data["Devices"] = state.Devices
	}
	return data, nil
}

func (r *PortalViewRepository) MyVPNView(ctx context.Context, actor idmodel.User, devices []credmodel.DeviceView) (map[string]any, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	legacyUser := state.User(actor.ID)
	destinations, err := policy.UserDestinations(state, legacyUser)
	if err != nil {
		return nil, err
	}
	resources, err := policy.UserResources(state, legacyUser)
	if err != nil {
		return nil, err
	}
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
		canIncludeDNS = policy.UserCanAccessDNS(state, legacyUser, state.WireGuard.SplitDNS, time.Now().UTC())
		splitDNSDomains = state.WireGuard.SplitDNSDomains
	}
	return map[string]any{
		"User":                  actor,
		"Destinations":          destinations,
		"Resources":             resources,
		"VPNConfigured":         state.Instance != nil,
		"MaxDevicesPerProtocol": state.EffectiveMaxDevicesPerProtocol(),
		"Devices":               devices,
		"OpenVPN":               openVPN,
		"WireGuard": map[string]any{
			"Configured":         state.WireGuard != nil && state.WireGuard.Enabled,
			"CredentialState":    wireGuardCredentialState(state, actor.ID),
			"RoutesNeedUpdate":   credential.WireGuardRoutesNeedUpdate(state, actor.ID),
			"SplitDNSConfigured": splitDNSConfigured,
			"SplitDNSDomains":    splitDNSDomains,
			"CanIncludeDNS":      canIncludeDNS,
		},
	}, nil
}

func (r *PortalViewRepository) UserDetailView(
	ctx context.Context,
	actor idmodel.User,
	targetUserID string,
	devices []credmodel.DeviceView,
) (map[string]any, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, false, err
	}
	index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == targetUserID && !u.Deleted })
	if index < 0 {
		return nil, false, nil
	}
	user := state.Users[index]
	if !actor.Can(idmodel.ModuleResources) {
		return map[string]any{
			"User":       user,
			"Membership": state.Memberships[targetUserID],
			"Devices":    devices,
		}, true, nil
	}
	now := time.Now().UTC()
	resources, err := policy.UserResourcesAt(state, user, now)
	if err != nil {
		return nil, false, err
	}
	direct := make([]string, 0)
	for _, g := range state.Grants {
		if g.Kind == domain.UserSubject && g.SubjectID == targetUserID && g.TargetKind.Effective() == domain.TargetResource && !g.IsExpired(now) {
			direct = append(direct, g.ResourceID)
		}
	}
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool {
		return g.Kind == domain.UserSubject && g.SubjectID == targetUserID && g.TargetKind.Effective() == domain.TargetResource
	})
	inherited, err := policy.UserResourcesAt(state, user, now)
	if err != nil {
		return nil, false, err
	}
	return map[string]any{
		"User":               user,
		"Membership":         state.Memberships[targetUserID],
		"Devices":            devices,
		"Resources":          resources,
		"DirectResourceIDs":  direct,
		"InheritedResources": inherited,
	}, true, nil
}

func wireGuardCredentialState(state domain.State, userID string) string {
	rank := 0
	status := "待签发"
	set := func(r int, label string) {
		if r > rank {
			rank = r
			status = label
		}
	}
	for _, d := range state.Devices {
		if d.UserID != userID || d.SiteID != "" || d.Protocol != domain.ProtocolWireGuard {
			continue
		}
		switch {
		case d.Revoked:
			set(1, "已吊销")
		case !d.Enabled && !d.Pending:
			set(2, "待吊销")
		case d.Pending:
			set(3, "待发布")
		default:
			set(4, "有效")
		}
	}
	return status
}
