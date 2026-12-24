package service

import (
	"slices"
	"strings"

	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// MFAPolicyService encapsulates authentication hardening rules for 2FA enforcement and OIDC matching.
type MFAPolicyService struct{}

// NewMFAPolicyService constructs an MFAPolicyService.
func NewMFAPolicyService() *MFAPolicyService {
	return &MFAPolicyService{}
}

// SetupRequired reports whether an authenticated user must complete TOTP enrollment before using other APIs.
func (s *MFAPolicyService) SetupRequired(isAdmin, requireAdminMFA, mfaEnabled bool) bool {
	return isAdmin && requireAdminMFA && !mfaEnabled
}

// CanDisable validates whether the user is permitted to disable their own 2FA under the active policy.
func (s *MFAPolicyService) CanDisable(isAdmin, requireAdminMFA bool) error {
	if isAdmin && requireAdminMFA {
		return autherr.ErrAdminMFAPolicyLocked
	}
	return nil
}

// MatchOIDCUser requires an exact single non-deleted account match across allowed sources before
// checking enabled status, preventing a disabled directory account from falling back to a colliding local account.
func (s *MFAPolicyService) MatchOIDCUser(
	users []authmodel.OIDCUserCandidate,
	identity string,
	allowedSources []string,
) (authmodel.OIDCUserCandidate, string) {
	var matches []authmodel.OIDCUserCandidate
	for _, u := range users {
		if u.Deleted {
			continue
		}
		if len(allowedSources) > 0 {
			sourceTag := u.Source
			if sourceTag == "" {
				sourceTag = "local"
			}
			if !slices.Contains(allowedSources, sourceTag) {
				continue
			}
		}
		if strings.EqualFold(u.Username, identity) || (u.ExternalID != "" && u.ExternalID == identity) {
			matches = append(matches, u)
		}
	}
	if len(matches) == 0 {
		return authmodel.OIDCUserCandidate{}, "no_match"
	}
	if len(matches) > 1 {
		return authmodel.OIDCUserCandidate{}, "ambiguous"
	}
	if !matches[0].Enabled || matches[0].SourceDisabled {
		return authmodel.OIDCUserCandidate{}, "no_match"
	}
	return matches[0], ""
}
