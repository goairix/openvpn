package credential

import (
	"fmt"
	"net/http"

	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// SiteCredentialHandler serves dedicated site profile issuance, Windows bundle download, and revocation endpoints.
type SiteCredentialHandler struct {
	svc *credapp.SiteCredentialService
}

// NewSiteCredentialHandler constructs a SiteCredentialHandler.
func NewSiteCredentialHandler(svc *credapp.SiteCredentialService) *SiteCredentialHandler {
	return &SiteCredentialHandler{svc: svc}
}

// DownloadProfile handles POST /api/sites/{id}/profile.
func (h *SiteCredentialHandler) DownloadProfile(w http.ResponseWriter, r *http.Request, actorID, siteID string) {
	format := r.URL.Query().Get("format")
	var lanAddress string
	if format == "windows" {
		var input struct {
			LanAddress string
		}
		if !decodeStrictJSON(w, r, &input) {
			return
		}
		lanAddress = input.LanAddress
	}
	payload, err := h.svc.IssueSiteProfile(r.Context(), actorID, siteID, format, lanAddress)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", payload.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, payload.Filename))
	_, _ = w.Write(payload.Data)
}

// RevokeProfile handles DELETE /api/sites/{id}/profile and returns true when the caller should publish policy.
func (h *SiteCredentialHandler) RevokeProfile(w http.ResponseWriter, r *http.Request, actorID, siteID string) bool {
	if err := h.svc.RevokeSiteProfile(r.Context(), actorID, siteID); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// CleanupDeletedSite executes post-delete credential revocation and address release, returning true on success.
func (h *SiteCredentialHandler) CleanupDeletedSite(w http.ResponseWriter, r *http.Request, actorID, siteID string) bool {
	if err := h.svc.CleanupDeletedSite(r.Context(), actorID, siteID); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}
