package access

import (
	"net/http"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// ReviewHandler serves periodic access recertification campaign and owner review endpoints.
type ReviewHandler struct {
	svc *accessapp.ReviewService
}

// NewReviewHandler constructs a ReviewHandler.
func NewReviewHandler(svc *accessapp.ReviewService) *ReviewHandler {
	return &ReviewHandler{svc: svc}
}

// ListCampaigns handles GET /api/reviews/campaigns.
func (h *ReviewHandler) ListCampaigns(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListCampaigns(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Campaigns": items})
}

// CreateCampaign handles POST /api/reviews/campaigns.
func (h *ReviewHandler) CreateCampaign(w http.ResponseWriter, r *http.Request, actorID string) {
	var input struct {
		Name                string
		ScopeKind           accessmodel.ReviewScopeKind
		ScopeID             string
		DueAt               time.Time
		AutoRevokeOnOverdue bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	detail, err := h.svc.CreateCampaign(r.Context(), actorID, command.CreateReviewCampaignCommand{
		Name:                input.Name,
		ScopeKind:           input.ScopeKind,
		ScopeID:             input.ScopeID,
		DueAt:               input.DueAt,
		AutoRevokeOnOverdue: input.AutoRevokeOnOverdue,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, detail)
}

// CampaignDetail handles GET /api/reviews/campaigns/{id}.
func (h *ReviewHandler) CampaignDetail(w http.ResponseWriter, r *http.Request, id string) {
	detail, err := h.svc.CampaignDetail(r.Context(), id)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, detail)
}

// CancelCampaign handles POST /api/reviews/campaigns/{id}/cancel.
func (h *ReviewHandler) CancelCampaign(w http.ResponseWriter, r *http.Request, actorID, id string) {
	if err := h.svc.CancelCampaign(r.Context(), actorID, id); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ListMyPending handles GET /api/me/reviews.
func (h *ReviewHandler) ListMyPending(w http.ResponseWriter, r *http.Request, userID string) {
	items, err := h.svc.ListMyPendingItems(r.Context(), userID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Items": items})
}

// DecideItem handles POST /api/reviews/items/{itemId}/decide and POST /api/me/reviews/{itemId}/decide.
// Returns true when gateway policy publish should follow.
func (h *ReviewHandler) DecideItem(
	w http.ResponseWriter,
	r *http.Request,
	actor valueobject.Actor,
	isResourcesAdmin bool,
	itemID string,
) bool {
	var input struct {
		Decision     accessmodel.ReviewDecision
		NewExpiresAt *time.Time
		Comment      string
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	item, changed, err := h.svc.DecideItem(r.Context(), actor, isResourcesAdmin, command.DecideReviewItemCommand{
		ItemID:       itemID,
		Decision:     input.Decision,
		NewExpiresAt: input.NewExpiresAt,
		Comment:      input.Comment,
	})
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	if changed {
		return true
	}
	api.WriteJSON(w, http.StatusOK, item)
	return false
}

// ExportCampaign handles GET /api/reviews/campaigns/{id}/export?format=csv|json.
func (h *ReviewHandler) ExportCampaign(w http.ResponseWriter, r *http.Request, id string) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	payload, contentType, err := h.svc.ExportCampaign(r.Context(), id, format)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	ext := "csv"
	if format == "json" {
		ext = "json"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="access-review-`+id+`.`+ext+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}
