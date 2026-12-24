package access

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// AccessRequestHandler serves personal JIT self-service and owner/admin approval endpoints.
type AccessRequestHandler struct {
	svc *accessapp.AccessRequestService
}

// NewAccessRequestHandler constructs an AccessRequestHandler.
func NewAccessRequestHandler(svc *accessapp.AccessRequestService) *AccessRequestHandler {
	return &AccessRequestHandler{svc: svc}
}

// ListRequestable returns the strictly redacted requestable resource/group catalog for the signed-in user.
func (h *AccessRequestHandler) ListRequestable(w http.ResponseWriter, r *http.Request, userID string) {
	items, err := h.svc.ListRequestable(r.Context(), userID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	hasOwned, _ := h.svc.HasOwnedTargets(r.Context(), userID)
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"Items":           items,
		"HasOwnedTargets": hasOwned,
	})
}

// ListMine returns paginated JIT requests submitted by userID.
func (h *AccessRequestHandler) ListMine(w http.ResponseWriter, r *http.Request, userID string) {
	page, pageSize := parsePagination(r)
	status := accessmodel.AccessRequestStatus(strings.TrimSpace(r.URL.Query().Get("status")))
	res, err := h.svc.ListMine(r.Context(), userID, status, page, pageSize)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Submit creates a new pending JIT access request for actor.
func (h *AccessRequestHandler) Submit(w http.ResponseWriter, r *http.Request, actor valueobject.Actor) {
	var input struct {
		TargetKind      accessmodel.TargetKind
		TargetID        string
		DurationMinutes int
		Reason          string
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	req, err := h.svc.Submit(r.Context(), actor, command.SubmitAccessRequestCommand{
		TargetKind:      input.TargetKind,
		TargetID:        input.TargetID,
		DurationMinutes: input.DurationMinutes,
		Reason:          input.Reason,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, req)
}

// Cancel withdraws a requester's own pending JIT request.
func (h *AccessRequestHandler) Cancel(w http.ResponseWriter, r *http.Request, userID, requestID string) {
	if err := h.svc.Cancel(r.Context(), userID, requestID); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ListForOwner returns paginated JIT requests scoped strictly to targets owned by userID.
func (h *AccessRequestHandler) ListForOwner(w http.ResponseWriter, r *http.Request, userID string) {
	page, pageSize := parsePagination(r)
	status := accessmodel.AccessRequestStatus(strings.TrimSpace(r.URL.Query().Get("status")))
	res, err := h.svc.ListForOwner(r.Context(), userID, status, page, pageSize)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// ListAllForAdmin returns paginated JIT requests across all targets for ModuleResources admins.
func (h *AccessRequestHandler) ListAllForAdmin(w http.ResponseWriter, r *http.Request) {
	page, pageSize := parsePagination(r)
	q := r.URL.Query()
	res, err := h.svc.ListAllForAdmin(r.Context(), accessmodel.AccessRequestFilter{
		Status:      accessmodel.AccessRequestStatus(strings.TrimSpace(q.Get("status"))),
		RequesterID: strings.TrimSpace(q.Get("requester")),
		TargetKind:  accessmodel.TargetKind(strings.TrimSpace(q.Get("targetKind"))),
		TargetID:    strings.TrimSpace(q.Get("targetId")),
		Page:        page,
		PageSize:    pageSize,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Decide approves or rejects a pending JIT request.
// Returns true when approved and a gateway policy publish should follow (caller invokes publishAfter).
func (h *AccessRequestHandler) Decide(
	w http.ResponseWriter,
	r *http.Request,
	actor valueobject.Actor,
	isResourcesAdmin bool,
	requestID string,
) bool {
	var input struct {
		Approve                 bool
		Comment                 string
		OverrideDurationMinutes *int
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	res, approved, err := h.svc.Decide(r.Context(), actor, isResourcesAdmin, command.DecideAccessRequestCommand{
		RequestID:               requestID,
		Approve:                 input.Approve,
		Comment:                 input.Comment,
		OverrideDurationMinutes: input.OverrideDurationMinutes,
	})
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	if approved {
		return true
	}
	api.WriteJSON(w, http.StatusOK, res)
	return false
}

func parsePagination(r *http.Request) (int, int) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}
