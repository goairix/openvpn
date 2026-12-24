package access

import (
	"net/http"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// GovernanceHandler serves resource group and access template endpoints.
type GovernanceHandler struct {
	svc *accessapp.GovernanceService
}

// NewGovernanceHandler constructs a GovernanceHandler.
func NewGovernanceHandler(svc *accessapp.GovernanceService) *GovernanceHandler {
	return &GovernanceHandler{svc: svc}
}

// ListGroups returns all resource groups.
func (h *GovernanceHandler) ListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := h.svc.ListGroups(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Groups": groups})
}

// SaveGroup creates or updates a resource group, returning true when publish should follow.
func (h *GovernanceHandler) SaveGroup(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		Name             string
		Description      string
		ResourceIDs      []string
		Tags             []string
		OwnerIDs         []string
		Requestable      bool
		MaxGrantTTLHours int
		RequireStepUp    bool
		GatewayGroupID   string
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	_, err := h.svc.SaveGroup(r.Context(), actorID, command.SaveResourceGroupCommand{
		ID:               r.PathValue("id"),
		UpdateExisting:   r.Method == http.MethodPut,
		Name:             input.Name,
		Description:      input.Description,
		ResourceIDs:      input.ResourceIDs,
		Tags:             input.Tags,
		OwnerIDs:         input.OwnerIDs,
		Requestable:      input.Requestable,
		MaxGrantTTLHours: input.MaxGrantTTLHours,
		RequireStepUp:    input.RequireStepUp,
		GatewayGroupID:   input.GatewayGroupID,
	})
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// DeleteGroup removes a resource group and its grants, returning true when publish should follow.
func (h *GovernanceHandler) DeleteGroup(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.DeleteGroup(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// ListTemplates returns all access templates.
func (h *GovernanceHandler) ListTemplates(w http.ResponseWriter, r *http.Request) {
	templates, err := h.svc.ListTemplates(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Templates": templates})
}

// SaveTemplate creates or updates an access template.
func (h *GovernanceHandler) SaveTemplate(w http.ResponseWriter, r *http.Request, actorID string) {
	var input struct {
		Name            string
		Description     string
		ResourceIDs     []string
		GroupIDs        []string
		DefaultTTLHours int
		Condition       *accessmodel.AccessCondition
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	tmpl, err := h.svc.SaveTemplate(r.Context(), actorID, command.SaveAccessTemplateCommand{
		ID:              r.PathValue("id"),
		UpdateExisting:  r.Method == http.MethodPut,
		Name:            input.Name,
		Description:     input.Description,
		ResourceIDs:     input.ResourceIDs,
		GroupIDs:        input.GroupIDs,
		DefaultTTLHours: input.DefaultTTLHours,
		Condition:       input.Condition,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, tmpl)
}

// DeleteTemplate deletes an access template.
func (h *GovernanceHandler) DeleteTemplate(w http.ResponseWriter, r *http.Request, actorID string) {
	if err := h.svc.DeleteTemplate(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ApplyTemplate applies an access template to a principal, returning true when publish should follow.
func (h *GovernanceHandler) ApplyTemplate(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		SubjectKind      accessmodel.SubjectKind
		SubjectID        string
		OverrideTTLHours *int
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	if _, err := h.svc.ApplyTemplate(r.Context(), actorID, command.ApplyAccessTemplateCommand{
		TemplateID:       r.PathValue("id"),
		SubjectKind:      input.SubjectKind,
		SubjectID:        input.SubjectID,
		OverrideTTLHours: input.OverrideTTLHours,
	}); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}
