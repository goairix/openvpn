// Package access provides thin HTTP handlers for resource, grant, and policy simulation endpoints.
package access

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// ResourceHandler serves resource creation, update, and deletion endpoints.
type ResourceHandler struct {
	svc *accessapp.ResourceService
}

// NewResourceHandler constructs a ResourceHandler.
func NewResourceHandler(svc *accessapp.ResourceService) *ResourceHandler {
	return &ResourceHandler{svc: svc}
}

// Save parses a resource create/update request and persists it, returning true when publish should follow.
func (h *ResourceHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		Name             string
		Address          string
		SiteID           string
		Addresses        []string
		Domains          []string
		Ports            []string
		Description      string
		Tags             []string
		OwnerIDs         []string
		Requestable      bool
		MaxGrantTTLHours int
		RequireStepUp    bool
		GatewayGroupID   string
		AllowICMP        bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	meta := &accessmodel.ResourceMeta{
		Description:      input.Description,
		Tags:             input.Tags,
		OwnerIDs:         input.OwnerIDs,
		Requestable:      input.Requestable,
		MaxGrantTTLHours: input.MaxGrantTTLHours,
		RequireStepUp:    input.RequireStepUp,
		GatewayGroupID:   input.GatewayGroupID,
		AllowICMP:        input.AllowICMP,
	}
	_, err := h.svc.Save(r.Context(), actorID, command.SaveResourceCommand{
		ID:             r.PathValue("id"),
		UpdateExisting: r.Method == http.MethodPut,
		Name:           input.Name,
		Address:        input.Address,
		Addresses:      input.Addresses,
		Domains:        input.Domains,
		SiteID:         input.SiteID,
		Ports:          input.Ports,
		Meta:           meta,
	})
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// Remove deletes a resource and its grants, returning true when publish should follow.
func (h *ResourceHandler) Remove(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.Remove(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return false
	}
	return true
}
