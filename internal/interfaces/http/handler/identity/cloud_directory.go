package identity

import (
	"encoding/json"
	"io"
	"net/http"

	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// CloudDirectoryHandler serves Feishu, WeCom, and DingTalk enterprise directory configuration and sync routes.
type CloudDirectoryHandler struct {
	svc *idapp.CloudDirectoryService
}

// NewCloudDirectoryHandler constructs a CloudDirectoryHandler.
func NewCloudDirectoryHandler(svc *idapp.CloudDirectoryService) *CloudDirectoryHandler {
	return &CloudDirectoryHandler{svc: svc}
}

// List handles GET /api/directory/cloud.
func (h *CloudDirectoryHandler) List(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.List(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Save handles PUT /api/directory/cloud.
func (h *CloudDirectoryHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) {
	var body struct {
		Items []idapp.CloudDirectoryInput `json:"Items"`
	}
	if !decodeCloudJSON(w, r, &body) {
		return
	}
	res, err := h.svc.SaveAll(r.Context(), actorID, body.Items)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Test handles POST /api/directory/cloud/test.
func (h *CloudDirectoryHandler) Test(w http.ResponseWriter, r *http.Request) {
	var body idapp.CloudDirectoryInput
	if !decodeCloudJSON(w, r, &body) {
		return
	}
	res, err := h.svc.TestConnection(r.Context(), body)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Sync handles POST /api/directory/cloud/{id}/sync.
func (h *CloudDirectoryHandler) Sync(w http.ResponseWriter, r *http.Request, actorID, id string) {
	st, err := h.svc.SyncOne(r.Context(), id, actorID, "manual")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, st)
}

func decodeCloudJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的云目录请求数据"))
		return false
	}
	return true
}
