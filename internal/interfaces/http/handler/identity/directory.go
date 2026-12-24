package identity

import (
	"net/http"

	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// DirectoryHandler serves LDAP configuration, connectivity test, and synchronization endpoints.
type DirectoryHandler struct {
	svc *idapp.DirectoryService
}

// NewDirectoryHandler constructs a DirectoryHandler.
func NewDirectoryHandler(svc *idapp.DirectoryService) *DirectoryHandler {
	return &DirectoryHandler{svc: svc}
}

// Read handles GET /api/directory.
func (h *DirectoryHandler) Read(w http.ResponseWriter, r *http.Request) {
	resp, err := h.svc.ReadConfigView(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Test handles POST /api/directory/test.
func (h *DirectoryHandler) Test(w http.ResponseWriter, r *http.Request) {
	var candidate idmodel.LDAPConfig
	if !decodeStrictJSON(w, r, &candidate) {
		return
	}
	resp, err := h.svc.TestConnection(r.Context(), candidate)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Save handles PUT /api/directory.
func (h *DirectoryHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) {
	var candidate idmodel.LDAPConfig
	if !decodeStrictJSON(w, r, &candidate) {
		return
	}
	resp, err := h.svc.SaveConfig(r.Context(), actorID, candidate)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Sync handles POST /api/directory/sync.
func (h *DirectoryHandler) Sync(w http.ResponseWriter, r *http.Request, actorID string) {
	status, err := h.svc.Sync(r.Context(), actorID, "manual")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, status)
}
