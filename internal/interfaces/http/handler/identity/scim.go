package identity

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// SCIMHandler serves both admin SCIM settings (/api/scim/*) and standard RFC 7643/7644 /scim/v2/* routes.
type SCIMHandler struct {
	svc        *idapp.SCIMService
	mutationMu *sync.Mutex
}

// NewSCIMHandler constructs a SCIMHandler.
func NewSCIMHandler(svc *idapp.SCIMService, mutationMu *sync.Mutex) *SCIMHandler {
	return &SCIMHandler{svc: svc, mutationMu: mutationMu}
}

// --- Admin Management Endpoints ---

// ReadConfig handles GET /api/scim/config.
func (h *SCIMHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	view, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

// SaveConfig handles PUT /api/scim/config.
func (h *SCIMHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) {
	var body struct {
		Enabled  bool   `json:"Enabled"`
		SourceID string `json:"SourceID"`
	}
	if !decodeCloudJSON(w, r, &body) {
		return
	}
	view, err := h.svc.SaveConfig(r.Context(), actorID, body.Enabled, body.SourceID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

// RotateToken handles POST /api/scim/token/rotate.
func (h *SCIMHandler) RotateToken(w http.ResponseWriter, r *http.Request, actorID string) {
	issued, err := h.svc.RotateToken(r.Context(), actorID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, issued)
}

// --- SCIM 2.0 Protocol Endpoints (/scim/v2/*) ---

func (h *SCIMHandler) authenticateSCIM(w http.ResponseWriter, r *http.Request) (string, bool) {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) < 7 || !strings.EqualFold(authz[:7], "Bearer ") {
		writeSCIMError(w, http.StatusUnauthorized, "Missing SCIM bearer token")
		return "", false
	}
	source, ok, err := h.svc.Authenticate(r.Context(), strings.TrimSpace(authz[7:]))
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "SCIM authentication error")
		return "", false
	}
	if !ok {
		writeSCIMError(w, http.StatusUnauthorized, "Invalid or disabled SCIM bearer token")
		return "", false
	}
	return source, true
}

func (h *SCIMHandler) lockMutation() func() {
	if h.mutationMu == nil {
		return func() {}
	}
	h.mutationMu.Lock()
	return h.mutationMu.Unlock
}

// ServiceProviderConfig handles GET /scim/v2/ServiceProviderConfig.
func (h *SCIMHandler) ServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authenticateSCIM(w, r); !ok {
		return
	}
	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas":               []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":                 map[string]any{"supported": true},
		"bulk":                  map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":                map[string]any{"supported": true, "maxResults": 200},
		"changePassword":        map[string]any{"supported": false},
		"sort":                  map[string]any{"supported": false},
		"etag":                  map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{{"name": "OAuth Bearer Token", "type": "oauthbearertoken", "primary": true}},
	})
}

// ListUsers handles GET /scim/v2/Users.
func (h *SCIMHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	startIndex, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	res, err := h.svc.ListUsers(r.Context(), source, r.URL.Query().Get("filter"), startIndex, count)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

// CreateUser handles POST /scim/v2/Users.
func (h *SCIMHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	var req idmodel.SCIMUser
	if !decodeSCIMBody(w, r, &req) {
		return
	}
	defer h.lockMutation()()
	user, err := h.svc.CreateUser(r.Context(), source, req)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusCreated, user)
}

// GetUser handles GET /scim/v2/Users/{id}.
func (h *SCIMHandler) GetUser(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	user, err := h.svc.GetUser(r.Context(), source, r.PathValue("id"))
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, user)
}

// ReplaceUser handles PUT /scim/v2/Users/{id}.
func (h *SCIMHandler) ReplaceUser(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	var req idmodel.SCIMUser
	if !decodeSCIMBody(w, r, &req) {
		return
	}
	defer h.lockMutation()()
	user, err := h.svc.ReplaceUser(r.Context(), source, r.PathValue("id"), req)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, user)
}

// PatchUser handles PATCH /scim/v2/Users/{id}.
func (h *SCIMHandler) PatchUser(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	var req idmodel.SCIMPatchRequest
	if !decodeSCIMBody(w, r, &req) {
		return
	}
	defer h.lockMutation()()
	user, err := h.svc.PatchUser(r.Context(), source, r.PathValue("id"), req)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, user)
}

// DeleteUser handles DELETE /scim/v2/Users/{id}.
func (h *SCIMHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	defer h.lockMutation()()
	if err := h.svc.DeleteUser(r.Context(), source, r.PathValue("id")); err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListGroups handles GET /scim/v2/Groups.
func (h *SCIMHandler) ListGroups(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	startIndex, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	res, err := h.svc.ListGroups(r.Context(), source, r.URL.Query().Get("filter"), startIndex, count)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

// CreateGroup handles POST /scim/v2/Groups.
func (h *SCIMHandler) CreateGroup(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	var req idmodel.SCIMGroup
	if !decodeSCIMBody(w, r, &req) {
		return
	}
	defer h.lockMutation()()
	grp, err := h.svc.CreateGroup(r.Context(), source, req)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusCreated, grp)
}

// GetGroup handles GET /scim/v2/Groups/{id}.
func (h *SCIMHandler) GetGroup(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	grp, err := h.svc.GetGroup(r.Context(), source, r.PathValue("id"))
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, grp)
}

// ReplaceGroup handles PUT /scim/v2/Groups/{id}.
func (h *SCIMHandler) ReplaceGroup(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	var req idmodel.SCIMGroup
	if !decodeSCIMBody(w, r, &req) {
		return
	}
	defer h.lockMutation()()
	grp, err := h.svc.ReplaceGroup(r.Context(), source, r.PathValue("id"), req)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, grp)
}

// PatchGroup handles PATCH /scim/v2/Groups/{id}.
func (h *SCIMHandler) PatchGroup(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	var req idmodel.SCIMPatchRequest
	if !decodeSCIMBody(w, r, &req) {
		return
	}
	defer h.lockMutation()()
	grp, err := h.svc.PatchGroup(r.Context(), source, r.PathValue("id"), req)
	if err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, grp)
}

// DeleteGroup handles DELETE /scim/v2/Groups/{id}.
func (h *SCIMHandler) DeleteGroup(w http.ResponseWriter, r *http.Request) {
	source, ok := h.authenticateSCIM(w, r)
	if !ok {
		return
	}
	defer h.lockMutation()()
	if err := h.svc.DeleteGroup(r.Context(), source, r.PathValue("id")); err != nil {
		writeSCIMDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeSCIMBody(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	if err := dec.Decode(target); err != nil && !errors.Is(err, io.EOF) {
		writeSCIMError(w, http.StatusBadRequest, "Invalid SCIM JSON payload")
		return false
	}
	return true
}

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeSCIMError(w http.ResponseWriter, status int, detail string) {
	writeSCIMJSON(w, status, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	})
}

func writeSCIMDomainError(w http.ResponseWriter, err error) {
	var de *sharederr.DomainError
	if errors.As(err, &de) {
		switch de.Kind {
		case sharederr.KindNotFound:
			writeSCIMError(w, http.StatusNotFound, de.Message)
			return
		case sharederr.KindConflict:
			writeSCIMError(w, http.StatusConflict, de.Message)
			return
		case sharederr.KindForbidden:
			writeSCIMError(w, http.StatusForbidden, de.Message)
			return
		case sharederr.KindValidation:
			writeSCIMError(w, http.StatusBadRequest, de.Message)
			return
		}
	}
	writeSCIMError(w, http.StatusInternalServerError, "Internal SCIM error")
}
