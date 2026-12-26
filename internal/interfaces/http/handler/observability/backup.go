package observability

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// BackupHandler serves super-admin encrypted backup configuration, manual run, listing, download, and deletion endpoints.
type BackupHandler struct {
	svc *obsapp.BackupService
}

// NewBackupHandler constructs a BackupHandler.
func NewBackupHandler(svc *obsapp.BackupService) *BackupHandler {
	return &BackupHandler{svc: svc}
}

// ReadConfig handles GET /api/backups/config.
func (h *BackupHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	view, err := h.svc.ReadConfigView(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

// SaveConfig handles PUT /api/backups/config.
func (h *BackupHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) {
	var cmd obsapp.SaveBackupConfigCommand
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cmd); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的备份配置"))
		return
	}
	view, err := h.svc.SaveConfig(r.Context(), actorID, cmd)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

// List handles GET /api/backups.
func (h *BackupHandler) List(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.List(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if list == nil {
		list = []obsmodel.BackupRecord{}
	}
	api.WriteJSON(w, http.StatusOK, list)
}

// RunNow handles POST /api/backups.
func (h *BackupHandler) RunNow(w http.ResponseWriter, r *http.Request, actorID string) {
	var input struct {
		Passphrase string
	}
	if r.Body != nil && r.ContentLength != 0 {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
			api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的备份触发参数"))
			return
		}
	}
	recs, err := h.svc.RunNow(r.Context(), actorID, obsmodel.BackupKindManual, input.Passphrase)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, recs)
}

// Download handles GET /api/backups/{id}/download.
func (h *BackupHandler) Download(w http.ResponseWriter, r *http.Request) {
	name, data, err := h.svc.ReadLocalArchive(r.Context(), r.PathValue("id"))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filepath.Base(name)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// Delete handles DELETE /api/backups/{id}.
func (h *BackupHandler) Delete(w http.ResponseWriter, r *http.Request, actorID string) {
	if err := h.svc.Delete(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}
