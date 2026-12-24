package access

import (
	"encoding/json"
	"io"
	"net/http"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// GeoIPHandler serves super-admin offline GeoIP status, import, and lookup endpoints.
type GeoIPHandler struct {
	svc *accessapp.GeoIPService
}

// NewGeoIPHandler constructs a GeoIPHandler.
func NewGeoIPHandler(svc *accessapp.GeoIPService) *GeoIPHandler {
	return &GeoIPHandler{svc: svc}
}

// Status returns the count and last update time of the offline GeoIP dataset.
func (h *GeoIPHandler) Status(w http.ResponseWriter, r *http.Request) {
	st, err := h.svc.Status(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, st)
}

// Import replaces the offline GeoIP dataset from a JSON body containing {"CSV": "..."}.
func (h *GeoIPHandler) Import(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		CSV string
	}
	// Allow up to 9 MiB JSON wrapper around an 8 MiB CSV payload.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, accessapp.MaxGeoIPImportBytes+(1<<20)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的 GeoIP 导入数据"))
		return false
	}
	st, err := h.svc.ImportCSV(r.Context(), actorID, input.CSV)
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	api.WriteJSON(w, http.StatusOK, st)
	return true
}

// Lookup tests one IP address against the loaded offline GeoIP dataset.
func (h *GeoIPHandler) Lookup(w http.ResponseWriter, r *http.Request) {
	var input struct {
		IP string
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	country, err := h.svc.LookupIP(r.Context(), input.IP)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]string{
		"IP":      input.IP,
		"Country": country,
	})
}
