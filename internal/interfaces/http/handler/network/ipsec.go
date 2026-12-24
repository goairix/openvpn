package network

import (
	"fmt"
	"net/http"
	"strings"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// IPsecHandler serves native IPsec/IKEv2 configuration and OS-native profile export endpoints.
type IPsecHandler struct {
	svc *netapp.IPsecService
}

// NewIPsecHandler constructs an IPsecHandler.
func NewIPsecHandler(svc *netapp.IPsecService) *IPsecHandler {
	return &IPsecHandler{svc: svc}
}

// Read handles GET /api/ipsec.
func (h *IPsecHandler) Read(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.Read(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// Save handles PUT /api/ipsec, returning true when publish should follow.
func (h *IPsecHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var cfg netmodel.IPsecConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return false
	}
	if _, err := h.svc.Save(r.Context(), actorID, cfg); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// ExportProfile handles POST /api/me/ipsec/profile?format=mobileconfig|powershell.
func (h *IPsecHandler) ExportProfile(w http.ResponseWriter, r *http.Request, userID, username string) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "mobileconfig"
	}
	content, err := h.svc.ExportProfile(r.Context(), userID, username, format)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch format {
	case "powershell", "ps1":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vpn-ikev2-%s.ps1"`, username))
	default:
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vpn-ikev2-%s.mobileconfig"`, username))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
}
