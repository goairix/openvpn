package auth

import (
	"errors"
	"net/http"

	"github.com/goairix/openvpn/internal/application/auth/dto/command"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// OIDCTxCookieName is the HttpOnly SameSite=Lax cookie holding the encrypted OIDC PKCE/State/Nonce envelope.
const OIDCTxCookieName = "openvpn_oidc_tx"

// OIDCHandler serves OIDC provider discovery, configuration, login initiation, and callback endpoints.
type OIDCHandler struct {
	svc          *authapp.OIDCService
	mfaHandler   *MFAHandler
	secureCookie bool
}

// NewOIDCHandler constructs an OIDCHandler.
func NewOIDCHandler(svc *authapp.OIDCService, mfaHandler *MFAHandler, secureCookie bool) *OIDCHandler {
	return &OIDCHandler{
		svc:          svc,
		mfaHandler:   mfaHandler,
		secureCookie: secureCookie,
	}
}

// AuthProviders handles GET /api/auth/providers.
func (h *OIDCHandler) AuthProviders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	resp, err := h.svc.Providers(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// ReadConfig handles GET /api/auth/oidc.
func (h *OIDCHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	resp, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// SaveConfig handles PUT /api/auth/oidc.
func (h *OIDCHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) {
	var in command.OIDCConfigInput
	if !decodeStrictJSON(w, r, &in) {
		return
	}
	resp, err := h.svc.SaveConfig(r.Context(), actorID, in)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// TestConfig handles POST /api/auth/oidc/test.
func (h *OIDCHandler) TestConfig(w http.ResponseWriter, r *http.Request) {
	var in command.OIDCConfigInput
	if !decodeStrictJSON(w, r, &in) {
		return
	}
	doc, err := h.svc.TestConfig(r.Context(), in)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, doc)
}

// Start handles GET /api/auth/oidc/start.
func (h *OIDCHandler) Start(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	realm := authmodel.SessionRealm(r.URL.Query().Get("realm"))
	if realm == "" {
		realm = authmodel.RealmPersonal
	}
	res, err := h.svc.StartLogin(r.Context(), realm)
	if err != nil {
		if errors.Is(err, autherr.ErrUnknownRealm) {
			api.WriteError(w, err)
			return
		}
		http.Redirect(w, r, realm.HomePath()+"?oidc_error=unavailable", http.StatusFound)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     OIDCTxCookieName,
		Value:    res.SealedTxCookie,
		Path:     "/",
		MaxAge:   res.MaxAgeSeconds,
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, res.AuthURL, http.StatusFound)
}

// Callback handles GET /api/auth/oidc/callback.
func (h *OIDCHandler) Callback(w http.ResponseWriter, r *http.Request, clientIP string) {
	w.Header().Set("Cache-Control", "no-store")
	// Always clear the single-use OIDC transaction cookie immediately.
	http.SetCookie(w, &http.Cookie{
		Name:     OIDCTxCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	sealedTx := ""
	if txCookie, err := r.Cookie(OIDCTxCookieName); err == nil {
		sealedTx = txCookie.Value
	}
	res := h.svc.CompleteCallback(r.Context(), command.OIDCCallbackCommand{
		SealedTxCookie: sealedTx,
		QueryState:     r.URL.Query().Get("state"),
		Code:           r.URL.Query().Get("code"),
		ClientIP:       clientIP,
	})
	if res.MFAChallengeToken != "" {
		h.mfaHandler.SetChallengeCookie(w, res.MFAChallengeToken)
	}
	if res.IssuedSession != nil {
		http.SetCookie(w, &http.Cookie{
			Name:     res.IssuedSession.Realm.CookieName(),
			Value:    res.IssuedSession.Token,
			Path:     "/",
			MaxAge:   res.IssuedSession.ExpiresIn,
			HttpOnly: true,
			Secure:   h.secureCookie,
			SameSite: http.SameSiteStrictMode,
		})
	}
	http.Redirect(w, r, res.RedirectURL, http.StatusFound)
}
