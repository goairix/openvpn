package auth

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// WebAuthnHandler serves Passkey / FIDO2 registration and passwordless login HTTP endpoints.
type WebAuthnHandler struct {
	svc            *authapp.WebAuthnService
	sessionHandler *SessionHandler
	trustedProxies []netip.Prefix
}

// NewWebAuthnHandler constructs a WebAuthnHandler.
func NewWebAuthnHandler(
	svc *authapp.WebAuthnService,
	sessionHandler *SessionHandler,
	trustedProxies []netip.Prefix,
) *WebAuthnHandler {
	return &WebAuthnHandler{
		svc:            svc,
		sessionHandler: sessionHandler,
		trustedProxies: trustedProxies,
	}
}

func resolveRPAndOrigin(r *http.Request) (rpID, origin string) {
	origin = strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if u, err := url.Parse(origin); err == nil && u.Hostname() != "" {
			return u.Hostname(), u.Scheme + "://" + u.Host
		}
	}
	scheme := "https"
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}
	host := r.Host
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	return hostname, scheme + "://" + host
}

// ListMyCredentials handles GET /api/me/webauthn/credentials.
func (h *WebAuthnHandler) ListMyCredentials(w http.ResponseWriter, r *http.Request) {
	u := middleware.Principal(r)
	creds, err := h.svc.ListCredentials(r.Context(), u.ID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, creds)
}

// BeginRegister handles POST /api/me/webauthn/register/begin.
func (h *WebAuthnHandler) BeginRegister(w http.ResponseWriter, r *http.Request) {
	u := middleware.Principal(r)
	rpID, origin := resolveRPAndOrigin(r)
	opts, err := h.svc.BeginRegistration(r.Context(), u, rpID, origin)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, opts)
}

// FinishRegister handles POST /api/me/webauthn/register/finish.
func (h *WebAuthnHandler) FinishRegister(w http.ResponseWriter, r *http.Request) {
	u := middleware.Principal(r)
	var body struct {
		Name              string   `json:"Name"`
		Challenge         string   `json:"Challenge"`
		ClientDataJSON    string   `json:"ClientDataJSON"`
		AttestationObject string   `json:"AttestationObject"`
		Transports        []string `json:"Transports"`
	}
	if !decodeWebAuthnJSON(w, r, &body) {
		return
	}
	cred, err := h.svc.FinishRegistration(
		r.Context(),
		u.ID,
		body.Name,
		body.Challenge,
		body.ClientDataJSON,
		body.AttestationObject,
		body.Transports,
	)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, cred)
}

// DeleteMyCredential handles DELETE /api/me/webauthn/credentials/{id}.
func (h *WebAuthnHandler) DeleteMyCredential(w http.ResponseWriter, r *http.Request, id string) {
	u := middleware.Principal(r)
	if err := h.svc.DeleteCredential(r.Context(), u.ID, id); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// BeginLogin handles POST /api/auth/webauthn/login/begin.
func (h *WebAuthnHandler) BeginLogin(w http.ResponseWriter, r *http.Request) {
	if !middleware.ValidateSameOrigin(r) {
		api.WriteError(w, sharederr.ErrForbidden.WithMessage("请求来源不匹配"))
		return
	}
	var body struct {
		Username string `json:"Username"`
	}
	if r.ContentLength > 0 {
		if !decodeWebAuthnJSON(w, r, &body) {
			return
		}
	}
	realm := middleware.RequestRealm(r)
	rpID, origin := resolveRPAndOrigin(r)
	opts, err := h.svc.BeginLogin(r.Context(), realm, body.Username, rpID, origin)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	api.WriteJSON(w, http.StatusOK, opts)
}

// FinishLogin handles POST /api/auth/webauthn/login/finish.
func (h *WebAuthnHandler) FinishLogin(w http.ResponseWriter, r *http.Request) {
	if !middleware.ValidateSameOrigin(r) {
		api.WriteError(w, sharederr.ErrForbidden.WithMessage("请求来源不匹配"))
		return
	}
	var body struct {
		Challenge         string `json:"Challenge"`
		CredentialID      string `json:"CredentialID"`
		ClientDataJSON    string `json:"ClientDataJSON"`
		AuthenticatorData string `json:"AuthenticatorData"`
		Signature         string `json:"Signature"`
	}
	if !decodeWebAuthnJSON(w, r, &body) {
		return
	}
	realm := middleware.RequestRealm(r)
	clientIP := middleware.ClientIP(r, h.trustedProxies)
	sess, err := h.svc.FinishLogin(
		r.Context(),
		realm,
		body.Challenge,
		body.CredentialID,
		body.ClientDataJSON,
		body.AuthenticatorData,
		body.Signature,
		clientIP,
	)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.sessionHandler.writeSessionCookie(w, sess)
}

func decodeWebAuthnJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的通行密钥请求数据"))
		return false
	}
	return true
}
