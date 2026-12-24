package admin

import (
	"net/http"

	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
)

const oidcTxCookie = authhandler.OIDCTxCookieName

func (a *app) authProviders(w http.ResponseWriter, r *http.Request) {
	a.oidcHandler.AuthProviders(w, r)
}

func (a *app) readOIDC(w http.ResponseWriter, r *http.Request) {
	a.oidcHandler.ReadConfig(w, r)
}

func (a *app) saveOIDC(w http.ResponseWriter, r *http.Request) {
	a.oidcHandler.SaveConfig(w, r, principal(r).ID)
}

func (a *app) testOIDC(w http.ResponseWriter, r *http.Request) {
	a.oidcHandler.TestConfig(w, r)
}

func (a *app) oidcStart(w http.ResponseWriter, r *http.Request) {
	a.oidcHandler.Start(w, r)
}

func (a *app) oidcCallback(w http.ResponseWriter, r *http.Request) {
	a.oidcHandler.Callback(w, r, clientIP(r, a.options.TrustedProxies))
}
