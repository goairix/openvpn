package access

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

const (
	ztnaHostCookieName    = "__ztna_app_session"
	ztnaSSOCallbackPath   = "/__ztna/sso"
	ztnaTicketTTL         = 60 * time.Second
	ztnaHostSessionTTL    = 24 * time.Hour
	ztnaHostCacheTTL      = 5 * time.Second
	ztnaMaxInMemoryTokens = 4096
)

type ztnaSSOTicket struct {
	AppID       string
	PublicHost  string
	Realm       authmodel.SessionRealm
	PortalToken string
	NextPath    string
	ExpiresAt   time.Time
}

type ztnaHostSession struct {
	AppID       string
	PublicHost  string
	Realm       authmodel.SessionRealm
	PortalToken string
	ExpiresAt   time.Time
}

type authenticatedBrowserCred struct {
	Session authapp.AuthenticatedSession
	Realm   authmodel.SessionRealm
	Token   string
}

// ZTNAHandler serves ZTNA application management APIs, personal launch lists,
// dedicated PublicHost subdomain proxying, and subpath HTTP/WebSocket reverse proxying.
type ZTNAHandler struct {
	svc              *accessapp.ZTNAService
	allowLoopbackDev bool // Only enabled by unit tests using local httptest.Server backends.

	mu           sync.Mutex
	tickets      map[string]ztnaSSOTicket
	hostSessions map[string]ztnaHostSession

	hostCacheMu      sync.RWMutex
	hostCacheExpires time.Time
	hostApps         map[string]accessmodel.ZTNAApp

	transportOnce     sync.Once
	secureTransport   *http.Transport
	insecureTransport *http.Transport
}

// NewZTNAHandler constructs a ZTNAHandler.
func NewZTNAHandler(svc *accessapp.ZTNAService) *ZTNAHandler {
	return &ZTNAHandler{
		svc:          svc,
		tickets:      make(map[string]ztnaSSOTicket),
		hostSessions: make(map[string]ztnaHostSession),
	}
}

func (h *ZTNAHandler) transportFor(insecureSkipVerify bool) *http.Transport {
	h.transportOnce.Do(func() {
		newTransport := func(insecure bool) *http.Transport {
			return &http.Transport{
				DialContext:           h.safeDialContext,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure},
				ResponseHeaderTimeout: 30 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				MaxIdleConns:          128,
				MaxIdleConnsPerHost:   32,
			}
		}
		h.secureTransport = newTransport(false)
		h.insecureTransport = newTransport(true)
	})
	if insecureSkipVerify {
		return h.insecureTransport
	}
	return h.secureTransport
}

func (h *ZTNAHandler) invalidateHostCache() {
	h.hostCacheMu.Lock()
	h.hostCacheExpires = time.Time{}
	h.hostApps = nil
	h.hostCacheMu.Unlock()
}

func (h *ZTNAHandler) lookupPublicHostApp(ctx context.Context, rawHost string) (accessmodel.ZTNAApp, bool) {
	host := extractHostname(rawHost)
	if host == "" {
		return accessmodel.ZTNAApp{}, false
	}
	now := time.Now()
	h.hostCacheMu.RLock()
	if now.Before(h.hostCacheExpires) {
		app, ok := h.hostApps[host]
		h.hostCacheMu.RUnlock()
		return app, ok
	}
	h.hostCacheMu.RUnlock()

	apps, err := h.svc.ListApps(ctx)
	if err != nil {
		return accessmodel.ZTNAApp{}, false
	}
	next := make(map[string]accessmodel.ZTNAApp)
	for _, a := range apps {
		if !a.Enabled {
			continue
		}
		if ph := accessmodel.NormalizeZTNAPublicHost(a.PublicHost); ph != "" {
			next[ph] = a
		}
	}
	h.hostCacheMu.Lock()
	h.hostApps = next
	h.hostCacheExpires = now.Add(ztnaHostCacheTTL)
	h.hostCacheMu.Unlock()

	app, ok := next[host]
	return app, ok
}

// ListApps handles GET /api/ztna/apps.
func (h *ZTNAHandler) ListApps(w http.ResponseWriter, r *http.Request) {
	apps, err := h.svc.ListApps(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Apps": apps})
}

// SaveApp handles POST /api/ztna/apps and PUT /api/ztna/apps/{id}.
func (h *ZTNAHandler) SaveApp(w http.ResponseWriter, r *http.Request, actorID string, onSaved func(context.Context)) {
	var app accessmodel.ZTNAApp
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&app); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的 ZTNA 应用配置"))
		return
	}
	if pathID := r.PathValue("id"); pathID != "" {
		app.ID = pathID
	}
	saved, err := h.svc.SaveApp(r.Context(), actorID, app)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	h.invalidateHostCache()
	if onSaved != nil {
		onSaved(r.Context())
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

// DeleteApp handles DELETE /api/ztna/apps/{id}.
func (h *ZTNAHandler) DeleteApp(w http.ResponseWriter, r *http.Request, actorID string, onDeleted func(context.Context)) {
	if err := h.svc.DeleteApp(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	h.invalidateHostCache()
	if onDeleted != nil {
		onDeleted(r.Context())
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ListMyApps handles GET /api/me/ztna/apps.
func (h *ZTNAHandler) ListMyApps(w http.ResponseWriter, r *http.Request, userID string, clientIP string) {
	srcIP, _ := netip.ParseAddr(strings.TrimSpace(clientIP))
	apps, err := h.svc.ListMyApps(r.Context(), userID, srcIP)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Apps": apps})
}

// TryServePublicHost intercepts requests arriving on an enabled ZTNA app's dedicated PublicHost subdomain,
// serving both the one-time SSO callback (/ __ztna/sso) and root-path native HTTP/WebSocket reverse proxying.
// Returns true if the request matched a PublicHost and was handled.
func (h *ZTNAHandler) TryServePublicHost(
	w http.ResponseWriter,
	r *http.Request,
	authenticator middleware.SessionAuthenticator,
	trustedProxies []netip.Prefix,
) bool {
	app, ok := h.lookupPublicHostApp(r.Context(), r.Host)
	if !ok {
		return false
	}

	if r.URL.Path == ztnaSSOCallbackPath {
		h.handlePublicHostSSOCallback(w, r, app, authenticator, trustedProxies)
		return true
	}

	sess, ok := h.authenticatePublicHostSession(r, app, authenticator)
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "未建立 ZTNA 应用会话，请先在 VPN 门户登录后点击该应用入口打开", http.StatusUnauthorized)
		return true
	}
	h.authorizeAndProxy(w, r, app.ID, sess, trustedProxies, true)
	return true
}

func (h *ZTNAHandler) handlePublicHostSSOCallback(
	w http.ResponseWriter,
	r *http.Request,
	app accessmodel.ZTNAApp,
	authenticator middleware.SessionAuthenticator,
	trustedProxies []netip.Prefix,
) {
	w.Header().Set("Cache-Control", "no-store")
	rawTicket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if rawTicket == "" {
		http.Error(w, "缺少 ZTNA 单点登录票据", http.StatusBadRequest)
		return
	}
	ticket, ok := h.consumeSSOTicket(rawTicket)
	if !ok || ticket.AppID != app.ID || ticket.PublicHost != app.PublicHost {
		http.Error(w, "ZTNA 登录票据无效或已过期，请返回 VPN 门户重新打开应用", http.StatusUnauthorized)
		return
	}
	sess, ok := resolvePortalToken(r.Context(), authenticator, ticket.Realm, ticket.PortalToken)
	if !ok {
		http.Error(w, "门户会话已失效，请重新登录 VPN 门户", http.StatusUnauthorized)
		return
	}
	if !h.checkAccountPosture(w, sess) {
		return
	}
	srcIP, _ := netip.ParseAddr(strings.TrimSpace(middleware.ClientIP(r, trustedProxies)))
	decision, err := h.svc.AuthorizeRequest(r.Context(), app.ID, sess.User.ID, srcIP)
	if err != nil {
		http.Error(w, "授权校验失败", http.StatusInternalServerError)
		return
	}
	if !decision.Allowed {
		if decision.StepUpRequired {
			w.Header().Set("X-ZTNA-StepUp-Required", "true")
		}
		http.Error(w, decision.Reason, http.StatusForbidden)
		return
	}

	handle, err := h.issueHostSession(ztnaHostSession{
		AppID:       app.ID,
		PublicHost:  app.PublicHost,
		Realm:       ticket.Realm,
		PortalToken: ticket.PortalToken,
		ExpiresAt:   time.Now().Add(ztnaHostSessionTTL),
	})
	if err != nil {
		http.Error(w, "创建 ZTNA 应用会话失败", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ztnaHostCookieName,
		Value:    handle,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r, trustedProxies),
		SameSite: http.SameSiteLaxMode,
	})
	nextPath := ticket.NextPath
	if !strings.HasPrefix(nextPath, "/") || strings.HasPrefix(nextPath, "//") {
		nextPath = "/"
	}
	http.Redirect(w, r, nextPath, http.StatusFound)
}

// Proxy handles /ztna/{id} and /ztna/{id}/{rest...} on the main portal host, enforcing live session,
// grants, conditions, Step-Up, and cookie isolation. When the app defines a PublicHost, Proxy issues
// a short-lived single-use SSO ticket and redirects the browser to https://<PublicHost>/__ztna/sso.
func (h *ZTNAHandler) Proxy(
	w http.ResponseWriter,
	r *http.Request,
	authenticator middleware.SessionAuthenticator,
	trustedProxies []netip.Prefix,
) {
	appID := r.PathValue("id")
	if appID == "" {
		http.NotFound(w, r)
		return
	}
	// Redirect bare /ztna/<id> to /ztna/<id>/ so relative browser asset paths resolve cleanly.
	if r.URL.Path == "/ztna/"+appID {
		target := "/ztna/" + appID + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		return
	}

	cred, ok := authenticateBrowserSessionWithCred(r, authenticator)
	if !ok {
		http.Error(w, "未登录，请先前往门户登录后访问该应用", http.StatusUnauthorized)
		return
	}
	if !h.checkAccountPosture(w, cred.Session) {
		return
	}

	srcIP, _ := netip.ParseAddr(strings.TrimSpace(middleware.ClientIP(r, trustedProxies)))
	decision, err := h.svc.AuthorizeRequest(r.Context(), appID, cred.Session.User.ID, srcIP)
	if err != nil {
		http.Error(w, "授权校验失败", http.StatusInternalServerError)
		return
	}
	if !decision.Allowed {
		w.Header().Set("Cache-Control", "no-store")
		if decision.StepUpRequired {
			w.Header().Set("X-ZTNA-StepUp-Required", "true")
		}
		http.Error(w, decision.Reason, http.StatusForbidden)
		return
	}

	app := decision.App
	if app.PublicHost != "" && extractHostname(r.Host) != app.PublicHost {
		h.redirectToPublicHostSSO(w, r, app, cred, trustedProxies)
		return
	}

	h.serveReverseProxy(w, r, app, cred.Session, false)
}

func (h *ZTNAHandler) authorizeAndProxy(
	w http.ResponseWriter,
	r *http.Request,
	appID string,
	sess authapp.AuthenticatedSession,
	trustedProxies []netip.Prefix,
	publicHostMode bool,
) {
	if !h.checkAccountPosture(w, sess) {
		return
	}
	srcIP, _ := netip.ParseAddr(strings.TrimSpace(middleware.ClientIP(r, trustedProxies)))
	decision, err := h.svc.AuthorizeRequest(r.Context(), appID, sess.User.ID, srcIP)
	if err != nil {
		http.Error(w, "授权校验失败", http.StatusInternalServerError)
		return
	}
	if !decision.Allowed {
		w.Header().Set("Cache-Control", "no-store")
		if decision.StepUpRequired {
			w.Header().Set("X-ZTNA-StepUp-Required", "true")
		}
		http.Error(w, decision.Reason, http.StatusForbidden)
		return
	}
	h.serveReverseProxy(w, r, decision.App, sess, publicHostMode)
}

func (h *ZTNAHandler) checkAccountPosture(w http.ResponseWriter, sess authapp.AuthenticatedSession) bool {
	if sess.User.MustChangePassword {
		http.Error(w, "请先在门户修改初始密码后再访问应用", http.StatusForbidden)
		return false
	}
	if sess.MFASetupRequired {
		http.Error(w, "请先在门户完成两步验证（2FA）绑定后再访问应用", http.StatusForbidden)
		return false
	}
	return true
}

func (h *ZTNAHandler) redirectToPublicHostSSO(
	w http.ResponseWriter,
	r *http.Request,
	app accessmodel.ZTNAApp,
	cred authenticatedBrowserCred,
	trustedProxies []netip.Prefix,
) {
	prefix := "/ztna/" + app.ID
	nextPath := strings.TrimPrefix(r.URL.Path, prefix)
	if nextPath == "" {
		nextPath = "/"
	}
	if !strings.HasPrefix(nextPath, "/") {
		nextPath = "/" + nextPath
	}
	if r.URL.RawQuery != "" {
		nextPath += "?" + r.URL.RawQuery
	}
	ticket, err := h.issueSSOTicket(ztnaSSOTicket{
		AppID:       app.ID,
		PublicHost:  app.PublicHost,
		Realm:       cred.Realm,
		PortalToken: cred.Token,
		NextPath:    nextPath,
		ExpiresAt:   time.Now().Add(ztnaTicketTTL),
	})
	if err != nil {
		http.Error(w, "签发 ZTNA 跳转票据失败", http.StatusInternalServerError)
		return
	}
	scheme := "http"
	if isHTTPSRequest(r, trustedProxies) {
		scheme = "https"
	}
	targetHost := app.PublicHost
	if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
		if (scheme == "https" && port != "443") || (scheme == "http" && port != "80") {
			targetHost = net.JoinHostPort(targetHost, port)
		}
	}
	redirectURL := fmt.Sprintf("%s://%s%s?ticket=%s", scheme, targetHost, ztnaSSOCallbackPath, url.QueryEscape(ticket))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (h *ZTNAHandler) serveReverseProxy(
	w http.ResponseWriter,
	r *http.Request,
	app accessmodel.ZTNAApp,
	sess authapp.AuthenticatedSession,
	publicHostMode bool,
) {
	wsUpgrade := isWebSocketUpgrade(r)
	if wsUpgrade && !app.AllowWebSocket {
		http.Error(w, "该 ZTNA 应用未开启 WebSocket 透传", http.StatusForbidden)
		return
	}

	targetURL, err := url.Parse(app.UpstreamURL)
	if err != nil {
		http.Error(w, "应用后端地址无效", http.StatusBadGateway)
		return
	}

	prefix := "/ztna/" + app.ID
	rewriteSubpath := !publicHostMode && app.StripPrefix && !app.DisableSubpathRewrite

	// Relax per-request server deadlines for authenticated ZTNA streaming, WebSockets (noVNC), and large transfers.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	proxy := &httputil.ReverseProxy{
		Transport: h.transportFor(app.InsecureSkipVerify),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.SetXForwarded()
			pr.Out.Host = targetURL.Host
			if !publicHostMode && app.StripPrefix {
				stripped := strings.TrimPrefix(r.URL.Path, prefix)
				if stripped == "" {
					stripped = "/"
				}
				pr.Out.URL.Path = singleJoiningSlash(targetURL.Path, stripped)
				pr.Out.URL.RawPath = ""
			}
			// Keep Origin aligned with the upstream host so internal WebSocket/CSRF checks accept proxied traffic.
			if pr.Out.Header.Get("Origin") != "" {
				pr.Out.Header.Set("Origin", targetURL.Scheme+"://"+targetURL.Host)
			}
			// Request uncompressed HTML/CSS in subpath-rewrite mode so ModifyResponse can cleanly rewrite assets.
			if rewriteSubpath && !wsUpgrade {
				pr.Out.Header.Del("Accept-Encoding")
			}
			// Never leak VPN management/personal/ZTNA session cookies or spoofed identity headers upstream.
			stripPlatformCookies(pr.Out)
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-ztna-") {
					pr.Out.Header.Del(k)
				}
			}
			if app.InjectIdentityHeaders {
				pr.Out.Header.Set("X-ZTNA-User", sess.User.Username)
				pr.Out.Header.Set("X-ZTNA-User-ID", sess.User.ID)
				pr.Out.Header.Set("X-ZTNA-App", app.ID)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if publicHostMode {
				return nil
			}
			if rewriteSubpath {
				return rewriteSubpathResponse(resp, prefix)
			}
			// Even when HTML/CSS rewriting is disabled, keep root-relative upstream redirects inside /ztna/<id>/...
			if loc := resp.Header.Get("Location"); shouldPrefixSubpath(loc, prefix) {
				resp.Header.Set("Location", prefix+loc)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			http.Error(rw, fmt.Sprintf("ZTNA 后端不可达: %v", proxyErr), http.StatusBadGateway)
		},
	}
	w.Header().Set("Cache-Control", "no-store")
	proxy.ServeHTTP(w, r)
}

func (h *ZTNAHandler) issueSSOTicket(t ztnaSSOTicket) (string, error) {
	token, err := randomOpaqueToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, v := range h.tickets {
		if now.After(v.ExpiresAt) {
			delete(h.tickets, k)
		}
	}
	if len(h.tickets) >= ztnaMaxInMemoryTokens {
		return "", fmt.Errorf("too many pending ZTNA SSO tickets")
	}
	h.tickets[token] = t
	return token, nil
}

func (h *ZTNAHandler) consumeSSOTicket(token string) (ztnaSSOTicket, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.tickets[token]
	if !ok {
		return ztnaSSOTicket{}, false
	}
	delete(h.tickets, token)
	if time.Now().After(t.ExpiresAt) {
		return ztnaSSOTicket{}, false
	}
	return t, true
}

func (h *ZTNAHandler) issueHostSession(s ztnaHostSession) (string, error) {
	handle, err := randomOpaqueToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, v := range h.hostSessions {
		if now.After(v.ExpiresAt) {
			delete(h.hostSessions, k)
		}
	}
	if len(h.hostSessions) >= ztnaMaxInMemoryTokens {
		// Evict oldest expired/stale entries; refuse if saturated.
		return "", fmt.Errorf("too many active ZTNA host sessions")
	}
	h.hostSessions[handle] = s
	return handle, nil
}

func (h *ZTNAHandler) authenticatePublicHostSession(
	r *http.Request,
	app accessmodel.ZTNAApp,
	authenticator middleware.SessionAuthenticator,
) (authapp.AuthenticatedSession, bool) {
	if authenticator == nil {
		return authapp.AuthenticatedSession{}, false
	}
	if cookie, err := r.Cookie(ztnaHostCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		handle := strings.TrimSpace(cookie.Value)
		h.mu.Lock()
		hs, ok := h.hostSessions[handle]
		expired := ok && time.Now().After(hs.ExpiresAt)
		if expired {
			delete(h.hostSessions, handle)
		}
		h.mu.Unlock()
		if ok && !expired && hs.AppID == app.ID && hs.PublicHost == app.PublicHost {
			if sess, valid := resolvePortalToken(r.Context(), authenticator, hs.Realm, hs.PortalToken); valid {
				return sess, true
			}
			// Underlying portal session was revoked or logged out -> purge handle immediately.
			h.mu.Lock()
			delete(h.hostSessions, handle)
			h.mu.Unlock()
			return authapp.AuthenticatedSession{}, false
		}
	}
	// Fallback: if the browser already carries a valid portal cookie (e.g. same-domain testing).
	if cred, ok := authenticateBrowserSessionWithCred(r, authenticator); ok {
		return cred.Session, true
	}
	return authapp.AuthenticatedSession{}, false
}

func (h *ZTNAHandler) safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("无法解析后端主机 %s", host)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ipAddr := range ips {
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		if !h.allowLoopbackDev && !accessmodel.IsSafeZTNAUpstreamIP(parsed) {
			lastErr = fmt.Errorf("拒绝连接受禁止的后端地址 %s", parsed)
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(parsed.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用安全后端地址")
	}
	return nil, lastErr
}

func resolvePortalToken(
	ctx context.Context,
	auth middleware.SessionAuthenticator,
	realm authmodel.SessionRealm,
	token string,
) (authapp.AuthenticatedSession, bool) {
	if auth == nil || strings.TrimSpace(token) == "" {
		return authapp.AuthenticatedSession{}, false
	}
	rec, ok := auth.LookupSession(ctx, realm, token)
	if !ok {
		return authapp.AuthenticatedSession{}, false
	}
	sess, resolved, err := auth.ResolvePrincipal(ctx, rec, token)
	if err != nil || !resolved {
		return authapp.AuthenticatedSession{}, false
	}
	return sess, true
}

func authenticateBrowserSessionWithCred(r *http.Request, auth middleware.SessionAuthenticator) (authenticatedBrowserCred, bool) {
	if auth == nil {
		return authenticatedBrowserCred{}, false
	}
	for _, realm := range []authmodel.SessionRealm{authmodel.RealmPersonal, authmodel.RealmAdmin} {
		cookie, err := r.Cookie(realm.CookieName())
		if err != nil || strings.TrimSpace(cookie.Value) == "" {
			continue
		}
		if sess, ok := resolvePortalToken(r.Context(), auth, realm, cookie.Value); ok {
			return authenticatedBrowserCred{
				Session: sess,
				Realm:   realm,
				Token:   cookie.Value,
			}, true
		}
	}
	return authenticatedBrowserCred{}, false
}

func stripPlatformCookies(req *http.Request) {
	cookies := req.Cookies()
	if len(cookies) == 0 {
		return
	}
	adminCookie := authmodel.RealmAdmin.CookieName()
	personalCookie := authmodel.RealmPersonal.CookieName()
	kept := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c.Name == adminCookie || c.Name == personalCookie || c.Name == ztnaHostCookieName {
			continue
		}
		kept = append(kept, c.String())
	}
	if len(kept) == 0 {
		req.Header.Del("Cookie")
	} else {
		req.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func extractHostname(rawHost string) string {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(rawHost); err == nil {
		return accessmodel.NormalizeZTNAPublicHost(host)
	}
	return accessmodel.NormalizeZTNAPublicHost(rawHost)
}

func isHTTPSRequest(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r.TLS != nil {
		return true
	}
	if len(trustedProxies) == 0 {
		return false
	}
	remoteHost, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		remoteHost = strings.TrimSpace(r.RemoteAddr)
	}
	remoteIP, err := netip.ParseAddr(remoteHost)
	if err != nil {
		return false
	}
	remoteIP = remoteIP.Unmap()
	for _, pfx := range trustedProxies {
		if pfx.Contains(remoteIP) {
			return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
		}
	}
	return false
}

func randomOpaqueToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
