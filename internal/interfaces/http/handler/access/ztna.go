package access

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// ZTNAHandler serves ZTNA application management APIs, personal launch lists, and the live HTTP/WebSocket reverse proxy.
type ZTNAHandler struct {
	svc              *accessapp.ZTNAService
	allowLoopbackDev bool // Only enabled by unit tests using local httptest.Server backends.
}

// NewZTNAHandler constructs a ZTNAHandler.
func NewZTNAHandler(svc *accessapp.ZTNAService) *ZTNAHandler {
	return &ZTNAHandler{svc: svc}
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

// Proxy handles /ztna/{id} and /ztna/{id}/{rest...}, enforcing live session, grants, conditions, Step-Up, and cookie isolation.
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

	sess, ok := authenticateBrowserSession(r, authenticator)
	if !ok {
		http.Error(w, "未登录，请先前往门户登录后访问该应用", http.StatusUnauthorized)
		return
	}
	if sess.User.MustChangePassword {
		http.Error(w, "请先在门户修改初始密码后再访问应用", http.StatusForbidden)
		return
	}
	if sess.MFASetupRequired {
		http.Error(w, "请先在门户完成两步验证（2FA）绑定后再访问应用", http.StatusForbidden)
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

	app := decision.App
	if isWebSocketUpgrade(r) && !app.AllowWebSocket {
		http.Error(w, "该 ZTNA 应用未开启 WebSocket 透传", http.StatusForbidden)
		return
	}

	targetURL, err := url.Parse(app.UpstreamURL)
	if err != nil {
		http.Error(w, "应用后端地址无效", http.StatusBadGateway)
		return
	}

	prefix := "/ztna/" + app.ID
	transport := &http.Transport{
		DialContext:           h.safeDialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: app.InsecureSkipVerify},
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   16,
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = targetURL.Host
			if app.StripPrefix {
				stripped := strings.TrimPrefix(r.URL.Path, prefix)
				if stripped == "" {
					stripped = "/"
				}
				pr.Out.URL.Path = singleJoiningSlash(targetURL.Path, stripped)
				pr.Out.URL.RawPath = ""
			}
			// Never leak VPN management/personal session cookies or spoofed identity headers upstream.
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
			// Rewrite root-relative upstream redirects so the browser remains inside /ztna/<app-id>/...
			if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") && !strings.HasPrefix(loc, prefix+"/") {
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

func authenticateBrowserSession(r *http.Request, auth middleware.SessionAuthenticator) (authapp.AuthenticatedSession, bool) {
	if auth == nil {
		return authapp.AuthenticatedSession{}, false
	}
	for _, realm := range []authmodel.SessionRealm{authmodel.RealmPersonal, authmodel.RealmAdmin} {
		cookie, err := r.Cookie(realm.CookieName())
		if err != nil || strings.TrimSpace(cookie.Value) == "" {
			continue
		}
		rec, ok := auth.LookupSession(r.Context(), realm, cookie.Value)
		if !ok {
			continue
		}
		sess, resolved, err := auth.ResolvePrincipal(r.Context(), rec, cookie.Value)
		if err == nil && resolved {
			return sess, true
		}
	}
	return authapp.AuthenticatedSession{}, false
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
		if c.Name == adminCookie || c.Name == personalCookie {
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

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}
