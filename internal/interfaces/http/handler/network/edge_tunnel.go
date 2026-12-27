package network

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// WebSocketUpgrader abstracts RFC 6455 upgrade & hub registration so interfaces layer stays decoupled from infrastructure.
type WebSocketUpgrader interface {
	HandleConnectorUpgrade(w http.ResponseWriter, r *http.Request, connectorID, remoteIP, version string, targets []netapp.ConnectorTargetSpec) error
	BridgeForwardStream(w http.ResponseWriter, r *http.Request, dialUpstream func(ctx context.Context) (net.Conn, error)) (bytesIn, bytesOut int64, err error)
}

// EdgeTunnelHandler serves outbound connector management, L7/L4 tunnel service publishing,
// connector WebSocket registration, personal L4 forward endpoints, and controlled public L7 proxying.
type EdgeTunnelHandler struct {
	svc      *netapp.EdgeTunnelService
	upgrader WebSocketUpgrader

	activeMu    sync.Mutex
	activeConns map[string]int
}

// NewEdgeTunnelHandler constructs an EdgeTunnelHandler.
func NewEdgeTunnelHandler(svc *netapp.EdgeTunnelService, upgrader WebSocketUpgrader) *EdgeTunnelHandler {
	return &EdgeTunnelHandler{
		svc:         svc,
		upgrader:    upgrader,
		activeConns: make(map[string]int),
	}
}

// ReadPolicy handles GET /api/edge/tunnels/policy.
func (h *EdgeTunnelHandler) ReadPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := h.svc.ReadPolicy(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, p)
}

// SavePolicy handles PUT /api/edge/tunnels/policy.
func (h *EdgeTunnelHandler) SavePolicy(w http.ResponseWriter, r *http.Request, actorID string) {
	var p netmodel.EdgeTunnelPolicy
	if !decodeStrictJSON(w, r, &p) {
		return
	}
	saved, err := h.svc.SavePolicy(r.Context(), actorID, p)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

// ListConnectors handles GET /api/edge/connectors.
func (h *EdgeTunnelHandler) ListConnectors(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListConnectors(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Connectors": items})
}

// CreateConnector handles POST /api/edge/connectors.
func (h *EdgeTunnelHandler) CreateConnector(w http.ResponseWriter, r *http.Request, actorID string) {
	var req netmodel.EdgeConnector
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	issued, err := h.svc.CreateConnector(r.Context(), actorID, req)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, issued)
}

// RotateConnector handles POST /api/edge/connectors/{id}/rotate.
func (h *EdgeTunnelHandler) RotateConnector(w http.ResponseWriter, r *http.Request, actorID string) {
	issued, err := h.svc.RotateConnectorToken(r.Context(), actorID, r.PathValue("id"))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, issued)
}

// DeleteConnector handles DELETE /api/edge/connectors/{id}.
func (h *EdgeTunnelHandler) DeleteConnector(w http.ResponseWriter, r *http.Request, actorID string) {
	if err := h.svc.DeleteConnector(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Deleted": true})
}

// ListServices handles GET /api/edge/tunnel-services.
func (h *EdgeTunnelHandler) ListServices(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListServices(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Services": items})
}

// SaveService handles POST /api/edge/tunnel-services and PUT /api/edge/tunnel-services/{id}.
func (h *EdgeTunnelHandler) SaveService(w http.ResponseWriter, r *http.Request, actorID string) {
	var svc netmodel.TunnelService
	if !decodeStrictJSON(w, r, &svc) {
		return
	}
	if pathID := r.PathValue("id"); pathID != "" {
		svc.ID = pathID
	}
	saved, err := h.svc.SaveService(r.Context(), actorID, svc)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

// DeleteService handles DELETE /api/edge/tunnel-services/{id}.
func (h *EdgeTunnelHandler) DeleteService(w http.ResponseWriter, r *http.Request, actorID string) {
	if err := h.svc.DeleteService(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Deleted": true})
}

// ListAccessLogs handles GET /api/edge/access-logs.
func (h *EdgeTunnelHandler) ListAccessLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, err := h.svc.ListAccessLogs(r.Context(), netmodel.EdgeAccessLogFilter{
		Kind:   q.Get("kind"),
		Action: q.Get("action"),
		Actor:  q.Get("actor"),
		Limit:  limit,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Logs": items})
}

// ListMyTunnels handles GET /api/me/tunnels.
func (h *EdgeTunnelHandler) ListMyTunnels(w http.ResponseWriter, r *http.Request, userID, clientIP string) {
	items, err := h.svc.ListPersonalTunnels(r.Context(), userID, clientIP)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Tunnels": items})
}

// HandleConnectorWS handles GET /api/edge/connector/connect authenticated via Bearer gax_cn_*.
func (h *EdgeTunnelHandler) HandleConnectorWS(w http.ResponseWriter, r *http.Request, clientIP string) {
	if h.upgrader == nil {
		http.Error(w, "connector hub unavailable", http.StatusServiceUnavailable)
		return
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		http.Error(w, "missing connector bearer token", http.StatusUnauthorized)
		return
	}
	token := strings.TrimSpace(authz[len("bearer "):])
	version := strings.TrimSpace(r.Header.Get("X-Connector-Version"))
	conn, targets, err := h.svc.AuthenticateConnector(r.Context(), token, clientIP, version)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	_ = h.upgrader.HandleConnectorUpgrade(w, r, conn.ID, clientIP, version, targets)
}

// AuthenticateConnectorBearer reports whether r carries a valid outbound connector Bearer token (gax_cn_*).
func (h *EdgeTunnelHandler) AuthenticateConnectorBearer(r *http.Request, clientIP string) bool {
	if h == nil || h.svc == nil {
		return false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return false
	}
	token := strings.TrimSpace(authz[len("bearer "):])
	if !strings.HasPrefix(token, "gax_cn_") {
		return false
	}
	_, _, err := h.svc.AuthenticateConnector(r.Context(), token, clientIP, strings.TrimSpace(r.Header.Get("X-Connector-Version")))
	return err == nil
}

// HandlePersonalForward handles GET /api/me/tunnels/{id}/forward (zero-trust L4 WebSocket stream forwarding).
func (h *EdgeTunnelHandler) HandlePersonalForward(w http.ResponseWriter, r *http.Request, userID, username, clientIP string) {
	if h.upgrader == nil {
		http.Error(w, "forward engine unavailable", http.StatusServiceUnavailable)
		return
	}
	// Defense-in-depth against CSWSH when authenticated by browser cookies instead of CLI Bearer token.
	if r.Header.Get("Origin") != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
		if !middleware.ValidateSameOrigin(r) {
			http.Error(w, "cross-origin websocket upgrade rejected", http.StatusForbidden)
			return
		}
	}
	id := strings.TrimSpace(r.PathValue("id"))
	svc, found, err := h.svc.GetService(r.Context(), id)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if !found {
		http.Error(w, "tunnel service not found", http.StatusNotFound)
		return
	}
	dec, err := h.svc.EvaluateZeroTrustAccess(r.Context(), svc, userID, clientIP)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if !dec.Allowed {
		h.svc.RecordAccessLog(r.Context(), netmodel.EdgeAccessLog{
			Kind:     netmodel.EdgeLogKindTunnelL4,
			Actor:    username,
			SourceIP: clientIP,
			Protocol: svc.Protocol,
			Target:   svc.ID,
			Action:   "deny",
			Reason:   dec.Reason,
		})
		http.Error(w, dec.Reason, http.StatusForbidden)
		return
	}
	if !h.acquireConn(svc) {
		http.Error(w, "service max connections exceeded", http.StatusTooManyRequests)
		return
	}
	defer h.releaseConn(svc.ID)

	inBytes, outBytes, bridgeErr := h.upgrader.BridgeForwardStream(w, r, func(ctx context.Context) (net.Conn, error) {
		return h.svc.DialService(ctx, svc)
	})
	action := "allow"
	reason := "zero_trust l4 forward"
	if bridgeErr != nil {
		reason = bridgeErr.Error()
	}
	h.svc.RecordAccessLog(context.Background(), netmodel.EdgeAccessLog{
		Kind:     netmodel.EdgeLogKindTunnelL4,
		Actor:    username,
		SourceIP: clientIP,
		Protocol: svc.Protocol,
		Target:   svc.ID,
		Action:   action,
		Reason:   reason,
		BytesIn:  inBytes,
		BytesOut: outBytes,
	})
}

// TryServePublicHost checks if r.Host matches an L7 TunnelService PublicHost and serves either
// controlled public reverse proxying or zero-trust authenticated reverse proxying over the outbound connector tunnel.
func (h *EdgeTunnelHandler) TryServePublicHost(
	w http.ResponseWriter,
	r *http.Request,
	auth middleware.SessionAuthenticator,
	bearer middleware.BearerAuthenticator,
	clientIP string,
) bool {
	host := extractHostOnly(r.Host)
	if host == "" {
		return false
	}
	svc, found, err := h.svc.FindServiceByPublicHost(r.Context(), host)
	if err != nil || !found || !svc.IsL7() {
		return false
	}

	actor := "public"
	auditReason := "controlled public l7 tunnel"

	switch svc.AccessMode {
	case netmodel.TunnelAccessPublic:
		dec, err := h.svc.EvaluatePublicAccess(r.Context(), svc, clientIP)
		if err != nil {
			http.Error(w, "tunnel evaluation failed", http.StatusInternalServerError)
			return true
		}
		if !dec.Allowed {
			status := http.StatusForbidden
			if dec.RateLimited {
				status = http.StatusTooManyRequests
			}
			h.svc.RecordAccessLog(r.Context(), netmodel.EdgeAccessLog{
				Kind:     netmodel.EdgeLogKindTunnelL7,
				Actor:    "public",
				SourceIP: clientIP,
				Protocol: svc.Protocol,
				Target:   svc.PublicHost,
				Action:   "deny",
				Reason:   dec.Reason,
			})
			http.Error(w, dec.Reason, status)
			return true
		}
	case netmodel.TunnelAccessZeroTrust:
		userID, username, authed := authenticateL7TunnelRequest(r, auth, bearer, clientIP)
		if !authed {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "请先登录门户或携带有效的个人 Bearer 令牌访问该零信任穿透应用", http.StatusUnauthorized)
			return true
		}
		dec, err := h.svc.EvaluateZeroTrustAccess(r.Context(), svc, userID, clientIP)
		if err != nil {
			http.Error(w, "tunnel authorization failed", http.StatusInternalServerError)
			return true
		}
		if !dec.Allowed {
			h.svc.RecordAccessLog(r.Context(), netmodel.EdgeAccessLog{
				Kind:     netmodel.EdgeLogKindTunnelL7,
				Actor:    username,
				SourceIP: clientIP,
				Protocol: svc.Protocol,
				Target:   svc.PublicHost,
				Action:   "deny",
				Reason:   dec.Reason,
			})
			http.Error(w, dec.Reason, http.StatusForbidden)
			return true
		}
		actor = username
		auditReason = "zero_trust l7 tunnel"
	default:
		return false
	}

	if !h.acquireConn(svc) {
		http.Error(w, "service max connections exceeded", http.StatusTooManyRequests)
		return true
	}
	defer h.releaseConn(svc.ID)

	// Relax per-request HTTP server timeouts for WebSocket upgrades, SSE, and large uploads/downloads.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	targetURL := &url.URL{
		Scheme: svc.Protocol,
		Host:   svc.LocalTarget,
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return h.svc.DialService(ctx, svc)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: svc.Protocol == netmodel.TunnelProtoHTTPS},
		ResponseHeaderTimeout: 30 * time.Second,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = targetURL.Host
			stripTunnelPlatformHeaders(pr.Out)
			pr.Out.Header.Set("X-Forwarded-For", clientIP)
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			if svc.AccessMode == netmodel.TunnelAccessZeroTrust && actor != "" {
				pr.Out.Header.Set("X-Tunnel-User", actor)
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(rw, "edge connector upstream unavailable", http.StatusBadGateway)
		},
	}

	cw := &countingResponseWriter{ResponseWriter: w}
	proxy.ServeHTTP(cw, r)

	h.svc.RecordAccessLog(context.Background(), netmodel.EdgeAccessLog{
		Kind:     netmodel.EdgeLogKindTunnelL7,
		Actor:    actor,
		SourceIP: clientIP,
		Protocol: svc.Protocol,
		Target:   svc.PublicHost,
		Action:   "allow",
		Reason:   auditReason,
		BytesOut: cw.bytesWritten,
	})
	return true
}

func authenticateL7TunnelRequest(
	r *http.Request,
	auth middleware.SessionAuthenticator,
	bearer middleware.BearerAuthenticator,
	clientIP string,
) (userID, username string, ok bool) {
	// 1. Check Bearer token if provided.
	if bearer != nil {
		if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			tok := strings.TrimSpace(authz[len("bearer "):])
			if sess, _, valid, err := bearer.AuthenticateBearer(r.Context(), tok, clientIP); err == nil && valid && sess.User.ID != "" {
				return sess.User.ID, sess.User.Username, true
			}
		}
	}
	if auth == nil {
		return "", "", false
	}
	// 2. Check portal session cookies (personal first, then admin).
	for _, realm := range []authmodel.SessionRealm{authmodel.RealmPersonal, authmodel.RealmAdmin} {
		c, err := r.Cookie(realm.CookieName())
		if err != nil || strings.TrimSpace(c.Value) == "" {
			continue
		}
		rec, found := auth.LookupSession(r.Context(), realm, c.Value)
		if !found {
			continue
		}
		if sess, valid, err := auth.ResolvePrincipal(r.Context(), rec, c.Value); err == nil && valid && sess.User.ID != "" {
			return sess.User.ID, sess.User.Username, true
		}
	}
	return "", "", false
}

func stripTunnelPlatformHeaders(req *http.Request) {
	req.Header.Del("X-CSRF-Token")
	req.Header.Del("X-Session-Realm")
	req.Header.Del("Forwarded")
	for k := range req.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-ztna-") || strings.EqualFold(k, "x-tunnel-user") {
			req.Header.Del(k)
		}
	}
	cookies := req.Cookies()
	if len(cookies) == 0 {
		return
	}
	adminCookie := authmodel.RealmAdmin.CookieName()
	personalCookie := authmodel.RealmPersonal.CookieName()
	kept := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c.Name == adminCookie || c.Name == personalCookie || c.Name == "vpn_ztna_host_session" {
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

func (h *EdgeTunnelHandler) acquireConn(svc netmodel.TunnelService) bool {
	if svc.MaxConnections <= 0 {
		return true
	}
	h.activeMu.Lock()
	defer h.activeMu.Unlock()
	if h.activeConns[svc.ID] >= svc.MaxConnections {
		return false
	}
	h.activeConns[svc.ID]++
	return true
}

func (h *EdgeTunnelHandler) releaseConn(id string) {
	h.activeMu.Lock()
	if h.activeConns[id] > 0 {
		h.activeConns[id]--
	}
	h.activeMu.Unlock()
}

func extractHostOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return netmodel.NormalizeSNIHost(raw)
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytesWritten int64
}

func (c *countingResponseWriter) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.bytesWritten += int64(n)
	return n, err
}

func (c *countingResponseWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (c *countingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := c.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("edge tunnel response writer does not support hijack")
	}
	return hj.Hijack()
}

func (c *countingResponseWriter) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}

var _ io.Writer = (*countingResponseWriter)(nil)
