package network

import (
	"context"
	"crypto/tls"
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
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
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

// HandlePersonalForward handles GET /api/me/tunnels/{id}/forward (zero-trust L4 WebSocket stream forwarding).
func (h *EdgeTunnelHandler) HandlePersonalForward(w http.ResponseWriter, r *http.Request, userID, username, clientIP string) {
	if h.upgrader == nil {
		http.Error(w, "forward engine unavailable", http.StatusServiceUnavailable)
		return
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

// TryServePublicHost checks if r.Host matches an L7 TunnelService PublicHost and serves controlled public
// reverse proxying over the outbound connector tunnel. Returns true if the request was handled.
func (h *EdgeTunnelHandler) TryServePublicHost(w http.ResponseWriter, r *http.Request, clientIP string) bool {
	host := extractHostOnly(r.Host)
	if host == "" {
		return false
	}
	svc, found, err := h.svc.FindServiceByPublicHost(r.Context(), host)
	if err != nil || !found || !svc.IsL7() {
		return false
	}
	if svc.AccessMode != netmodel.TunnelAccessPublic {
		return false
	}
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
	if !h.acquireConn(svc) {
		http.Error(w, "service max connections exceeded", http.StatusTooManyRequests)
		return true
	}
	defer h.releaseConn(svc.ID)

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

	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = transport
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Header.Del("Cookie")
		req.Header.Set("X-Forwarded-For", clientIP)
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, pErr error) {
		http.Error(rw, "edge connector upstream unavailable: "+pErr.Error(), http.StatusBadGateway)
	}

	cw := &countingResponseWriter{ResponseWriter: w}
	proxy.ServeHTTP(cw, r)

	h.svc.RecordAccessLog(context.Background(), netmodel.EdgeAccessLog{
		Kind:     netmodel.EdgeLogKindTunnelL7,
		Actor:    "public",
		SourceIP: clientIP,
		Protocol: svc.Protocol,
		Target:   svc.PublicHost,
		Action:   "allow",
		Reason:   "controlled public l7 tunnel",
		BytesOut: cw.bytesWritten,
	})
	return true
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

var _ io.Writer = (*countingResponseWriter)(nil)
