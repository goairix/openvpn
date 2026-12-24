package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

func TestObservabilitySamplerSessionHistoryAndCachedMetrics(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "obs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "admin-password"); err != nil {
		t.Fatal(err)
	}
	alice, _ := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password")
	if err := service.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.Devices = []domain.Device{
			{ID: "dev-ovpn-1", Name: "MacBook", UserID: alice.ID, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
			{ID: "dev-wg-1", Name: "iPhone", Protocol: domain.ProtocolWireGuard, UserID: alice.ID, TunnelIP: netip.MustParseAddr("10.9.0.2"), PublicKey: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Enabled: true},
		}
		s.WireGuard = &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.9.0.0/24"), MTU: 1420}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var rpcCalls atomic.Int32
	ovpnErr := false
	base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	liveSessions := []vpn.Session{{
		ClientID:      "42",
		CommonName:    "dev-ovpn-1",
		RemoteAddress: "203.0.113.5:50000",
		TunnelIP:      "10.8.0.2",
		ConnectedAt:   base,
		BytesReceived: 512,
		BytesSent:     1024,
	}}
	liveWG := []wireguard.PeerStatus{{
		DeviceID:      "dev-wg-1",
		LastHandshake: base.Add(10 * time.Second),
		ReceiveBytes:  1000,
		TransmitBytes: 2000,
	}}

	handler := New(Options{
		DB:        service,
		Publisher: newTestPublisher(service, &fakePolicyGateway{}),
		Sessions: func(context.Context) ([]vpn.Session, error) {
			rpcCalls.Add(1)
			if ovpnErr {
				return nil, errors.New("transient 503")
			}
			return liveSessions, nil
		},
		WireGuardPeers: func(context.Context) ([]wireguard.PeerStatus, error) {
			rpcCalls.Add(1)
			return liveWG, nil
		},
	})

	// 1. Sample 1: opens both OpenVPN and WireGuard sessions.
	handler.SampleObservability(ctx, base.Add(30*time.Second), 90)
	// 2. Sample 2: transient OpenVPN RPC error must NOT close the open OpenVPN session; WG delta increments.
	ovpnErr = true
	liveWG[0].ReceiveBytes = 1500
	liveWG[0].TransmitBytes = 2800
	handler.SampleObservability(ctx, base.Add(60*time.Second), 90)
	items, _, err := db.QuerySessionHistory(ctx, domain.SessionHistoryFilter{Protocol: "openvpn"})
	if err != nil || len(items) != 1 || items[0].DisconnectedAt != nil {
		t.Fatalf("transient RPC error should not close open OpenVPN session: %+v err=%v", items, err)
	}

	// 3. Sample 3: OpenVPN disconnects, WireGuard goes idle (>180s) -> both close cleanly.
	ovpnErr = false
	liveSessions = nil
	handler.SampleObservability(ctx, base.Add(5*time.Minute), 90)
	all, total, err := db.QuerySessionHistory(ctx, domain.SessionHistoryFilter{})
	if err != nil || total != 2 {
		t.Fatalf("expected 2 closed history sessions, got total=%d err=%v", total, err)
	}
	for _, rec := range all {
		if rec.DisconnectedAt == nil {
			t.Fatalf("expected closed session, got %+v", rec)
		}
		if rec.Protocol == domain.ProtocolWireGuard && (rec.BytesRx != 500 || rec.BytesTx != 800) {
			t.Fatalf("expected WG delta 500/800 (excluding baseline), got %d/%d", rec.BytesRx, rec.BytesTx)
		}
	}

	// 4. /metrics enforces Bearer token and performs ZERO additional gateway RPCs across 20 scrapes.
	callsBefore := rpcCalls.Load()
	metrics := handler.MetricsHandler("0123456789abcdef-secret-token")
	unauth := httptest.NewRecorder()
	metrics.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauth.Code)
	}
	for range 20 {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.Header.Set("Authorization", "Bearer 0123456789abcdef-secret-token")
		rec := httptest.NewRecorder()
		metrics.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vpn_users_total{status=\"enabled\"}") {
			t.Fatalf("metrics scrape failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	if rpcCalls.Load() != callsBefore {
		t.Fatalf("/metrics triggered %d gateway RPCs on scrape (must be 0)", rpcCalls.Load()-callsBefore)
	}

	// 5. LoadMetricsToken rejects short (<16 byte) tokens; ValidateMetricsListener enforces loopback/token.
	shortFile := filepath.Join(t.TempDir(), "short-token")
	_ = os.WriteFile(shortFile, []byte("short"), 0600)
	if _, err := LoadMetricsToken(shortFile); err == nil {
		t.Fatal("accepted <16 byte metrics token")
	}
	if err := ValidateMetricsListener("0.0.0.0:9100", ""); err == nil {
		t.Fatal("expected non-loopback metrics listener without token to be rejected")
	}
	if err := ValidateMetricsListener("127.0.0.1:9100", ""); err != nil {
		t.Fatalf("loopback metrics listener without token should be allowed: %v", err)
	}
	if err := ValidateMetricsListener("0.0.0.0:9100", "0123456789abcdef"); err != nil {
		t.Fatalf("non-loopback metrics listener with token should be allowed: %v", err)
	}

	// 6. GET /api/sessions/history returns paginated JSON.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	loginReq.Header.Set("X-Session-Realm", "admin")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	hReq := httptest.NewRequest(http.MethodGet, "/api/sessions/history?page=1&pageSize=10", nil)
	hReq.Header.Set("X-Session-Realm", "admin")
	hReq.AddCookie(loginRec.Result().Cookies()[0])
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /api/sessions/history: %d %s", hRec.Code, hRec.Body.String())
	}
	var out struct {
		Items []domain.SessionHistoryRecord
		Total int
	}
	if err := json.Unmarshal(hRec.Body.Bytes(), &out); err != nil || out.Total != 2 {
		t.Fatalf("unexpected history response: %+v err=%v", out, err)
	}

	// 7. Transient RPC error preserves active session gauges instead of resetting to 0.
	liveSessions = []vpn.Session{{ClientID: "c2", CommonName: "dev-ovpn-1", TunnelIP: "10.8.0.2", RemoteAddress: "198.51.100.2:1234", ConnectedAt: base.Add(10 * time.Minute)}}
	ovpnErr = false
	handler.SampleObservability(ctx, base.Add(10*time.Minute), 90)
	ovpnErr = true
	handler.SampleObservability(ctx, base.Add(10*time.Minute+30*time.Second), 90)
	recPreserved := httptest.NewRecorder()
	reqPreserved := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqPreserved.Header.Set("Authorization", "Bearer 0123456789abcdef-secret-token")
	metrics.ServeHTTP(recPreserved, reqPreserved)
	if !strings.Contains(recPreserved.Body.String(), "openvpn_active_sessions 1\n") {
		t.Fatalf("expected active session gauge to be preserved across RPC error, got:\n%s", recPreserved.Body.String())
	}
}
