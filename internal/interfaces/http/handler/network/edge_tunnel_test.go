package network_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
)

type stubConfigRepo struct {
	netrepo.NetworkConfigRepository
	policy netmodel.EdgeTunnelPolicy
}

func (r *stubConfigRepo) ReadEdgeTunnelPolicy(_ context.Context) (netmodel.EdgeTunnelPolicy, error) {
	return r.policy, nil
}
func (r *stubConfigRepo) SaveEdgeTunnelPolicy(_ context.Context, p netmodel.EdgeTunnelPolicy) error {
	r.policy = p
	return nil
}
func (r *stubConfigRepo) ListSNIRoutes(_ context.Context) ([]netmodel.TLSPassthroughRoute, error) {
	return nil, nil
}
func (r *stubConfigRepo) HasPublicHostConflict(_ context.Context, _ string) (string, error) {
	return "", nil
}
func (r *stubConfigRepo) HasResource(_ context.Context, _ string) (bool, error) {
	return true, nil
}
func (r *stubConfigRepo) RecordAudit(_ context.Context, _, _ string) error { return nil }

type stubAccessPort struct {
	allowUsers map[string]bool
}

func (a stubAccessPort) CheckResourceAccess(_ context.Context, userID, resourceID, _ string) (netapp.ResourceAccessDecision, error) {
	if a.allowUsers[userID] {
		return netapp.ResourceAccessDecision{Allowed: true, ResourceName: resourceID}, nil
	}
	return netapp.ResourceAccessDecision{Allowed: false, Reason: "无此资源权限"}, nil
}

type stubIDGen struct{ n int }

func (g *stubIDGen) NewHex(_ int) (string, error) {
	g.n++
	return fmt.Sprintf("a1b2%02x", g.n), nil
}

type stubClock struct{ now time.Time }

func (c *stubClock) Now() time.Time { return c.now }

func TestPublicTunnelGlobalKillSwitchExpiryCIDRAndRateLimit(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "edge-public.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	clk := &stubClock{now: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	cfgRepo := &stubConfigRepo{policy: netmodel.EdgeTunnelPolicy{AllowPublicTunnels: true, PortRangeStart: 30000, PortRangeEnd: 39999}}
	svc := netapp.NewEdgeTunnelService(cfgRepo, db, nil, &stubIDGen{}, clk, nil, stubAccessPort{allowUsers: map[string]bool{"alice": true}})

	issued, err := svc.CreateConnector(ctx, "admin", netmodel.EdgeConnector{Name: "Edge"})
	if err != nil {
		t.Fatalf("CreateConnector: %v", err)
	}

	exp := clk.now.Add(time.Hour)
	pubSvc, err := svc.SaveService(ctx, "admin", netmodel.TunnelService{
		Name:               "Public Hook",
		ConnectorID:        issued.Connector.ID,
		Protocol:           netmodel.TunnelProtoHTTP,
		LocalTarget:        "10.60.1.20:8080",
		AccessMode:         netmodel.TunnelAccessPublic,
		PublicHost:         "hook.vpn.example.com",
		AllowedSourceCIDRs: []string{"198.51.100.0/24"},
		RateLimitRPS:       1,
		RateLimitBurst:     2,
		ExpiresAt:          &exp,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("SaveService(public): %v", err)
	}

	ztSvc, err := svc.SaveService(ctx, "admin", netmodel.TunnelService{
		Name:        "ZT DB",
		ConnectorID: issued.Connector.ID,
		Protocol:    netmodel.TunnelProtoTCP,
		LocalTarget: "10.60.1.30:5432",
		AccessMode:  netmodel.TunnelAccessZeroTrust,
		ResourceID:  "res-db",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("SaveService(zt): %v", err)
	}

	h := nethandler.NewEdgeTunnelHandler(svc, nil)

	// 1. Disallowed source IP is blocked with 403.
	req := httptest.NewRequest(http.MethodGet, "https://hook.vpn.example.com/", nil)
	req.Host = "hook.vpn.example.com"
	rec := httptest.NewRecorder()
	if !h.TryServePublicHost(rec, req, nil, nil, "203.0.113.99") || rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed IP, got handled=%v code=%d", true, rec.Code)
	}

	// 2. Burst rate limit (burst=2): 3rd immediate request from allowlisted IP returns 429.
	for i := 0; i < 2; i++ {
		dec, err := svc.EvaluatePublicAccess(ctx, pubSvc, "198.51.100.10")
		if err != nil || !dec.Allowed {
			t.Fatalf("req %d expected allowed, got dec=%+v err=%v", i+1, dec, err)
		}
	}
	dec3, err := svc.EvaluatePublicAccess(ctx, pubSvc, "198.51.100.10")
	if err != nil || dec3.Allowed || !dec3.RateLimited {
		t.Fatalf("3rd burst request expected RateLimited=true, got %+v err=%v", dec3, err)
	}

	// 3. Global AllowPublicTunnels kill-switch immediately blocks public service while zero_trust stays allowed.
	clk.now = clk.now.Add(10 * time.Second)
	cfgRepo.policy.AllowPublicTunnels = false
	recKill := httptest.NewRecorder()
	h.TryServePublicHost(recKill, req, nil, nil, "198.51.100.10")
	if recKill.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when global AllowPublicTunnels=false, got %d", recKill.Code)
	}
	ztDec, err := svc.EvaluateZeroTrustAccess(ctx, ztSvc, "alice", "198.51.100.10")
	if err != nil || !ztDec.Allowed {
		t.Fatalf("zero_trust service should remain unaffected by public kill-switch: %+v err=%v", ztDec, err)
	}

	// 4. Re-enable global switch, advance clock past ExpiresAt -> blocked with 403.
	cfgRepo.policy.AllowPublicTunnels = true
	clk.now = exp.Add(time.Minute)
	decExp, err := svc.EvaluatePublicAccess(ctx, pubSvc, "198.51.100.10")
	if err != nil || decExp.Allowed {
		t.Fatalf("expired public service expected blocked, got %+v err=%v", decExp, err)
	}
}

func TestL4ForwardZeroTrustEnforcement(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "edge-zt.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	cfgRepo := &stubConfigRepo{policy: netmodel.EdgeTunnelPolicy{PortRangeStart: 30000, PortRangeEnd: 39999}}
	svc := netapp.NewEdgeTunnelService(cfgRepo, db, nil, &stubIDGen{}, &stubClock{now: time.Now().UTC()}, nil, stubAccessPort{
		allowUsers: map[string]bool{"alice": true},
	})
	issued, err := svc.CreateConnector(ctx, "admin", netmodel.EdgeConnector{Name: "Edge"})
	if err != nil {
		t.Fatalf("CreateConnector: %v", err)
	}
	ztSvc, err := svc.SaveService(ctx, "admin", netmodel.TunnelService{
		Name:        "Internal PG",
		ConnectorID: issued.Connector.ID,
		Protocol:    netmodel.TunnelProtoTCP,
		LocalTarget: "10.80.12.5:5432",
		AccessMode:  netmodel.TunnelAccessZeroTrust,
		ResourceID:  "res-pg",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("SaveService: %v", err)
	}

	// Unauthorized user bob is denied.
	decBob, err := svc.EvaluateZeroTrustAccess(ctx, ztSvc, "bob", "198.51.100.5")
	if err != nil || decBob.Allowed {
		t.Fatalf("expected bob denied, got %+v err=%v", decBob, err)
	}
	// Authorized user alice sees sanitized PersonalTunnelService without LocalTarget.
	listAlice, err := svc.ListPersonalTunnels(ctx, "alice", "198.51.100.5")
	if err != nil || len(listAlice) != 1 || listAlice[0].ID != ztSvc.ID || listAlice[0].ForwardCommand == "" {
		t.Fatalf("unexpected ListPersonalTunnels for alice: %+v err=%v", listAlice, err)
	}
	listBob, err := svc.ListPersonalTunnels(ctx, "bob", "198.51.100.5")
	if err != nil || len(listBob) != 0 {
		t.Fatalf("expected empty personal tunnels for bob, got %+v err=%v", listBob, err)
	}

	// Duplicate connector ID must be rejected with conflict instead of silently overwriting.
	if _, err := svc.CreateConnector(ctx, "admin", netmodel.EdgeConnector{ID: issued.Connector.ID, Name: "Dup"}); err == nil {
		t.Fatal("expected duplicate connector ID to return conflict error")
	}

	// Zero-trust L7 PublicHost request without auth returns 401 (handled by TryServePublicHost, not SPA fallback).
	ztL7, err := svc.SaveService(ctx, "admin", netmodel.TunnelService{
		Name:        "ZT Web",
		ConnectorID: issued.Connector.ID,
		Protocol:    netmodel.TunnelProtoHTTP,
		LocalTarget: "10.80.12.6:8080",
		AccessMode:  netmodel.TunnelAccessZeroTrust,
		ResourceID:  "res-pg",
		PublicHost:  "zt-app.vpn.example.com",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("SaveService(zt-l7): %v", err)
	}
	h := nethandler.NewEdgeTunnelHandler(svc, nil)
	req := httptest.NewRequest(http.MethodGet, "https://"+ztL7.PublicHost+"/", nil)
	req.Host = ztL7.PublicHost
	rec := httptest.NewRecorder()
	if !h.TryServePublicHost(rec, req, nil, nil, "198.51.100.5") || rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated zero_trust L7 request to return 401, got code=%d", rec.Code)
	}
}
