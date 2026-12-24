package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type failingGateway struct{}

func (failingGateway) ApplyPolicy(context.Context, gateway.Snapshot) (gateway.PolicyStatus, error) {
	return gateway.PolicyStatus{}, errors.New("gateway down")
}
func (failingGateway) ReadPolicy(context.Context) (gateway.PolicyStatus, error) {
	return gateway.PolicyStatus{}, errors.New("gateway down")
}
func (failingGateway) Isolate(context.Context, uint64, []netip.Addr) (gateway.PolicyStatus, error) {
	return gateway.PolicyStatus{}, errors.New("gateway down")
}

func TestSimulateEndpointPermissionsAndModuleClipping(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "admin-password"); err != nil {
		t.Fatal(err)
	}
	alice, err := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	resAdmin, err := service.CreateAccount(ctx, "local:admin", "resadmin", "ResAdmin", "resadmin-pass")
	if err != nil {
		t.Fatal(err)
	}
	sessAdmin, err := service.CreateAccount(ctx, "local:admin", "sessadmin", "SessAdmin", "sessadmin-pass")
	if err != nil {
		t.Fatal(err)
	}
	enableAdmin := true
	if err := service.UpdateAccount(ctx, "local:admin", resAdmin.ID, nil, &enableAdmin); err != nil {
		t.Fatal(err)
	}
	if err := service.SetAdminModules(ctx, "local:admin", resAdmin.ID, []domain.Module{domain.ModuleResources}); err != nil {
		t.Fatal(err)
	}
	if err := service.UpdateAccount(ctx, "local:admin", sessAdmin.ID, nil, &enableAdmin); err != nil {
		t.Fatal(err)
	}
	if err := service.SetAdminModules(ctx, "local:admin", sessAdmin.ID, []domain.Module{domain.ModuleSessions}); err != nil {
		t.Fatal(err)
	}
	if err := service.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.WireGuard = &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.9.0.0/24"), MTU: 1420}
		s.Resources = map[string]domain.ResourceAddresses{"db": {netip.MustParsePrefix("10.0.0.13/32")}}
		s.ResourceNames = map[string]string{"db": "数据库"}
		s.Grants = []domain.Grant{{Kind: domain.UserSubject, SubjectID: alice.ID, ResourceID: "db"}}
		s.Devices = []domain.Device{{ID: "dev-wg-alice", UserID: alice.ID, Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.5"), PublicKey: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	gw := &fakePolicyGateway{status: gateway.PolicyStatus{Version: 1, Isolated: []netip.Addr{netip.MustParseAddr("10.9.0.5")}}}
	handler := New(Options{DB: service, Publisher: newTestPublisher(service, gw)})

	login := func(username, password string) (*http.Cookie, string) {
		body, _ := json.Marshal(map[string]string{"Username": username, "Password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(string(body)))
		req.Header.Set("X-Session-Realm", "admin")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body.String())
		}
		var out struct{ CSRF string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Result().Cookies()[0], out.CSRF
	}

	simulate := func(cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/policy/simulate", strings.NewReader(`{"UserID":"`+alice.ID+`","TargetIP":"10.0.0.13"}`))
		req.Header.Set("X-Session-Realm", "admin")
		req.Header.Set("X-CSRF-Token", csrf)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// ModuleSessions-only admin is forbidden (403).
	sessCookie, sessCSRF := login("sessadmin", "sessadmin-pass")
	if rec := simulate(sessCookie, sessCSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for sessions-only admin, got %d %s", rec.Code, rec.Body.String())
	}

	// ModuleResources-only admin gets 200 with UserStatus, Devices, AnyIsolated, and GatewayStatusAvailable clipped.
	resCookie, resCSRF := login("resadmin", "resadmin-pass")
	rec := simulate(resCookie, resCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for resources admin, got %d %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, forbidden := range []string{"UserStatus", "TunnelIP", "dev-wg-alice", "AnyIsolated", `"GatewayStatusAvailable":true`, `"HasWireGuard":true`} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("clipped response leaked %q: %s", forbidden, raw)
		}
	}

	// SuperAdmin gets full UserStatus and Devices including Isolated status.
	superCookie, superCSRF := login("admin", "admin-password")
	superRec := simulate(superCookie, superCSRF)
	if superRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for superadmin, got %d %s", superRec.Code, superRec.Body.String())
	}
	superRaw := superRec.Body.String()
	for _, expected := range []string{"UserStatus", "10.9.0.5", "dev-wg-alice", "AnyIsolated"} {
		if !strings.Contains(superRaw, expected) {
			t.Fatalf("superadmin response missing %q: %s", expected, superRaw)
		}
	}

	// Gateway unavailable degrades gracefully to 200 with GatewayStatusAvailable=false.
	degraded := New(Options{DB: service, Publisher: newTestPublisher(service, failingGateway{})})
	dLogin := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	dLogin.Header.Set("X-Session-Realm", "admin")
	dLoginRec := httptest.NewRecorder()
	degraded.ServeHTTP(dLoginRec, dLogin)
	var dOut struct{ CSRF string }
	_ = json.Unmarshal(dLoginRec.Body.Bytes(), &dOut)
	dReq := httptest.NewRequest(http.MethodPost, "/api/policy/simulate", strings.NewReader(`{"UserID":"`+alice.ID+`","TargetIP":"10.0.0.13"}`))
	dReq.Header.Set("X-Session-Realm", "admin")
	dReq.Header.Set("X-CSRF-Token", dOut.CSRF)
	dReq.AddCookie(dLoginRec.Result().Cookies()[0])
	dRec := httptest.NewRecorder()
	degraded.ServeHTTP(dRec, dReq)
	if dRec.Code != http.StatusOK || !strings.Contains(dRec.Body.String(), `"GatewayStatusAvailable":false`) {
		t.Fatalf("expected graceful degradation, got %d %s", dRec.Code, dRec.Body.String())
	}
}
