package router_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/goairix/openvpn/internal/di"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestOverviewEndpointRBACClipping(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "overview.db")
	app, err := di.InitAdminApp(ctx, di.AdminConfig{
		ListenAddr:       "127.0.0.1:0",
		DatabasePath:     dbPath,
		Driver:           "sqlite",
		PasswordOverride: "super-password-123",
	})
	if err != nil {
		t.Fatalf("InitAdminApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	mgmt := legacyapp.New(app.Store)
	// Create a regular non-admin user and a resources-only ordinary admin.
	if _, err := mgmt.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-pass-123"); err != nil {
		t.Fatalf("create alice: %v", err)
	}
	resAdmin, err := mgmt.CreateAccount(ctx, "local:admin", "resadmin", "Res Admin", "resadmin-pass-123")
	if err != nil {
		t.Fatalf("create resadmin: %v", err)
	}
	enabled, isAdmin := true, true
	if err := mgmt.UpdateAccount(ctx, "local:admin", resAdmin.ID, &enabled, &isAdmin); err != nil {
		t.Fatalf("promote resadmin: %v", err)
	}
	if err := mgmt.SetAdminModules(ctx, "local:admin", resAdmin.ID, []domain.Module{domain.ModuleResources}); err != nil {
		t.Fatalf("set modules: %v", err)
	}

	// 1. Unauthenticated -> 401
	unauthRec := httptest.NewRecorder()
	app.Handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthRec.Code)
	}

	// 2. Non-admin personal user -> 403 (even with valid personal realm session)
	aliceCookie := loginRealmCookie(t, app.Handler, "personal", "alice", "alice-pass-123")
	aliceReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	aliceReq.Header.Set("X-Session-Realm", "personal")
	aliceReq.AddCookie(aliceCookie)
	aliceRec := httptest.NewRecorder()
	app.Handler.ServeHTTP(aliceRec, aliceReq)
	if aliceRec.Code != http.StatusForbidden {
		t.Fatalf("non-admin status = %d, want 403", aliceRec.Code)
	}

	// 2b. Zero-module ordinary admin -> 403
	emptyAdmin, err := mgmt.CreateAccount(ctx, "local:admin", "emptyadmin", "Empty Admin", "emptyadmin-pass-123")
	if err != nil {
		t.Fatalf("create emptyadmin: %v", err)
	}
	if err := mgmt.UpdateAccount(ctx, "local:admin", emptyAdmin.ID, &enabled, &isAdmin); err != nil {
		t.Fatalf("promote emptyadmin: %v", err)
	}
	emptyCookie := loginRealmCookie(t, app.Handler, "admin", "emptyadmin", "emptyadmin-pass-123")
	emptyReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	emptyReq.AddCookie(emptyCookie)
	emptyRec := httptest.NewRecorder()
	app.Handler.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusForbidden {
		t.Fatalf("zero-module admin status = %d, want 403", emptyRec.Code)
	}

	// 3. Resources-only admin -> 200 with module-clipped services
	resCookie := loginRealmCookie(t, app.Handler, "admin", "resadmin", "resadmin-pass-123")
	resReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	resReq.AddCookie(resCookie)
	resRec := httptest.NewRecorder()
	app.Handler.ServeHTTP(resRec, resReq)
	if resRec.Code != http.StatusOK {
		t.Fatalf("resadmin status = %d, want 200: %s", resRec.Code, resRec.Body.String())
	}
	var resView obsmodel.SystemOverview
	if err := json.Unmarshal(resRec.Body.Bytes(), &resView); err != nil {
		t.Fatalf("decode resadmin overview: %v", err)
	}
	if resView.CanDiagnose {
		t.Error("resources-only admin should not have CanDiagnose")
	}
	seenKeys := map[string]bool{}
	for _, svc := range resView.Services {
		seenKeys[svc.Key] = true
	}
	if !seenKeys["resources"] || !seenKeys["ztna"] {
		t.Errorf("expected resources and ztna services for resadmin, got keys %v", seenKeys)
	}
	for _, forbidden := range []string{"users", "directory", "cluster", "openvpn", "wireguard", "sites", "security"} {
		if seenKeys[forbidden] {
			t.Errorf("resources-only admin must not see %q service", forbidden)
		}
	}

	// 4. SuperAdmin -> 200 with full platform services and host metrics
	superCookie := loginRealmCookie(t, app.Handler, "admin", "admin", "super-password-123")
	superReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	superReq.AddCookie(superCookie)
	superRec := httptest.NewRecorder()
	app.Handler.ServeHTTP(superRec, superReq)
	if superRec.Code != http.StatusOK {
		t.Fatalf("superadmin status = %d, want 200: %s", superRec.Code, superRec.Body.String())
	}
	var superView obsmodel.SystemOverview
	if err := json.Unmarshal(superRec.Body.Bytes(), &superView); err != nil {
		t.Fatalf("decode superadmin overview: %v", err)
	}
	if superView.Host.Hostname == "" || superView.Process.PID <= 0 {
		t.Errorf("expected host and process metadata, got host=%+v proc=%+v", superView.Host, superView.Process)
	}
	if !superView.CanDiagnose || !superView.CanPublish {
		t.Errorf("expected superadmin CanDiagnose and CanPublish to be true")
	}
	superKeys := map[string]bool{}
	for _, svc := range superView.Services {
		superKeys[svc.Key] = true
	}
	for _, want := range []string{"policy", "openvpn", "wireguard", "ipsec", "sites", "users", "resources", "ztna", "dns_proxy", "directory", "security", "cluster"} {
		if !superKeys[want] {
			t.Errorf("expected superadmin to see %q service, got %v", want, superKeys)
		}
	}
}

func loginRealmCookie(t *testing.T, handler http.Handler, realm, username, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"Username": username,
		"Password": password,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/session", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if realm != "" {
		req.Header.Set("X-Session-Realm", realm)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s (%s) status = %d: %s", username, realm, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session cookie returned for %s", username)
	return nil
}
