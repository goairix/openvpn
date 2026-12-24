package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
)

func TestDiagnosticsEndpointPermissions(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "diag.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc := application.New(db)
	if err := svc.BootstrapAdmin(ctx, "admin", "admin-password-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(ctx, "local:admin", "op", "Op", "operator-pass-123"); err != nil {
		t.Fatal(err)
	}
	enabled, isAdmin := true, true
	if err := svc.UpdateAccount(ctx, "local:admin", "local:op", &enabled, &isAdmin); err != nil {
		t.Fatal(err)
	}

	app := New(Options{
		DB: svc,
		Diagnostics: func(context.Context) (gatewayruntime.Diagnostics, error) {
			return gatewayruntime.Diagnostics{
				Firewall: gatewayruntime.FirewallDiag{Version: 5, NAT: true, AuthorizedDevices: 2},
			}, nil
		},
	})
	state, _ := svc.State(ctx)
	_ = app.saveSession(ctx, "op-tok", session{
		realm: adminRealm, userID: "local:op", passwordHash: state.PasswordHashes["local:op"],
		csrf: "csrf", expires: time.Now().Add(time.Hour),
	}, time.Now())

	// Without sessions/vpn module: 403.
	req := httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil)
	req.Header.Set("X-Session-Realm", "admin")
	req.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "op-tok"})
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without module, got %d", rec.Code)
	}

	// With ModuleVPN: 200.
	if err := svc.SetAdminModules(ctx, "local:admin", "local:op", []domain.Module{domain.ModuleVPN}); err != nil {
		t.Fatal(err)
	}
	rec2 := httptest.NewRecorder()
	app.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with vpn module, got %d", rec2.Code)
	}
	var got gatewayruntime.Diagnostics
	if err := json.Unmarshal(rec2.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Firewall.Version != 5 || !got.Firewall.NAT || got.Firewall.AuthorizedDevices != 2 {
		t.Fatalf("unexpected diagnostics payload: %+v", got)
	}
}
