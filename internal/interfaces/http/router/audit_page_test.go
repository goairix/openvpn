package router_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestAuditPaginationAndStateCap(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc := application.New(db)
	if err := svc.BootstrapAdmin(ctx, "admin", "secret-pass"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(ctx, "local:admin", "operator", "Operator", "operator-pass"); err != nil {
		t.Fatal(err)
	}
	enabled, isAdmin := true, true
	if err := svc.UpdateAccount(ctx, "local:admin", "local:operator", &enabled, &isAdmin); err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		if err := svc.Record(ctx, "local:admin", fmt.Sprintf("profile.download dev-%02d", i)); err != nil {
			t.Fatal(err)
		}
	}

	app := New(Options{DB: svc})
	state, err := svc.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.saveSession(ctx, "admin-tok", session{
		realm: adminRealm, userID: "local:admin", passwordHash: state.PasswordHashes["local:admin"],
		csrf: "csrf", expires: time.Now().Add(time.Hour),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := app.saveSession(ctx, "op-tok", session{
		realm: adminRealm, userID: "local:operator", passwordHash: state.PasswordHashes["local:operator"],
		csrf: "csrf", expires: time.Now().Add(time.Hour),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Operator without ModuleAudit is denied GET /api/audit.
	denied := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	denied.Header.Set("X-Session-Realm", "admin")
	denied.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "op-tok"})
	deniedRec := httptest.NewRecorder()
	app.ServeHTTP(deniedRec, denied)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("operator without audit module got %d, want 403", deniedRec.Code)
	}

	// Paginated GET /api/audit returns newest-first slice with accurate Total.
	req := httptest.NewRequest(http.MethodGet, "/api/audit?page=1&pageSize=10", nil)
	req.Header.Set("X-Session-Realm", "admin")
	req.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "admin-tok"})
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit: %d %s", rec.Code, rec.Body.String())
	}
	var pageResp struct {
		Items    []auditEntry
		Total    int
		Page     int
		PageSize int
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pageResp); err != nil {
		t.Fatal(err)
	}
	if len(pageResp.Items) != 10 || pageResp.Total < 60 || pageResp.Items[0].Action != "profile.download dev-59" {
		t.Fatalf("unexpected audit page response: len=%d total=%d first=%+v", len(pageResp.Items), pageResp.Total, pageResp.Items[0])
	}

	// Search query filters server-side.
	search := httptest.NewRequest(http.MethodGet, "/api/audit?q=dev-07", nil)
	search.Header.Set("X-Session-Realm", "admin")
	search.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "admin-tok"})
	searchRec := httptest.NewRecorder()
	app.ServeHTTP(searchRec, search)
	var searchResp struct {
		Items []auditEntry
		Total int
	}
	if err := json.Unmarshal(searchRec.Body.Bytes(), &searchResp); err != nil {
		t.Fatal(err)
	}
	if searchResp.Total != 1 || len(searchResp.Items) != 1 || searchResp.Items[0].Action != "profile.download dev-07" {
		t.Fatalf("unexpected search response: %+v", searchResp)
	}

	// Granting ModuleAudit allows operator to query /api/audit and receive capped /api/state Audit.
	if err := svc.SetAdminModules(ctx, "local:admin", "local:operator", []domain.Module{domain.ModuleAudit}); err != nil {
		t.Fatal(err)
	}
	allowed := httptest.NewRequest(http.MethodGet, "/api/audit?pageSize=5", nil)
	allowed.Header.Set("X-Session-Realm", "admin")
	allowed.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "op-tok"})
	allowedRec := httptest.NewRecorder()
	app.ServeHTTP(allowedRec, allowed)
	if allowedRec.Code != http.StatusOK {
		t.Fatalf("operator with audit module got %d, want 200", allowedRec.Code)
	}

	// GET /api/state caps inline Audit list to 50 entries.
	stateReq := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	stateReq.Header.Set("X-Session-Realm", "admin")
	stateReq.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "op-tok"})
	stateRec := httptest.NewRecorder()
	app.ServeHTTP(stateRec, stateReq)
	var stateResp struct {
		Audit []auditEntry
	}
	if err := json.Unmarshal(stateRec.Body.Bytes(), &stateResp); err != nil {
		t.Fatal(err)
	}
	if len(stateResp.Audit) != 50 {
		t.Fatalf("expected /api/state Audit capped at 50, got %d", len(stateResp.Audit))
	}

	// Huge page parameter must not overflow or panic.
	huge := httptest.NewRequest(http.MethodGet, "/api/audit?page=500000000000000000&pageSize=20", nil)
	huge.Header.Set("X-Session-Realm", "admin")
	huge.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "op-tok"})
	hugeRec := httptest.NewRecorder()
	app.ServeHTTP(hugeRec, huge)
	if hugeRec.Code != http.StatusOK {
		t.Fatalf("huge page returned %d, want 200", hugeRec.Code)
	}
}
