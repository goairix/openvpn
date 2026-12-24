package router_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestAuditFilterAndExportCSVFormulaSanitization(t *testing.T) {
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
	if err := service.Record(ctx, "local:admin", `resource.save r1 name=" =SUM(1+1)"`); err != nil {
		t.Fatal(err)
	}
	if err := service.Record(ctx, "system", "grant.expire count=2"); err != nil {
		t.Fatal(err)
	}

	handler := New(Options{DB: service})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	loginReq.Header.Set("X-Session-Realm", "admin")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	cookie := loginRec.Result().Cookies()[0]

	// Filter by actor=system and action=grant.expire.
	req := httptest.NewRequest(http.MethodGet, "/api/audit?actor=system&action=grant.expire", nil)
	req.Header.Set("X-Session-Realm", "admin")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit filtered: %d %s", rec.Code, rec.Body.String())
	}
	var pageOut struct {
		Items []auditEntry
		Total int
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pageOut); err != nil {
		t.Fatal(err)
	}
	if pageOut.Total != 1 || len(pageOut.Items) != 1 || pageOut.Items[0].Operation != "限时授权到期自动撤销" {
		t.Fatalf("unexpected filtered audit: %+v", pageOut)
	}

	// CSV export sanitizes formula payloads even with leading whitespace.
	csvReq := httptest.NewRequest(http.MethodGet, "/api/audit/export?format=csv&action=resource.save", nil)
	csvReq.Header.Set("X-Session-Realm", "admin")
	csvReq.AddCookie(cookie)
	csvRec := httptest.NewRecorder()
	handler.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit/export csv: %d %s", csvRec.Code, csvRec.Body.String())
	}
	body := strings.TrimPrefix(csvRec.Body.String(), "\xef\xbb\xbf")
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected header + 1 row, got %d rows: %v", len(rows), rows)
	}
	if !strings.HasPrefix(rows[1][4], "' =SUM(1+1)") {
		t.Fatalf("CSV formula cell was not sanitized: %q", rows[1][4])
	}

	// JSON export works and invalid format returns 400.
	jsonReq := httptest.NewRequest(http.MethodGet, "/api/audit/export?format=json&action=grant.expire", nil)
	jsonReq.Header.Set("X-Session-Realm", "admin")
	jsonReq.AddCookie(cookie)
	jsonRec := httptest.NewRecorder()
	handler.ServeHTTP(jsonRec, jsonReq)
	if jsonRec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit/export json: %d %s", jsonRec.Code, jsonRec.Body.String())
	}
	var exported []auditEntry
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &exported); err != nil || len(exported) != 1 {
		t.Fatalf("unexpected JSON export: len=%d err=%v", len(exported), err)
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/audit/export?format=xml", nil)
	badReq.Header.Set("X-Session-Realm", "admin")
	badReq.AddCookie(cookie)
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid export format, got %d", badRec.Code)
	}
}
