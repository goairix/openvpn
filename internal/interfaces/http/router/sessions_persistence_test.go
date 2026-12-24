package router_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestPersistentSessionSurvivesAppRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")

	db1, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	svc1 := application.New(db1)
	if err := svc1.BootstrapAdmin(ctx, "admin", "initial-pass-123"); err != nil {
		t.Fatal(err)
	}
	app1 := New(Options{DB: svc1})

	// Login on app1.
	req := httptest.NewRequest(http.MethodPost, "/api/session", bytes.NewBufferString(`{"Username":"admin","Password":"initial-pass-123","Source":"local"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Session-Realm", "admin")
	rec := httptest.NewRecorder()
	app1.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginResp struct{ CSRF string }
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == adminRealm.CookieName() {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value == "" {
		t.Fatal("missing admin session cookie")
	}
	if err := db1.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify raw cookie token is NOT stored in SQLite; only its SHA-256 hash is stored.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var storedHash string
	if err := rawDB.QueryRow("SELECT token_hash FROM sessions LIMIT 1").Scan(&storedHash); err != nil {
		t.Fatalf("read sessions table: %v", err)
	}
	_ = rawDB.Close()
	if storedHash == cookie.Value {
		t.Fatal("plaintext session token was persisted in database")
	}
	if storedHash != sessionTokenHash(cookie.Value) {
		t.Fatalf("stored hash %q does not match expected SHA-256 hash", storedHash)
	}

	// Simulate full process restart: reopen DB and create a brand-new app2.
	db2, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	svc2 := application.New(db2)
	app2 := New(Options{DB: svc2})

	// Existing cookie works immediately on app2.
	check := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	check.Header.Set("X-Session-Realm", "admin")
	check.AddCookie(cookie)
	checkRec := httptest.NewRecorder()
	app2.ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("persisted session rejected after restart: %d %s", checkRec.Code, checkRec.Body.String())
	}

	// Cross-realm use must still be rejected.
	cross := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	cross.Header.Set("X-Session-Realm", "personal")
	cross.AddCookie(&http.Cookie{Name: personalRealm.CookieName(), Value: cookie.Value})
	crossRec := httptest.NewRecorder()
	app2.ServeHTTP(crossRec, cross)
	if crossRec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-realm cookie accepted: %d", crossRec.Code)
	}

	// Password reset invalidates persisted session immediately.
	reset := httptest.NewRequest(http.MethodPut, "/api/users/local:admin/password", bytes.NewBufferString(`{"Password":"rotated-pass-456"}`))
	reset.Header.Set("Content-Type", "application/json")
	reset.Header.Set("X-Session-Realm", "admin")
	reset.Header.Set("X-CSRF-Token", loginResp.CSRF)
	reset.AddCookie(cookie)
	resetRec := httptest.NewRecorder()
	app2.ServeHTTP(resetRec, reset)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("password reset failed: %d %s", resetRec.Code, resetRec.Body.String())
	}

	afterReset := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	afterReset.Header.Set("X-Session-Realm", "admin")
	afterReset.AddCookie(cookie)
	afterRec := httptest.NewRecorder()
	app2.ServeHTTP(afterRec, afterReset)
	if afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("session survived password reset: %d", afterRec.Code)
	}
}
