package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestPersonalAndAdminSessionsAreIndependent(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "test-password"); err != nil {
		t.Fatal(err)
	}
	app := New(Options{DB: service, SecureCookie: true})
	call := func(method, path, realm, body, csrf string, code int, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		r.Header.Set("X-Session-Realm", realm)
		r.Header.Set("X-CSRF-Token", csrf)
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s realm %q: %d want %d: %s", method, path, realm, w.Code, code, w.Body)
		}
		return w
	}
	login := func(realm, username string) (*http.Cookie, string) {
		t.Helper()
		w := call("POST", "session", realm, `{"Username":"`+username+`","Password":"test-password"}`, "", 200)
		var result struct{ CSRF string }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		cookie := w.Result().Cookies()[0]
		if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
			t.Fatal("cookie protection changed")
		}
		return cookie, result.CSRF
	}
	personal, personalCSRF := login("personal", "admin")
	if personal.Name != "openvpn_personal" {
		t.Fatalf("personal login uses %q, want independent cookie", personal.Name)
	}
	call("GET", "session", "admin", "", "", 401, personal)
	call("GET", "session", "", "", "", 401, personal)
	admin, adminCSRF := login("admin", "admin")
	if admin.Name != "openvpn_admin" || personal.Value == admin.Value || personalCSRF == adminCSRF {
		t.Fatal("sessions must have distinct cookies, tokens and CSRF tokens")
	}
	call("GET", "session", "personal", "", "", 401, admin)
	for _, forged := range []struct {
		token       *http.Cookie
		name, realm string
	}{
		{personal, "openvpn_admin", "admin"}, {admin, "openvpn_personal", "personal"},
	} {
		cookie := *forged.token
		cookie.Name = forged.name
		call("GET", "session", forged.realm, "", "", 401, &cookie)
	}
	// Changing the realm header or sending both cookies must not grant personal sessions admin access.
	for _, endpoint := range []string{"state", "sessions", "directory", "users/local:admin"} {
		call("GET", endpoint, "personal", "", "", 403, personal, admin)
		call("GET", endpoint, "admin", "", "", 401, personal)
	}
	call("POST", "resources", "personal", `{}`, personalCSRF, 403, personal, admin)
	call("GET", "session", "invalid", "", "", 400, personal, admin)
	call("POST", "session", "invalid", `{"Username":"admin","Password":"test-password"}`, "", 400)
	call("GET", "session", "", "", "", 200, admin)
	call("DELETE", "session", "personal", "", adminCSRF, 403, personal, admin)
	w := call("DELETE", "session", "personal", "", personalCSRF, 200, personal, admin)
	deleted := w.Result().Cookies()[0]
	if deleted.Name != "openvpn_personal" || deleted.MaxAge != -1 {
		t.Fatal("logout cleared wrong cookie")
	}
	call("GET", "session", "personal", "", "", 401, personal, admin)
	call("GET", "session", "admin", "", "", 200, personal, admin)

	// Different accounts can stay signed in in the two tabs without identity confusion.
	personal, personalCSRF = login("personal", "alice")
	for _, target := range []struct{ realm, id string }{{"personal", "local:alice"}, {"admin", "local:admin"}} {
		w = call("GET", "me", target.realm, "", "", 200, personal, admin)
		var result struct{ User domain.User }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.User.ID != target.id {
			t.Fatalf("wrong identity for %s", target.realm)
		}
	}
	call("DELETE", "session", "admin", "", personalCSRF, 403, personal, admin)
	w = call("DELETE", "session", "admin", "", adminCSRF, 200, personal, admin)
	if w.Result().Cookies()[0].Name != "openvpn_admin" {
		t.Fatal("admin logout cleared wrong cookie")
	}
	call("GET", "session", "admin", "", "", 401, personal, admin)
	call("GET", "session", "personal", "", "", 200, personal, admin)

	personal, _ = login("personal", "admin")
	admin, _ = login("admin", "admin")
	if err := app.saveSession(ctx, personal.Value, session{
		realm:        personalRealm,
		userID:       "local:admin",
		passwordHash: "",
		csrf:         "expired-csrf",
		expires:      time.Now().Add(-time.Second),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	call("GET", "session", "personal", "", "", 401, personal, admin)
	call("GET", "session", "admin", "", "", 200, personal, admin)
	personal, _ = login("personal", "admin")
	if err := service.ResetPassword(ctx, "local:admin", "local:admin", "changed-password"); err != nil {
		t.Fatal(err)
	}
	call("GET", "session", "personal", "", "", 401, personal, admin)
	call("GET", "session", "admin", "", "", 401, personal, admin)
}
