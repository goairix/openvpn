package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/application"
	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/store"
)

func TestMustChangePasswordGuardAndSelfChangeFlow(t *testing.T) {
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
	handler := New(Options{DB: service})

	send := func(realm, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Session-Realm", realm)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	login := func(realm, username, password string) (*http.Cookie, string, bool) {
		body, _ := json.Marshal(map[string]string{"Username": username, "Password": password})
		rec := send(realm, http.MethodPost, "/api/session", string(body), nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", username, rec.Code, rec.Body.String())
		}
		var out struct {
			CSRF               string
			MustChangePassword bool
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return rec.Result().Cookies()[0], out.CSRF, out.MustChangePassword
	}

	adminCookie, adminCSRF, _ := login("admin", "admin", "admin-password")
	// Admin creates user with MustChangePassword=true.
	createRec := send("admin", http.MethodPost, "/api/users", `{"Username":"alice","DisplayName":"Alice","Password":"init-password","MustChangePassword":true}`, adminCookie, adminCSRF)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", createRec.Code, createRec.Body.String())
	}

	// Alice logs into personal portal; MustChangePassword must be signaled.
	aliceCookie, aliceCSRF, mustChange := login("personal", "alice", "init-password")
	if !mustChange {
		t.Fatal("expected MustChangePassword=true on POST /api/session")
	}
	sessRec := send("personal", http.MethodGet, "/api/session", "", aliceCookie, "")
	if sessRec.Code != http.StatusOK {
		t.Fatalf("GET /api/session: %d %s", sessRec.Code, sessRec.Body.String())
	}
	var sessOut struct {
		MustChangePassword bool
	}
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessOut); err != nil || !sessOut.MustChangePassword {
		t.Fatalf("expected MustChangePassword=true on GET /api/session, got %s", sessRec.Body.String())
	}

	// Any route outside session/logout/password must return 403 PASSWORD_CHANGE_REQUIRED.
	meRec := send("personal", http.MethodGet, "/api/me", "", aliceCookie, "")
	if meRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/me while MustChangePassword=true, got %d %s", meRec.Code, meRec.Body.String())
	}
	var errOut struct {
		Error string
		Code  string
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &errOut); err != nil || errOut.Code != "PASSWORD_CHANGE_REQUIRED" {
		t.Fatalf("expected Code=PASSWORD_CHANGE_REQUIRED, got %s", meRec.Body.String())
	}

	// Self-change password rotates cookie & CSRF and lifts the restriction.
	changeRec := send("personal", http.MethodPut, "/api/me/password", `{"CurrentPassword":"init-password","NewPassword":"brand-new-pass"}`, aliceCookie, aliceCSRF)
	if changeRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/me/password: %d %s", changeRec.Code, changeRec.Body.String())
	}
	var changeOut struct {
		CSRF string
		User domain.User
	}
	if err := json.Unmarshal(changeRec.Body.Bytes(), &changeOut); err != nil {
		t.Fatal(err)
	}
	if changeOut.CSRF == "" || changeOut.CSRF == aliceCSRF || changeOut.User.MustChangePassword {
		t.Fatalf("unexpected change response: %+v", changeOut)
	}
	newCookie := changeRec.Result().Cookies()[0]
	if newCookie.Value == aliceCookie.Value {
		t.Fatal("expected rotated session cookie token")
	}
	// Old cookie is immediately invalid.
	if oldRec := send("personal", http.MethodGet, "/api/me", "", aliceCookie, ""); oldRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old cookie 401, got %d", oldRec.Code)
	}
	// New cookie immediately passes /api/me.
	if okRec := send("personal", http.MethodGet, "/api/me", "", newCookie, ""); okRec.Code != http.StatusOK {
		t.Fatalf("expected new cookie 200 on /api/me, got %d %s", okRec.Code, okRec.Body.String())
	}
}

func TestChangeOwnPasswordInvalidatesOtherSessionsKeepsCurrent(t *testing.T) {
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
	if _, err := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{DB: service})

	send := func(realm, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Session-Realm", realm)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	login := func() (*http.Cookie, string) {
		rec := send("personal", http.MethodPost, "/api/session", `{"Username":"alice","Password":"alice-password"}`, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
		}
		var out struct{ CSRF string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Result().Cookies()[0], out.CSRF
	}

	cookieA, csrfA := login()
	cookieB, _ := login()

	changeRec := send("personal", http.MethodPut, "/api/me/password", `{"CurrentPassword":"alice-password","NewPassword":"alice-password-2"}`, cookieA, csrfA)
	if changeRec.Code != http.StatusOK {
		t.Fatalf("change password failed: %d %s", changeRec.Code, changeRec.Body.String())
	}
	rotatedA := changeRec.Result().Cookies()[0]
	if rec := send("personal", http.MethodGet, "/api/me", "", rotatedA, ""); rec.Code != http.StatusOK {
		t.Fatalf("rotated Session A failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send("personal", http.MethodGet, "/api/me", "", cookieB, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("Session B should be invalidated, got %d", rec.Code)
	}
}

func TestChangeOwnPasswordRejectsLDAPAndRateLimitsWrongPassword(t *testing.T) {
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
	if err := service.Update(ctx, "system", "seed.ldap", func(s *domain.State) error {
		s.Users = append(s.Users, domain.User{ID: "directory:ldap:u1", Username: "ldapuser", DisplayName: "LDAP", Source: "ldap", ExternalID: "u1", Enabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{DB: service})
	if err := handler.saveSession(ctx, "ldap-tok", session{
		realm:   personalRealm,
		userID:  "directory:ldap:u1",
		csrf:    "ldap-csrf",
		expires: time.Now().Add(time.Hour),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/me/password", strings.NewReader(`{"CurrentPassword":"old-password","NewPassword":"new-password1"}`))
	req.Header.Set("X-Session-Realm", "personal")
	req.Header.Set("X-CSRF-Token", "ldap-csrf")
	req.AddCookie(&http.Cookie{Name: personalRealm.cookieName(), Value: "ldap-tok"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for LDAP user self-password change, got %d %s", rec.Code, rec.Body.String())
	}

	// Local user wrong current password should be rate-limited after repeated failures.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	loginReq.Header.Set("X-Session-Realm", "admin")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	var out struct{ CSRF string }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &out)
	adminCookie := loginRec.Result().Cookies()[0]

	saw429 := false
	for i := 0; i < 12; i++ {
		r := httptest.NewRequest(http.MethodPut, "/api/me/password", strings.NewReader(`{"CurrentPassword":"wrong-password","NewPassword":"new-password1"}`))
		r.Header.Set("X-Session-Realm", "admin")
		r.Header.Set("X-CSRF-Token", out.CSRF)
		r.AddCookie(adminCookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			saw429 = true
			break
		}
		if w.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: expected 400 or 429, got %d %s", i, w.Code, w.Body.String())
		}
	}
	if !saw429 {
		t.Fatal("expected repeated wrong CurrentPassword attempts to trigger 429 rate limit")
	}

	// Audit renders account.password.change.
	entries := auditEntries([]domain.Event{{At: "2026-12-23T10:00:00Z", Actor: "local:admin", Action: "account.password.change"}}, domain.State{
		Users: []domain.User{{ID: "local:admin", Username: "admin", DisplayName: "管理员"}},
	})
	if len(entries) != 1 || entries[0].Operation != "修改个人密码" {
		t.Fatalf("unexpected audit entry: %+v", entries)
	}
}
