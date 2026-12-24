package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

type stubAuthenticator struct {
	sessions     map[string]authapp.AuthenticatedSession
	resolveCalls int
}

func (s *stubAuthenticator) LookupSession(_ context.Context, realm authmodel.SessionRealm, token string) (authmodel.SessionRecord, bool) {
	sess, ok := s.sessions[string(realm)+":"+token]
	if !ok {
		return authmodel.SessionRecord{}, false
	}
	return authmodel.SessionRecord{
		Realm:  sess.Realm,
		UserID: sess.User.ID,
		CSRF:   sess.CSRF,
	}, true
}

func (s *stubAuthenticator) ResolvePrincipal(_ context.Context, rec authmodel.SessionRecord, token string) (authapp.AuthenticatedSession, bool, error) {
	s.resolveCalls++
	sess, ok := s.sessions[string(rec.Realm)+":"+token]
	return sess, ok, nil
}

func TestMiddlewareDefaultDenyUnmappedAPIRoute(t *testing.T) {
	superAdmin := idmodel.User{ID: "u1", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true}
	if Permitted(superAdmin, "POST /api/unknown-future-endpoint") {
		t.Fatalf("unmapped API route must be denied by default even for super admin")
	}

	auth := &stubAuthenticator{
		sessions: map[string]authapp.AuthenticatedSession{
			"admin:tok1": {Token: "tok1", Realm: authmodel.RealmAdmin, CSRF: "csrf1", User: superAdmin},
		},
	}
	var mu sync.Mutex
	handler := Guard(auth, &mu, "POST /api/unknown-future-endpoint", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/api/unknown-future-endpoint", nil)
	req.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "tok1"})
	req.Header.Set("X-CSRF-Token", "csrf1")
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unmapped route, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestMiddlewareRealmIsolationAndCSRF(t *testing.T) {
	superAdmin := idmodel.User{ID: "u1", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true}
	auth := &stubAuthenticator{
		sessions: map[string]authapp.AuthenticatedSession{
			"personal:ptok": {Token: "ptok", Realm: authmodel.RealmPersonal, CSRF: "pcsrf", User: superAdmin},
			"admin:atok":    {Token: "atok", Realm: authmodel.RealmAdmin, CSRF: "acsrf", User: superAdmin},
		},
	}
	var mu sync.Mutex
	stateHandler := Guard(auth, &mu, "GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	publishHandler := Guard(auth, &mu, "POST /api/publish", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Personal realm token must not access admin route even if user is super admin, and must fail before ResolvePrincipal.
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.Header.Set("X-Session-Realm", "personal")
	req.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "ptok"})
	rec := httptest.NewRecorder()
	stateHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for personal cookie on /api/state, got %d", rec.Code)
	}

	// Non-GET without valid CSRF header must return 403 before ResolvePrincipal.
	req2 := httptest.NewRequest(http.MethodPost, "/api/publish", nil)
	req2.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "atok"})
	rec2 := httptest.NewRecorder()
	publishHandler(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF header missing, got %d", rec2.Code)
	}
	if auth.resolveCalls != 0 {
		t.Fatalf("expected ResolvePrincipal not called before realm/CSRF pass, got %d", auth.resolveCalls)
	}

	// Valid admin cookie + CSRF header succeeds with exactly 1 ResolvePrincipal call.
	req3 := httptest.NewRequest(http.MethodPost, "/api/publish", nil)
	req3.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "atok"})
	req3.Header.Set("X-CSRF-Token", "acsrf")
	rec3 := httptest.NewRecorder()
	publishHandler(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid admin session and CSRF, got %d", rec3.Code)
	}
	if auth.resolveCalls != 1 {
		t.Fatalf("expected exactly 1 ResolvePrincipal call on valid mutating request, got %d", auth.resolveCalls)
	}
}

func TestMiddlewareForcePasswordChangeAndAdminMFAGate(t *testing.T) {
	admin := idmodel.User{ID: "u1", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true, MustChangePassword: true}
	auth := &stubAuthenticator{
		sessions: map[string]authapp.AuthenticatedSession{
			"admin:pw": {Token: "pw", Realm: authmodel.RealmAdmin, CSRF: "c1", User: admin, MustChangePassword: true},
			"admin:mfa": {
				Token:            "mfa",
				Realm:            authmodel.RealmAdmin,
				CSRF:             "c2",
				User:             idmodel.User{ID: "u2", Username: "admin2", Admin: true, SuperAdmin: true, Enabled: true},
				MFASetupRequired: true,
			},
		},
	}
	var mu sync.Mutex
	okHandler := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }

	// MustChangePassword blocks /api/state with PASSWORD_CHANGE_REQUIRED, allows PUT /api/me/password.
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "pw"})
	rec := httptest.NewRecorder()
	Guard(auth, &mu, "GET /api/state", okHandler)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 under MustChangePassword, got %d", rec.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["Code"] != "PASSWORD_CHANGE_REQUIRED" {
		t.Fatalf("expected Code=PASSWORD_CHANGE_REQUIRED, got %+v", body)
	}

	reqExempt := httptest.NewRequest(http.MethodPut, "/api/me/password", nil)
	reqExempt.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "pw"})
	reqExempt.Header.Set("X-CSRF-Token", "c1")
	recExempt := httptest.NewRecorder()
	Guard(auth, &mu, "PUT /api/me/password", okHandler)(recExempt, reqExempt)
	if recExempt.Code != http.StatusOK {
		t.Fatalf("expected PUT /api/me/password exempt under MustChangePassword, got %d", recExempt.Code)
	}

	// MFASetupRequired blocks /api/state with MFA_SETUP_REQUIRED, allows POST /api/me/mfa/setup.
	reqMFA := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	reqMFA.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "mfa"})
	recMFA := httptest.NewRecorder()
	Guard(auth, &mu, "GET /api/state", okHandler)(recMFA, reqMFA)
	if recMFA.Code != http.StatusForbidden {
		t.Fatalf("expected 403 under MFASetupRequired, got %d", recMFA.Code)
	}
	body = nil
	_ = json.Unmarshal(recMFA.Body.Bytes(), &body)
	if body["Code"] != "MFA_SETUP_REQUIRED" {
		t.Fatalf("expected Code=MFA_SETUP_REQUIRED, got %+v", body)
	}

	reqMFAExempt := httptest.NewRequest(http.MethodPost, "/api/me/mfa/setup", nil)
	reqMFAExempt.AddCookie(&http.Cookie{Name: authmodel.RealmAdmin.CookieName(), Value: "mfa"})
	reqMFAExempt.Header.Set("X-CSRF-Token", "c2")
	recMFAExempt := httptest.NewRecorder()
	Guard(auth, &mu, "POST /api/me/mfa/setup", okHandler)(recMFAExempt, reqMFAExempt)
	if recMFAExempt.Code != http.StatusOK {
		t.Fatalf("expected POST /api/me/mfa/setup exempt under MFASetupRequired, got %d", recMFAExempt.Code)
	}
}
