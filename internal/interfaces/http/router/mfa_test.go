package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

func testSecretBox(t *testing.T) *secretbox.Box {
	t.Helper()
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func TestMFALifecycleReplayGuardAndRequireAdminPolicy(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "mfa.db"))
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
	enableAdmin := true
	if err := service.UpdateAccount(ctx, "local:admin", alice.ID, nil, &enableAdmin); err != nil {
		t.Fatal(err)
	}
	if err := service.SetAdminModules(ctx, "local:admin", alice.ID, []domain.Module{domain.ModuleResources}); err != nil {
		t.Fatal(err)
	}

	// Without SecretBox, /api/me/mfa/setup returns 409.
	noBoxHandler := New(Options{DB: service})
	send := func(h http.Handler, realm, method, path, body string, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Session-Realm", realm)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	login := func(h http.Handler, realm, u, p string) (*httptest.ResponseRecorder, []*http.Cookie, string) {
		body, _ := json.Marshal(map[string]string{"Username": u, "Password": p})
		rec := send(h, realm, http.MethodPost, "/api/session", string(body), nil, "")
		var out struct{ CSRF string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, rec.Result().Cookies(), out.CSRF
	}

	_, adminCookiesNoBox, adminCSRFNoBox := login(noBoxHandler, "admin", "admin", "admin-password")
	if rec := send(noBoxHandler, "admin", http.MethodPost, "/api/me/mfa/setup", "", adminCookiesNoBox, adminCSRFNoBox); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 without SecretBox, got %d %s", rec.Code, rec.Body.String())
	}

	// With SecretBox enabled, test full lifecycle.
	handler := New(Options{DB: service, Publisher: newTestPublisher(service, &fakePolicyGateway{}), SecretBox: testSecretBox(t)})
	_, adminCookies, adminCSRF := login(handler, "admin", "admin", "admin-password")

	// Enabling RequireAdminMFA before self-enrollment fails with 400.
	if rec := send(handler, "admin", http.MethodPut, "/api/security/policy", `{"RequireAdminMFA":true}`, adminCookies, adminCSRF); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling RequireAdminMFA before self-enrollment, got %d %s", rec.Code, rec.Body.String())
	}

	// SuperAdmin enrolls 2FA.
	setupRec := send(handler, "admin", http.MethodPost, "/api/me/mfa/setup", "", adminCookies, adminCSRF)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("setup MFA: %d %s", setupRec.Code, setupRec.Body.String())
	}
	var setupOut struct {
		Secret     string
		OTPAuthURI string
	}
	_ = json.Unmarshal(setupRec.Body.Bytes(), &setupOut)
	code, err := auth.GenerateTOTPCode(setupOut.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	confirmRec := send(handler, "admin", http.MethodPost, "/api/me/mfa/confirm", `{"Code":"`+code+`"}`, adminCookies, adminCSRF)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("confirm MFA: %d %s", confirmRec.Code, confirmRec.Body.String())
	}
	var confirmOut struct {
		RecoveryCodes []string
	}
	_ = json.Unmarshal(confirmRec.Body.Bytes(), &confirmOut)
	if len(confirmOut.RecoveryCodes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(confirmOut.RecoveryCodes))
	}

	// Now SuperAdmin can enable RequireAdminMFA.
	if rec := send(handler, "admin", http.MethodPut, "/api/security/policy", `{"RequireAdminMFA":true}`, adminCookies, adminCSRF); rec.Code != http.StatusOK {
		t.Fatalf("save security policy: %d %s", rec.Code, rec.Body.String())
	}

	// SuperAdmin login now triggers MFARequired + challenge cookie, and verifying via recovery code does NOT bump desired_policies.version.
	versionBefore, _ := service.Latest(ctx)
	loginRec, chalCookies, _ := login(handler, "admin", "admin", "admin-password")
	if loginRec.Code != http.StatusOK || !strings.Contains(loginRec.Body.String(), `"MFARequired":true`) {
		t.Fatalf("expected MFARequired=true, got %d %s", loginRec.Code, loginRec.Body.String())
	}

	// Replaying the same recovery code fails on second attempt.
	totpRec := send(handler, "admin", http.MethodPost, "/api/session/totp", `{"Code":"`+confirmOut.RecoveryCodes[0]+`"}`, chalCookies, "")
	if totpRec.Code != http.StatusOK {
		t.Fatalf("recovery code login failed: %d %s", totpRec.Code, totpRec.Body.String())
	}
	versionAfter, _ := service.Latest(ctx)
	if versionAfter.Version != versionBefore.Version {
		t.Fatalf("2FA login bumped desired_policies.version from %d to %d", versionBefore.Version, versionAfter.Version)
	}

	// Second login attempt using the same spent recovery code must fail with 401.
	_, chalCookies2, _ := login(handler, "admin", "admin", "admin-password")
	replayRec := send(handler, "admin", http.MethodPost, "/api/session/totp", `{"Code":"`+confirmOut.RecoveryCodes[0]+`"}`, chalCookies2, "")
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected spent recovery code 401, got %d %s", replayRec.Code, replayRec.Body.String())
	}

	// Ordinary admin alice (no 2FA yet) gets restricted with 403 MFA_SETUP_REQUIRED on /api/state.
	aliceLoginRec, aliceCookies, _ := login(handler, "admin", "alice", "alice-password")
	if !strings.Contains(aliceLoginRec.Body.String(), `"MFASetupRequired":true`) {
		t.Fatalf("expected MFASetupRequired=true for alice, got %s", aliceLoginRec.Body.String())
	}
	blockedRec := send(handler, "admin", http.MethodGet, "/api/state", "", aliceCookies, "")
	if blockedRec.Code != http.StatusForbidden || !strings.Contains(blockedRec.Body.String(), `"MFA_SETUP_REQUIRED"`) {
		t.Fatalf("expected 403 MFA_SETUP_REQUIRED, got %d %s", blockedRec.Code, blockedRec.Body.String())
	}

	// SuperAdmin cannot self-disable 2FA while RequireAdminMFA is true.
	newCookies := totpRec.Result().Cookies()
	var totpOut struct{ CSRF string }
	_ = json.Unmarshal(totpRec.Body.Bytes(), &totpOut)
	if rec := send(handler, "admin", http.MethodPost, "/api/me/mfa/disable", `{"Code":"`+confirmOut.RecoveryCodes[1]+`"}`, newCookies, totpOut.CSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when admin tries to disable 2FA under RequireAdminMFA, got %d", rec.Code)
	}

	// Deleting a user removes their MFA state completely.
	bob, err := service.CreateAccount(ctx, "local:admin", "bob", "Bob", "bob-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ActivateMFA(ctx, bob.ID, "enc:v1:bob", []string{"h"}, 1, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if rec := send(handler, "admin", http.MethodDelete, "/api/users/"+bob.ID, "", newCookies, totpOut.CSRF); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/users/bob failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, found, _ := db.GetUserMFA(ctx, bob.ID); found {
		t.Fatal("expected DeleteUser API to wipe user MFA state")
	}
}

type failingMFAStore struct{ domain.MFAStore }

func (failingMFAStore) GetUserMFA(context.Context, string) (domain.MFARecord, bool, error) {
	return domain.MFARecord{}, false, errors.New("db unavailable")
}

func TestMFAStoreFailureFailsClosedOnLogin(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "failclosed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "admin-password"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{DB: service, MFAStore: failingMFAStore{db}, SecretBox: testSecretBox(t)})
	req := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	req.Header.Set("X-Session-Realm", "admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 fail-closed when MFAStore errors, got %d %s", rec.Code, rec.Body.String())
	}
}
