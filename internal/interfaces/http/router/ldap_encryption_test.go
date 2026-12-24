package router_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

func TestLDAPEncryptionAtRest(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "ldap-enc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc := application.New(db)
	if err := svc.BootstrapAdmin(ctx, "admin", "admin-password-123"); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New([]byte("master-key-for-ldap-encryption-test"))
	if err != nil {
		t.Fatal(err)
	}

	makeSession := func(a *app) {
		state, err := svc.State(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.saveSession(ctx, "tok", session{
			realm: adminRealm, userID: "local:admin", passwordHash: state.PasswordHashes["local:admin"],
			csrf: "csrf", expires: time.Now().Add(time.Hour),
		}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Save LDAP with SecretBox configured: DB must store enc:v1: ciphertext, not plaintext.
	encryptedApp := New(Options{DB: svc, SecretBox: box})
	makeSession(encryptedApp)
	secret := "ultra-secret-ldap-bind-pw"
	payload := `{"ID":"ldap","URL":"ldaps://ldap.example.com:636","BindDN":"cn=reader,dc=example,dc=com","BaseDN":"dc=example,dc=com","Password":"` + secret + `"}`
	req := httptest.NewRequest(http.MethodPut, "/api/directory", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Session-Realm", "admin")
	req.Header.Set("X-CSRF-Token", "csrf")
	req.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "tok"})
	rec := httptest.NewRecorder()
	encryptedApp.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save encrypted LDAP failed: %d %s", rec.Code, rec.Body.String())
	}

	rawState, err := svc.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState.LDAPConfiguration), secret) {
		t.Fatal("plaintext LDAP password found in persisted state")
	}
	if !strings.Contains(string(rawState.LDAPConfiguration), "enc:v1:") {
		t.Fatalf("expected enc:v1: ciphertext in stored LDAP config: %s", string(rawState.LDAPConfiguration))
	}

	// Reading back decrypts internally and reports EncryptionConfigured + PasswordEncrypted.
	cfg, err := encryptedApp.ldapSettings(ctx)
	if err != nil || cfg.Password != secret {
		t.Fatalf("decrypted LDAP password mismatch: got %q (%v)", cfg.Password, err)
	}
	getReq := httptest.NewRequest(http.MethodGet, "/api/directory", nil)
	getReq.Header.Set("X-Session-Realm", "admin")
	getReq.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "tok"})
	getRec := httptest.NewRecorder()
	encryptedApp.ServeHTTP(getRec, getReq)
	var readResp struct {
		HasPassword          bool
		EncryptionConfigured bool
		PasswordEncrypted    bool
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &readResp); err != nil {
		t.Fatal(err)
	}
	if !readResp.HasPassword || !readResp.EncryptionConfigured || !readResp.PasswordEncrypted {
		t.Fatalf("unexpected GET /api/directory flags: %+v", readResp)
	}

	// 2. Starting WITHOUT encryption key against encrypted DB must fail ldapSettings(),
	//    but still allow GET /api/directory (with DecryptError) and recovery via PUT /api/directory.
	noKeyApp := New(Options{DB: svc})
	makeSession(noKeyApp)
	if _, err := noKeyApp.ldapSettings(ctx); err == nil {
		t.Fatal("expected error reading encrypted LDAP settings without encryption key")
	}

	// GET /api/directory returns 200 with DecryptError instead of 500.
	dirRec := httptest.NewRecorder()
	noKeyApp.ServeHTTP(dirRec, getReq)
	if dirRec.Code != http.StatusOK {
		t.Fatalf("expected GET /api/directory 200 with DecryptError, got %d: %s", dirRec.Code, dirRec.Body.String())
	}
	var recoverResp struct{ DecryptError string }
	if err := json.Unmarshal(dirRec.Body.Bytes(), &recoverResp); err != nil || recoverResp.DecryptError == "" {
		t.Fatalf("expected non-empty DecryptError: %s", dirRec.Body.String())
	}

	// Reject plaintext password starting with reserved prefix enc:v1: when no key is configured.
	badPlain := `{"ID":"ldap","URL":"ldaps://ldap.example.com:636","BindDN":"cn=reader,dc=example,dc=com","BaseDN":"dc=example,dc=com","Password":"enc:v1:fake"}`
	badReq := httptest.NewRequest(http.MethodPut, "/api/directory", bytes.NewBufferString(badPlain))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-Session-Realm", "admin")
	badReq.Header.Set("X-CSRF-Token", "csrf")
	badReq.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "tok"})
	badRec := httptest.NewRecorder()
	noKeyApp.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved enc:v1: prefix without key, got %d", badRec.Code)
	}

	// Recovery: overwriting with a new plaintext password succeeds even when old ciphertext cannot be decrypted.
	recoverPayload := `{"ID":"ldap","URL":"ldaps://ldap.example.com:636","BindDN":"cn=reader,dc=example,dc=com","BaseDN":"dc=example,dc=com","Password":"recovered-bind-pw"}`
	recReq := httptest.NewRequest(http.MethodPut, "/api/directory", bytes.NewBufferString(recoverPayload))
	recReq.Header.Set("Content-Type", "application/json")
	recReq.Header.Set("X-Session-Realm", "admin")
	recReq.Header.Set("X-CSRF-Token", "csrf")
	recReq.AddCookie(&http.Cookie{Name: adminRealm.CookieName(), Value: "tok"})
	recRes := httptest.NewRecorder()
	noKeyApp.ServeHTTP(recRes, recReq)
	if recRes.Code != http.StatusOK {
		t.Fatalf("recovery PUT /api/directory failed: %d %s", recRes.Code, recRes.Body.String())
	}
}
