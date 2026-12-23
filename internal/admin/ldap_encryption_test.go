package admin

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

	"github.com/goairix/openvpn/internal/application"
	"github.com/goairix/openvpn/internal/secretbox"
	"github.com/goairix/openvpn/internal/store"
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
	req.AddCookie(&http.Cookie{Name: adminRealm.cookieName(), Value: "tok"})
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
	getReq.AddCookie(&http.Cookie{Name: adminRealm.cookieName(), Value: "tok"})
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

	// 2. Starting WITHOUT encryption key against encrypted DB must fail explicitly.
	noKeyApp := New(Options{DB: svc})
	if _, err := noKeyApp.ldapSettings(ctx); err == nil {
		t.Fatal("expected error reading encrypted LDAP settings without encryption key")
	}
}
