package router

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

type stubReleaseBearerAuth struct {
	validToken string
}

func (s stubReleaseBearerAuth) AuthenticateBearer(_ context.Context, rawToken, _ string) (authapp.AuthenticatedSession, authmodel.APITokenKind, bool, error) {
	if rawToken != s.validToken {
		return authapp.AuthenticatedSession{}, "", false, nil
	}
	return authapp.AuthenticatedSession{
		User: idmodel.User{ID: "local:alice", Username: "alice", Enabled: true},
	}, authmodel.TokenKindPersonalSync, true, nil
}

func TestVersionHeaderAndClientReleasesMirror(t *testing.T) {
	dir := t.TempDir()
	archiveName := "openvpn-sync-v1.3.0-linux-amd64.tar.gz"
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.txt"), []byte("deadbeef  "+archiveName+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, archiveName), []byte("fake-tarball"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	d := Deps{
		BearerAuthenticator: stubReleaseBearerAuth{validToken: "gax_me_test"},
		ServerVersion:       "1.3.0",
		ClientReleasesDir:   dir,
	}
	registerClientReleasesRoutes(mux, d, func(*http.Request) string { return "127.0.0.1" })
	handler := versionHeaderMiddleware(d.ServerVersion, mux)

	// Unauthenticated request must return 401 while still carrying X-GoAirix-Version.
	req := httptest.NewRequest(http.MethodGet, "/api/client-releases", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-GoAirix-Version"); got != "1.3.0" {
		t.Fatalf("expected X-GoAirix-Version=1.3.0, got %q", got)
	}

	// Authenticated manifest must list only allowlisted files (excluding secret.env).
	req = httptest.NewRequest(http.MethodGet, "/api/client-releases", nil)
	req.Header.Set("Authorization", "Bearer gax_me_test")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 manifest, got %d: %s", rec.Code, rec.Body.String())
	}
	var manifest struct {
		ServerVersion    string   `json:"ServerVersion"`
		MirrorConfigured bool     `json:"MirrorConfigured"`
		Files            []string `json:"Files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if !manifest.MirrorConfigured || manifest.ServerVersion != "1.3.0" || len(manifest.Files) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// Valid release archive download succeeds.
	req = httptest.NewRequest(http.MethodGet, "/api/client-releases/"+archiveName, nil)
	req.Header.Set("Authorization", "Bearer gax_me_test")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "fake-tarball" {
		t.Fatalf("expected 200 fake-tarball, got %d %q", rec.Code, rec.Body.String())
	}

	// Non-allowlisted filename (secret.env) must be rejected with 400.
	req = httptest.NewRequest(http.MethodGet, "/api/client-releases/secret.env", nil)
	req.Header.Set("Authorization", "Bearer gax_me_test")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-allowlisted file, got %d", rec.Code)
	}
}
