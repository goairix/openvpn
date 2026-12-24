package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

type stubZTNARepo struct {
	apps map[string]accessmodel.ZTNAApp
}

func (r *stubZTNARepo) ListApps(_ context.Context) ([]accessmodel.ZTNAApp, error) {
	out := make([]accessmodel.ZTNAApp, 0, len(r.apps))
	for _, a := range r.apps {
		out = append(out, a)
	}
	return out, nil
}
func (r *stubZTNARepo) FindApp(_ context.Context, id string) (accessmodel.ZTNAApp, bool, error) {
	a, ok := r.apps[id]
	return a, ok, nil
}
func (r *stubZTNARepo) SaveApp(_ context.Context, app accessmodel.ZTNAApp) error {
	r.apps[app.ID] = app
	return nil
}
func (r *stubZTNARepo) DeleteApp(_ context.Context, id string) error {
	delete(r.apps, id)
	return nil
}
func (r *stubZTNARepo) ResourceExists(_ context.Context, _ string) (bool, error) { return true, nil }
func (r *stubZTNARepo) CanManageModule(_ context.Context, _, _ string) (bool, error) {
	return true, nil
}

type stubGrantRepo struct {
	sim accessmodel.SimulationContext
}

func (g *stubGrantRepo) LoadSimulationContext(_ context.Context) (accessmodel.SimulationContext, error) {
	return g.sim, nil
}
func (g *stubGrantRepo) SubjectExists(_ context.Context, _ accessmodel.SubjectKind, _ string) (bool, error) {
	return true, nil
}
func (g *stubGrantRepo) Upsert(_ context.Context, _ accessmodel.Grant) error { return nil }
func (g *stubGrantRepo) Remove(_ context.Context, _ accessmodel.Grant) error { return nil }
func (g *stubGrantRepo) RemoveByResource(_ context.Context, _ string) error  { return nil }
func (g *stubGrantRepo) ReplaceUserGrants(_ context.Context, _ string, _ []string, _ time.Time) error {
	return nil
}
func (g *stubGrantRepo) CountExpiredBefore(_ context.Context, _ time.Time) (int, error) {
	return 0, nil
}
func (g *stubGrantRepo) ExpireBefore(_ context.Context, _ time.Time) (int, error) { return 0, nil }

type stubAuth struct {
	users map[string]idmodel.User
}

func (a stubAuth) LookupSession(_ context.Context, _ authmodel.SessionRealm, token string) (authmodel.SessionRecord, bool) {
	if _, ok := a.users[token]; !ok {
		return authmodel.SessionRecord{}, false
	}
	return authmodel.SessionRecord{UserID: a.users[token].ID}, true
}
func (a stubAuth) ResolvePrincipal(_ context.Context, _ authmodel.SessionRecord, token string) (authapp.AuthenticatedSession, bool, error) {
	u, ok := a.users[token]
	if !ok {
		return authapp.AuthenticatedSession{}, false, nil
	}
	return authapp.AuthenticatedSession{User: u}, true, nil
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestZTNAProxyAuthorizationCookieStrippingAndRedirectRewrite(t *testing.T) {
	// Internal backend verifying cookie stripping, identity header injection, and redirect rewriting.
	var gotCookie, gotUser, gotSpoof, gotPath string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotUser = r.Header.Get("X-ZTNA-User")
		gotSpoof = r.Header.Get("X-ZTNA-Spoofed")
		gotPath = r.URL.Path
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("internal-ok"))
	}))
	defer backend.Close()

	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	repo := &stubZTNARepo{
		apps: map[string]accessmodel.ZTNAApp{
			"grafana": {
				ID:                    "grafana",
				Name:                  "Grafana",
				ResourceID:            "res-mon",
				UpstreamURL:           backend.URL,
				StripPrefix:           true,
				InjectIdentityHeaders: true,
				Enabled:               true,
			},
		},
	}
	grantRepo := &stubGrantRepo{
		sim: accessmodel.SimulationContext{
			Users: []accessmodel.SimulationUser{
				{ID: "u-alice", Username: "alice", Enabled: true},
				{ID: "u-bob", Username: "bob", Enabled: true},
			},
			Resources:     map[string]valueobject.ResourceAddresses{"res-mon": {netip.MustParsePrefix("10.20.0.10/32")}},
			ResourceNames: map[string]string{"res-mon": "Monitoring"},
			Grants: []accessmodel.Grant{
				{Kind: accessmodel.UserSubject, SubjectID: "u-alice", ResourceID: "res-mon"},
			},
		},
	}
	svc := accessapp.NewZTNAService(repo, grantRepo, nil, nil, fixedClock{t: now}, nil, nil)
	handler := NewZTNAHandler(svc)
	handler.allowLoopbackDev = true

	auth := stubAuth{
		users: map[string]idmodel.User{
			"tok-alice": {ID: "u-alice", Username: "alice", Enabled: true},
			"tok-bob":   {ID: "u-bob", Username: "bob", Enabled: true},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ztna/{id}/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		handler.Proxy(w, r, auth, nil)
	})

	// 1. Authorized user alice reaches internal backend with platform cookie stripped & spoofed header removed.
	req := httptest.NewRequest(http.MethodGet, "/ztna/grafana/metrics", nil)
	req.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-alice"})
	req.AddCookie(&http.Cookie{Name: "app_pref", Value: "dark"})
	req.Header.Set("X-ZTNA-Spoofed", "evil")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "internal-ok" {
		t.Fatalf("expected 200 internal-ok, got %d %q", rec.Code, rec.Body.String())
	}
	if gotPath != "/metrics" || gotUser != "alice" || gotSpoof != "" || gotCookie != "app_pref=dark" {
		t.Fatalf("unexpected upstream headers/path: path=%q user=%q spoof=%q cookie=%q", gotPath, gotUser, gotSpoof, gotCookie)
	}

	// 2. Root-relative redirect from backend is rewritten under /ztna/grafana/...
	reqRedir := httptest.NewRequest(http.MethodGet, "/ztna/grafana/redirect", nil)
	reqRedir.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-alice"})
	recRedir := httptest.NewRecorder()
	mux.ServeHTTP(recRedir, reqRedir)
	if recRedir.Code != http.StatusFound || recRedir.Header().Get("Location") != "/ztna/grafana/dashboard" {
		t.Fatalf("expected rewritten redirect /ztna/grafana/dashboard, got %d loc=%q", recRedir.Code, recRedir.Header().Get("Location"))
	}

	// 3. Unauthorized user bob is blocked with 403.
	reqBob := httptest.NewRequest(http.MethodGet, "/ztna/grafana/metrics", nil)
	reqBob.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-bob"})
	recBob := httptest.NewRecorder()
	mux.ServeHTTP(recBob, reqBob)
	if recBob.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized bob, got %d", recBob.Code)
	}

	// 4. Unauthenticated request is blocked with 401.
	reqAnon := httptest.NewRequest(http.MethodGet, "/ztna/grafana/metrics", nil)
	recAnon := httptest.NewRecorder()
	mux.ServeHTTP(recAnon, reqAnon)
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request, got %d", recAnon.Code)
	}

	// 5. Validation rejects SSRF loopback/metadata URLs.
	for _, badURL := range []string{"http://127.0.0.1:8080", "http://localhost:3000", "http://169.254.169.254/latest"} {
		badApp := accessmodel.ZTNAApp{Name: "Bad", ResourceID: "res-mon", UpstreamURL: badURL}
		if err := badApp.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected SSRF URL %q to be rejected", badURL)
		}
	}
}
