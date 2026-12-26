package access

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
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

	// 5. Validation rejects SSRF loopback/metadata URLs and malformed PublicHosts.
	for _, badURL := range []string{"http://127.0.0.1:8080", "http://localhost:3000", "http://169.254.169.254/latest"} {
		badApp := accessmodel.ZTNAApp{Name: "Bad", ResourceID: "res-mon", UpstreamURL: badURL}
		if err := badApp.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected SSRF URL %q to be rejected", badURL)
		}
	}
	for _, badHost := range []string{"https://pve.example.com", "*.vpn.example.com", "pve.example.com:8006", "192.168.10.3", "localhost", "singlelabel"} {
		badApp := accessmodel.ZTNAApp{Name: "BadHost", ResourceID: "res-mon", UpstreamURL: "https://192.168.10.3:8006", PublicHost: badHost}
		if err := badApp.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected invalid PublicHost %q to be rejected", badHost)
		}
	}
	goodApp := accessmodel.ZTNAApp{Name: "PVE", ResourceID: "res-mon", UpstreamURL: "https://192.168.10.3:8006", PublicHost: "  PVE.VPN.Example.COM. "}
	if err := goodApp.NormalizeAndValidate(); err != nil || goodApp.PublicHost != "pve.vpn.example.com" {
		t.Fatalf("expected normalized PublicHost pve.vpn.example.com, got err=%v host=%q", err, goodApp.PublicHost)
	}
}

func TestZTNASubpathRewriteHTMLCSSGzipAndCookies(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Add("Set-Cookie", "PVEAuthCookie=abc; Path=/; HttpOnly")
			w.Header().Add("Link", `</_next/static/media/font1.woff2>; rel=preload; as="font", </_next/static/media/font2.woff2>; rel=preload; as="font", <//cdn.example.com/font3.woff2>; rel=preload; as="font"`)
			w.Header().Set("Refresh", "0; url=/login")
			w.Header().Set("Content-Encoding", "gzip")
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write([]byte(`<!DOCTYPE html><html><head><link rel="stylesheet" href="/pve2/ext6/theme-crisp-all.css?ver=7.0.0"><script src="/proxmoxlib.js"></script><script src="//cdn.example.com/x.js"></script></head><body><a href="/">Home</a><a href="/ztna/pve/keep">Keep</a><img srcset="/_next/img1.png 1x, /_next/img2.png 2x"></body></html>`))
			_ = gz.Close()
			_, _ = w.Write(buf.Bytes())
		case "/pve2/css/ext6-pve.css":
			w.Header().Set("Content-Type", "text/css")
			_, _ = w.Write([]byte(`.logo{background:url(/pve2/images/logo.png)} .f{src:url("/pwt/f.woff2")} .rel{src:url(../img/a.png)}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()

	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	repo := &stubZTNARepo{
		apps: map[string]accessmodel.ZTNAApp{
			"pve": {
				ID:          "pve",
				Name:        "PVE",
				ResourceID:  "res-lan",
				UpstreamURL: backend.URL,
				StripPrefix: true,
				Enabled:     true,
			},
			"pve-raw": {
				ID:                    "pve-raw",
				Name:                  "PVE Raw",
				ResourceID:            "res-lan",
				UpstreamURL:           backend.URL,
				StripPrefix:           true,
				DisableSubpathRewrite: true,
				Enabled:               true,
			},
		},
	}
	grantRepo := &stubGrantRepo{
		sim: accessmodel.SimulationContext{
			Users:     []accessmodel.SimulationUser{{ID: "u-alice", Username: "alice", Enabled: true}},
			Resources: map[string]valueobject.ResourceAddresses{"res-lan": {netip.MustParsePrefix("192.168.10.0/24")}},
			Grants:    []accessmodel.Grant{{Kind: accessmodel.UserSubject, SubjectID: "u-alice", ResourceID: "res-lan"}},
		},
	}
	svc := accessapp.NewZTNAService(repo, grantRepo, nil, nil, fixedClock{t: now}, nil, nil)
	handler := NewZTNAHandler(svc)
	handler.allowLoopbackDev = true
	auth := stubAuth{users: map[string]idmodel.User{"tok-alice": {ID: "u-alice", Username: "alice", Enabled: true}}}

	mux := http.NewServeMux()
	mux.HandleFunc("/ztna/{id}/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		handler.Proxy(w, r, auth, nil)
	})

	// 1. HTML (even gzip-encoded) has root-relative links rewritten, shim injected, CSP cleared, and Set-Cookie Path scoped.
	req := httptest.NewRequest(http.MethodGet, "/ztna/pve/", nil)
	req.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-alice"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<script data-ztna-shim="1">`,
		`href="/ztna/pve/pve2/ext6/theme-crisp-all.css?ver=7.0.0"`,
		`src="/ztna/pve/proxmoxlib.js"`,
		`src="//cdn.example.com/x.js"`,
		`href="/ztna/pve/"`,
		`href="/ztna/pve/keep"`,
		`srcset="/ztna/pve/_next/img1.png 1x, /ztna/pve/_next/img2.png 2x"`,
		`window.TURBOPACK_CHUNK_BASE_PATH=P+"/_next/"`,
		`"pushState","replaceState"`,
		`window.EventSource`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("rewritten HTML missing %q:\n%s", want, body)
		}
	}
	if rec.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("expected CSP stripped when injecting shim, got %q", rec.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), "Path=/ztna/pve/") {
		t.Fatalf("expected Set-Cookie Path rewritten to /ztna/pve/, got %q", rec.Header().Get("Set-Cookie"))
	}
	linkHdr := rec.Header().Get("Link")
	for _, want := range []string{
		`</ztna/pve/_next/static/media/font1.woff2>`,
		`</ztna/pve/_next/static/media/font2.woff2>`,
		`<//cdn.example.com/font3.woff2>`,
	} {
		if !strings.Contains(linkHdr, want) {
			t.Fatalf("expected Link header to contain %q, got %q", want, linkHdr)
		}
	}
	if rec.Header().Get("Refresh") != "0; url=/ztna/pve/login" {
		t.Fatalf("expected Refresh header rewritten, got %q", rec.Header().Get("Refresh"))
	}

	// 2. CSS root-relative url() is rewritten while relative ../ paths remain untouched.
	reqCSS := httptest.NewRequest(http.MethodGet, "/ztna/pve/pve2/css/ext6-pve.css", nil)
	reqCSS.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-alice"})
	recCSS := httptest.NewRecorder()
	mux.ServeHTTP(recCSS, reqCSS)
	if recCSS.Code != http.StatusOK {
		t.Fatalf("expected 200 CSS, got %d", recCSS.Code)
	}
	css := recCSS.Body.String()
	for _, want := range []string{
		`url(/ztna/pve/pve2/images/logo.png)`,
		`url("/ztna/pve/pwt/f.woff2")`,
		`url(../img/a.png)`,
	} {
		if !strings.Contains(css, want) {
			t.Fatalf("rewritten CSS missing %q:\n%s", want, css)
		}
	}

	// 3. DisableSubpathRewrite leaves CSS body untouched.
	reqRaw := httptest.NewRequest(http.MethodGet, "/ztna/pve-raw/pve2/css/ext6-pve.css", nil)
	reqRaw.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-alice"})
	recRaw := httptest.NewRecorder()
	mux.ServeHTTP(recRaw, reqRaw)
	if strings.Contains(recRaw.Body.String(), "/ztna/pve-raw/") {
		t.Fatalf("DisableSubpathRewrite should not rewrite CSS body: %s", recRaw.Body.String())
	}
}

func TestZTNAPublicHostSSOAndLiveRevocation(t *testing.T) {
	var gotPath, gotCookie string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<head><link href="/pve2/theme.css"></head>`))
	}))
	defer backend.Close()

	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	repo := &stubZTNARepo{
		apps: map[string]accessmodel.ZTNAApp{
			"pve": {
				ID:          "pve",
				Name:        "PVE",
				ResourceID:  "res-lan",
				UpstreamURL: backend.URL,
				PublicHost:  "pve.vpn.example.com",
				StripPrefix: true,
				Enabled:     true,
			},
		},
	}
	grantRepo := &stubGrantRepo{
		sim: accessmodel.SimulationContext{
			Users:     []accessmodel.SimulationUser{{ID: "u-alice", Username: "alice", Enabled: true}},
			Resources: map[string]valueobject.ResourceAddresses{"res-lan": {netip.MustParsePrefix("192.168.10.0/24")}},
			Grants:    []accessmodel.Grant{{Kind: accessmodel.UserSubject, SubjectID: "u-alice", ResourceID: "res-lan"}},
		},
	}
	svc := accessapp.NewZTNAService(repo, grantRepo, nil, nil, fixedClock{t: now}, nil, nil)
	handler := NewZTNAHandler(svc)
	handler.allowLoopbackDev = true
	auth := stubAuth{users: map[string]idmodel.User{"tok-alice": {ID: "u-alice", Username: "alice", Enabled: true}}}

	ztnaMux := http.NewServeMux()
	ztnaMux.HandleFunc("/ztna/{id}/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		handler.Proxy(w, r, auth, nil)
	})
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler.TryServePublicHost(w, r, auth, nil) {
			return
		}
		if strings.HasPrefix(r.URL.Path, "/ztna/") {
			ztnaMux.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})

	// 1. Launching /ztna/pve/ on portal redirects to PublicHost SSO callback with one-time ticket.
	launchReq := httptest.NewRequest(http.MethodGet, "https://vpn.example.com/ztna/pve/", nil)
	launchReq.TLS = &tls.ConnectionState{}
	launchReq.AddCookie(&http.Cookie{Name: authmodel.RealmPersonal.CookieName(), Value: "tok-alice"})
	launchRec := httptest.NewRecorder()
	root.ServeHTTP(launchRec, launchReq)
	if launchRec.Code != http.StatusFound {
		t.Fatalf("expected 302 SSO redirect, got %d", launchRec.Code)
	}
	loc, err := url.Parse(launchRec.Header().Get("Location"))
	if err != nil || loc.Scheme != "https" || loc.Host != "pve.vpn.example.com" || loc.Path != "/__ztna/sso" || loc.Query().Get("ticket") == "" {
		t.Fatalf("unexpected SSO redirect location: %q", launchRec.Header().Get("Location"))
	}

	// 2. Redeeming ticket on PublicHost sets host-only Secure HttpOnly cookie and redirects to /.
	ssoReq := httptest.NewRequest(http.MethodGet, loc.String(), nil)
	ssoReq.TLS = &tls.ConnectionState{}
	ssoRec := httptest.NewRecorder()
	root.ServeHTTP(ssoRec, ssoReq)
	if ssoRec.Code != http.StatusFound || ssoRec.Header().Get("Location") != "/" {
		t.Fatalf("expected 302 to /, got %d loc=%q", ssoRec.Code, ssoRec.Header().Get("Location"))
	}
	var hostCookie *http.Cookie
	for _, c := range ssoRec.Result().Cookies() {
		if c.Name == ztnaHostCookieName {
			hostCookie = c
		}
	}
	if hostCookie == nil || !hostCookie.HttpOnly || !hostCookie.Secure || hostCookie.Domain != "" {
		t.Fatalf("expected host-only Secure HttpOnly cookie, got %+v", hostCookie)
	}

	// 3. Replaying the same one-time ticket fails with 401.
	replayRec := httptest.NewRecorder()
	root.ServeHTTP(replayRec, httptest.NewRequest(http.MethodGet, loc.String(), nil))
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed ticket, got %d", replayRec.Code)
	}

	// 4. Proxied request on PublicHost hits root path natively WITHOUT HTML rewriting and strips __ztna_app_session.
	appReq := httptest.NewRequest(http.MethodGet, "https://pve.vpn.example.com/pve2/theme.css", nil)
	appReq.AddCookie(hostCookie)
	appReq.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: "pve-tok"})
	appRec := httptest.NewRecorder()
	root.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from PublicHost proxy, got %d", appRec.Code)
	}
	if gotPath != "/pve2/theme.css" || gotCookie != "PVEAuthCookie=pve-tok" {
		t.Fatalf("unexpected PublicHost upstream request: path=%q cookie=%q", gotPath, gotCookie)
	}
	if strings.Contains(appRec.Body.String(), "data-ztna-shim") || strings.Contains(appRec.Body.String(), "/ztna/") {
		t.Fatalf("PublicHost mode must not rewrite HTML: %s", appRec.Body.String())
	}

	// 5. Revoking underlying portal session immediately invalidates the PublicHost session.
	delete(auth.users, "tok-alice")
	revokedReq := httptest.NewRequest(http.MethodGet, "https://pve.vpn.example.com/", nil)
	revokedReq.AddCookie(hostCookie)
	revokedRec := httptest.NewRecorder()
	root.ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately after portal session revocation, got %d", revokedRec.Code)
	}
}
