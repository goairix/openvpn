package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

type wgAPIGateway struct{ accessGateway }

func (g *wgAPIGateway) ApplyPolicy(ctx context.Context, s gateway.Snapshot) (gateway.PolicyStatus, error) {
	g.accessGateway.ApplyPolicy(ctx, s)
	g.status.Runtime = &gateway.RuntimeStatus{Version: g.status.Version, Digest: g.status.Digest}
	return g.status, nil
}

type wgAPIKeys struct {
	*wireguard.Runtime
	owner string
}

func (k *wgAPIKeys) Profile(_ context.Context, r wireguard.ProfileRequest) (string, error) {
	k.owner = r.DeviceID
	return "[Interface]\nPrivateKey = test-secret\n", nil
}
func (k *wgAPIKeys) RemoveKey(context.Context, string) error { return nil }
func TestWireGuardAccess(t *testing.T) {
	for _, p := range []string{"GET /api/wireguard", "PUT /api/wireguard", "GET /api/wireguard/peers"} {
		if permitted(domain.User{}, p) {
			t.Fatal("ordinary user allowed", p)
		}
		if permitted(domain.User{Enabled: true, Admin: true}, p) {
			t.Fatal("ungranted admin allowed", p)
		}
		m := domain.ModuleWireGuard
		if strings.HasSuffix(p, "peers") {
			m = domain.ModuleSessions
		}
		if !permitted(domain.User{Enabled: true, Admin: true, Modules: []domain.Module{m}}, p) {
			t.Fatal("granted admin denied", p)
		}
	}
}
func TestWireGuardProfileRealm(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc := application.New(db)
	if err = svc.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "operator"} {
		if _, err = svc.CreateAccount(ctx, "local:admin", name, name, "test-password"); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	svc.UpdateAccount(ctx, "local:admin", "local:operator", nil, &yes)
	cfg := domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "203.0.113.9", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}
	if err = svc.SaveWireGuard(ctx, "local:admin", cfg); err != nil {
		t.Fatal(err)
	}
	if err = svc.Update(ctx, "local:admin", "test", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{"home": {netip.MustParsePrefix("192.168.10.0/24")}}
		s.Grants = append(s.Grants, domain.Grant{Kind: domain.UserSubject, SubjectID: "local:alice", ResourceID: "home"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	runtime, err := wireguard.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keys := &wgAPIKeys{Runtime: runtime}
	gw := &wgAPIGateway{}
	pub := newTestPublisher(svc, gw)
	devices := &credential.Service{DB: svc, WireGuard: keys, Publish: func(ctx context.Context) error { r := pub.PublishLatest(ctx); return r.Err }}
	app := New(Options{DB: svc, Publisher: pub, Devices: devices, WireGuardPeers: func(context.Context) ([]wireguard.PeerStatus, error) {
		return nil, errors.New("socket path private diagnostic")
	}})
	call := func(method, path, realm, user, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		state, _ := svc.State(ctx)
		if err := app.saveSession(ctx, user+realm, session{realm: sessionRealm(realm), userID: user, passwordHash: state.PasswordHashes[user], csrf: "csrf", expires: time.Now().Add(time.Hour)}, time.Now()); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		r.Header.Set("X-Session-Realm", realm)
		r.Header.Set("X-CSRF-Token", "csrf")
		r.AddCookie(&http.Cookie{Name: sessionRealm(realm).CookieName(), Value: user + realm})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s %s %s: %d want %d: %s", method, path, realm, user, w.Code, code, w.Body)
		}
		return w
	}
	call("GET", "wireguard", "personal", "local:admin", "", 403)
	call("GET", "wireguard", "admin", "local:operator", "", 403)
	if err = svc.SetAdminModules(ctx, "local:admin", "local:operator", []domain.Module{domain.ModuleWireGuard}); err != nil {
		t.Fatal(err)
	}
	call("GET", "wireguard", "admin", "local:operator", "", 200)
	svc.SetAdminModules(ctx, "local:admin", "local:operator", nil)
	call("GET", "wireguard", "admin", "local:operator", "", 403)
	call("GET", "wireguard/peers", "admin", "local:operator", "", 403)
	call("POST", "me/wireguard/profile", "personal", "local:admin", "", 409) // Admin still needs their own grants.
	w := call("POST", "me/wireguard/profile", "personal", "local:alice", `{"UserID":"local:admin","SiteID":"other"}`, 200)
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Disposition"), ".conf") {
		t.Fatal("profile caching or filename")
	}
	state, _ := svc.State(ctx)
	for _, d := range state.Devices {
		if d.ID == keys.owner && d.UserID != "local:alice" {
			t.Fatal("forged owner accepted")
		}
	}
	call("DELETE", "me/wireguard/profile", "personal", "local:admin", `{"UserID":"local:alice"}`, 200)
	state, _ = svc.State(ctx)
	for _, d := range state.Devices {
		if d.ID == keys.owner && d.Revoked {
			t.Fatal("forged revoke affected Alice")
		}
	}
	call("DELETE", "me/wireguard/profile", "personal", "local:alice", "", 200)
	w = call("GET", "wireguard/peers", "admin", "local:admin", "", 200)
	if strings.Contains(w.Body.String(), "socket path") || strings.Contains(w.Body.String(), "test-secret") {
		t.Fatal("diagnostics leaked")
	}
	var status struct{ Available bool }
	json.Unmarshal(w.Body.Bytes(), &status)
	if status.Available {
		t.Fatal("unreachable reported ready")
	}
	// Windows packages reuse site module access and must reject invalid inputs before issuing credentials.
	site, err := svc.SaveSite(ctx, "local:admin", domain.Site{Name: "Home", Protocol: domain.ProtocolWireGuard, Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.30.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	path := "sites/" + site.ID + "/profile?format=windows"
	call("POST", path, "personal", "local:admin", `{"LanAddress":"192.168.30.10"}`, 403)
	call("POST", path, "admin", "local:operator", `{"LanAddress":"192.168.30.10"}`, 403)
	for _, address := range []string{"192.168.20.10", "192.168.30.10;whoami", "::1", "192.168.30.0", "192.168.30.255"} {
		call("POST", path, "admin", "local:admin", `{"LanAddress":"`+address+`"}`, 400)
	}
	w = call("POST", path, "admin", "local:admin", `{"LanAddress":"192.168.30.10"}`, 200)
	if w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe package response")
	}
	assertWindowsBundle(t, w.Body.Bytes())
	w = call("POST", "sites/"+site.ID+"/profile", "admin", "local:admin", "", 200)
	if !strings.Contains(w.Header().Get("Content-Disposition"), site.DeploymentID+".conf") {
		t.Fatal("raw profile regressed")
	}

	tunnel, err := svc.SaveSite(ctx, "local:admin", domain.Site{Name: "Compute", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w = call("POST", "sites/"+tunnel.ID+"/profile?format=windows", "admin", "local:admin", `{}`, 200)
	assertWindowsBundle(t, w.Body.Bytes())
	call("POST", "sites/"+tunnel.ID+"/profile?format=windows", "admin", "local:admin", `{"LanAddress":"192.0.2.24"}`, 400)
	// A stale success receipt must not hide an unverified runtime.
	desired, _ := svc.Latest(ctx)
	gw.ApplyPolicy(ctx, desired)
	gw.status.Runtime.Pending = true
	w = call("GET", "state", "admin", "local:admin", "", 200)
	var view struct{ Policy struct{ State string } }
	json.Unmarshal(w.Body.Bytes(), &view)
	if view.Policy.State == "applied" {
		t.Fatal("pending runtime reported applied")
	}
}
func TestWireGuardStatusRedaction(t *testing.T) {
	s := domain.State{WireGuard: &domain.WireGuardConfig{PublicHost: "example.test"}}
	if _, ok := managementView(s, domain.User{Enabled: true, Admin: true, Modules: []domain.Module{domain.ModuleVPN}})["WireGuard"]; ok {
		t.Fatal("ungranted config leaked")
	}
	if _, ok := managementView(s, domain.User{Enabled: true, Admin: true, Modules: []domain.Module{domain.ModuleWireGuard}})["WireGuard"]; !ok {
		t.Fatal("granted config missing")
	}
}
