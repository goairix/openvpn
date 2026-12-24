package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
)

func TestSiteModuleBoundaries(t *testing.T) {
	patterns := []string{"GET /api/sites", "POST /api/sites", "PUT /api/sites/{id}", "DELETE /api/sites/{id}", "POST /api/sites/{id}/profile", "DELETE /api/sites/{id}/profile"}
	for _, p := range patterns {
		if permitted(domain.User{Admin: true, Enabled: true, Modules: []domain.Module{domain.ModuleResources}}, p) {
			t.Fatal("resource admin can manage sites", p)
		}
		if !permitted(domain.User{Admin: true, Enabled: true, Modules: []domain.Module{domain.ModuleSites}}, p) {
			t.Fatal("site admin rejected", p)
		}
	}
}
func TestSiteResourceAPI(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err = service.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	if err = service.Update(ctx, "test", "config", func(s *domain.State) error {
		s.Instance = &domain.Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
		s.WireGuard = &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.68.0.0/24"), MTU: 1420}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cleanupFailed := false
	devices := &credential.Service{DB: service, Publish: func(context.Context) error {
		if cleanupFailed {
			return errors.New("confirmation lost")
		}
		return nil
	}}
	app := New(Options{DB: service, Publisher: newTestPublisher(service, &wgAPIGateway{}), Devices: devices})
	r := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	cookie := w.Result().Cookies()[0]
	var login struct{ CSRF string }
	json.Unmarshal(w.Body.Bytes(), &login)
	call := func(method, path, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("X-CSRF-Token", login.CSRF)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s %d %s", method, path, w.Code, w.Body)
		}
		return w
	}

	for _, port := range []string{"-1", "52000.5", "65536", "51999", "52200", "0"} {
		call("POST", "sites", `{"Name":"invalid mapping","Protocol":"wireguard","Prefixes":["192.168.30.0/24"],"Mappings":[{"Real":"192.168.30.0/24","Access":"172.22.102.0/24"}],"MappingPort":`+port+`}`, 400)
	}
	ports := call("GET", "sites", "", 200)
	if !strings.Contains(ports.Body.String(), `"Start":52000`) || !strings.Contains(ports.Body.String(), `"End":52199`) {
		t.Fatal("default range not exposed")
	}
	call("POST", "sites", `{"Name":"家","Prefixes":["192.168.10.0/24"],"Enabled":true}`, 200)
	state, _ := service.State(ctx)
	var id string
	for key := range state.Sites {
		id = key
	}
	call("POST", "resources", `{"Name":"NAS","Addresses":["192.168.10.20"]}`, 400)
	call("POST", "resources", `{"Name":"NAS","Addresses":["192.168.10.20"],"SiteID":"`+id+`"}`, 200)
	call("DELETE", "sites/"+id, "", 400)
	state, _ = service.State(ctx)
	var resource string
	for key := range state.Resources {
		resource = key
	}
	call("DELETE", "resources/"+resource, "", 200)
	call("DELETE", "sites/"+id, "", 200)
	call("GET", "sites", "", 200)
	call("POST", "sites", `{"Name":"Compute","Protocol":"wireguard","AccessMode":"tunnel","Enabled":true}`, 200)
	st, _ := service.State(ctx)
	for key, n := range st.Sites {
		if !n.Deleted {
			id = key
		}
	}
	call("POST", "resources", `{"Name":"Compute","SiteID":"`+id+`"}`, 200)
	call("POST", "resources", `{"Name":"User","Addresses":["10.68.0.3"]}`, 400)
	call("POST", "resources", `{"Name":"Pool","SiteID":"`+id+`","Addresses":["10.68.0.0/24"]}`, 400)
	call("POST", "resources", `{"Name":"Wrong","SiteID":"`+id+`","Addresses":["10.68.0.3"]}`, 400)
	st, _ = service.State(ctx)
	for resourceID := range st.Resources {
		call("DELETE", "resources/"+resourceID, "", 200)
	}
	cleanupFailed = true
	call("DELETE", "sites/"+id, "", 409)
	var pending struct{ Sites []domain.Site }
	if err := json.Unmarshal(call("GET", "sites", "", 200).Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	if len(pending.Sites) != 1 || !pending.Sites[0].Deleted || pending.Sites[0].ID != id {
		t.Fatal("failed cleanup disappeared", pending)
	}
	cleanupFailed = false
	call("DELETE", "sites/"+id, "", 200)
	if err := json.Unmarshal(call("GET", "sites", "", 200).Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	if len(pending.Sites) != 0 {
		t.Fatal("completed cleanup still visible", pending)
	}

}

func TestNodeOptionsRedaction(t *testing.T) {
	st := domain.State{Sites: map[string]domain.Site{"node": {ID: "node", Name: "Compute", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, TunnelAddress: netip.MustParseAddr("10.68.0.2"), DeploymentID: "wg-012345abcdef"}}}
	viewer := domain.User{Enabled: true, Admin: true, Modules: []domain.Module{domain.ModuleResources}}
	view := managementView(st, viewer)
	if view["SiteOptions"] == nil {
		t.Fatal("missing node options")
	}
	b, _ := json.Marshal(view)
	if strings.Contains(string(b), "DeploymentID") || view["Sites"] != nil {
		t.Fatal("node internals leaked")
	}
	if managementView(st, domain.User{})["SiteOptions"] != nil {
		t.Fatal("unprivileged node listing")
	}
}
