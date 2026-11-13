package admin

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"openvpn-management/internal/application"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/publish"
	"openvpn-management/internal/store"
	"path/filepath"
	"strings"
	"testing"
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
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app := New(Options{DB: service, Publisher: publish.New(service, &accessGateway{})})
	r := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"Username":"admin","Password":"test-password"}`))
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	cookie := w.Result().Cookies()[0]
	var login struct{ CSRF string }
	json.Unmarshal(w.Body.Bytes(), &login)
	call := func(method, path, body string, code int) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("X-CSRF-Token", login.CSRF)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s %d %s", method, path, w.Code, w.Body)
		}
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
}
