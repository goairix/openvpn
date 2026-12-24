package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type accessGateway struct{ status gateway.PolicyStatus }

func (g *accessGateway) ApplyPolicy(_ context.Context, s gateway.Snapshot) (gateway.PolicyStatus, error) {
	d, _ := gateway.SnapshotDigest(s)
	g.status = gateway.PolicyStatus{Version: s.Version, Digest: d}
	return g.status, nil
}
func (g *accessGateway) ReadPolicy(context.Context) (gateway.PolicyStatus, error) {
	return g.status, nil
}
func (g *accessGateway) Isolate(context.Context, uint64, []netip.Addr) (gateway.PolicyStatus, error) {
	return g.status, nil
}

func TestModuleAccessAndRoleBoundaries(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"operator", "peer", "alice"} {
		if _, err := service.CreateAccount(ctx, "local:admin", name, name, "test-password"); err != nil {
			t.Fatal(err)
		}
	}
	app := New(Options{DB: service, Publisher: newTestPublisher(service, &accessGateway{})})
	call := func(method, path, body string, cookie *http.Cookie, csrf string, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, code, w.Body)
		}
		return w
	}
	login := func(name string) (*http.Cookie, string) {
		w := call("POST", "session", `{"Username":"`+name+`","Password":"test-password"}`, nil, "", 200)
		var result struct{ CSRF string }
		json.Unmarshal(w.Body.Bytes(), &result)
		return w.Result().Cookies()[0], result.CSRF
	}
	root, rootCSRF := login("admin")
	operator, token := login("operator") // This same session must follow promotions, revocations and demotions.
	for _, name := range []string{"operator", "peer"} {
		call("PATCH", "users/local:"+name, `{"Admin":true}`, root, rootCSRF, 200)
	}
	call("GET", "directory", "", operator, "", 403)
	call("GET", "sessions", "", operator, "", 403)
	w := call("GET", "state", "", operator, "", 200)
	var blank struct {
		Data   map[string]any
		Audit  any
		Policy any
	}
	json.Unmarshal(w.Body.Bytes(), &blank)
	if len(blank.Data) != 0 || blank.Audit != nil || blank.Policy != nil {
		t.Fatalf("ungranted data leaked: %s", w.Body)
	}
	call("PUT", "users/local:operator/modules", `{"Modules":["accounts"]}`, root, rootCSRF, 200)
	call("POST", "users", `{"Username":"injected","DisplayName":"Injected","Password":"test-password","Admin":true}`, operator, token, 400)
	call("PATCH", "users/local:alice", `{"SuperAdmin":true}`, operator, token, 400)

	for _, test := range []struct{ method, path, body string }{
		{"PATCH", "users/local:alice", `{"Admin":true,"Enabled":false}`},
		{"PATCH", "users/local:peer", `{"Admin":false}`},
		{"PATCH", "users/local:admin", `{"Enabled":false}`},
		{"DELETE", "users/local:peer", ``},
		{"PUT", "users/local:admin/password", `{"Password":"changed-password"}`},
		{"PUT", "users/local:operator/modules", `{"Modules":["vpn"]}`},
		{"POST", "resources", `{"Name":"test","Address":"10.1.0.1"}`},
		{"PUT", "users/local:alice/resources", `{"ResourceIDs":[]}`},
	} {
		call(test.method, test.path, test.body, operator, token, 403)
	}
	state, _ := service.State(ctx)
	if !state.User("local:alice").Enabled || state.User("local:alice").Admin {
		t.Fatal("rejected update partially applied")
	}
	detail := call("GET", "users/local:alice", "", operator, "", 200)
	if strings.Contains(detail.Body.String(), "Resources") {
		t.Fatal("account detail exposed ungranted resource data")
	}
	call("POST", "users", `{"Username":"created","DisplayName":"Created","Password":"test-password"}`, operator, token, 201)
	call("PUT", "users/local:created/password", `{"Password":"changed-password"}`, operator, token, 200)
	call("PUT", "users/local:operator/modules", `{"Modules":["accounts","resources","sessions"]}`, root, rootCSRF, 200)
	call("PUT", "users/local:alice/resources", `{"ResourceIDs":[]}`, operator, token, 200)
	call("GET", "sessions", "", operator, "", 200)
	call("PUT", "users/local:operator/modules", `{"Modules":["bad"]}`, root, rootCSRF, 400)
	call("GET", "sessions", "", operator, "", 200)
	call("PUT", "users/local:operator/modules", `{"Modules":["audit"]}`, root, rootCSRF, 200)
	call("GET", "sessions", "", operator, "", 403)
	call("GET", "users/local:alice", "", operator, "", 403)
	w = call("GET", "state", "", operator, "", 200)
	var audit struct {
		Data  map[string]any
		Audit []auditEntry
	}
	json.Unmarshal(w.Body.Bytes(), &audit)
	if len(audit.Data) != 0 || len(audit.Audit) == 0 {
		t.Fatalf("incorrect audit view: %s", w.Body)
	}
	for _, event := range audit.Audit {
		if event.ActorName == "" || event.Operation == "" || event.Action == "" {
			t.Fatal("audit-only administrator did not receive readable audit entries")
		}
	}
	// A directory operator must not replace another administrator's authentication authority.
	call("PUT", "users/local:operator/modules", `{"Modules":["directory"]}`, root, rootCSRF, 200)
	config := `{"ID":"ldap","URL":"ldaps://localhost:636","BindDN":"cn=reader,dc=test","BaseDN":"dc=test","Password":"test-bind-secret"}`
	call("PUT", "directory", config, operator, token, 200)
	if err := service.Update(ctx, "test", "ldap.admin", func(s *domain.State) error {
		s.Users = append(s.Users, domain.User{ID: "ldap:1", Source: "ldap", ExternalID: "1", Admin: true, Enabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	call("PUT", "directory", config, operator, token, 403)
	call("GET", "directory", "", operator, token, 200)
	call("PUT", "directory", config, root, rootCSRF, 200)
	call("PATCH", "users/local:operator", `{"Admin":false}`, root, rootCSRF, 200)
	call("GET", "state", "", operator, "", 403)
	call("GET", "me", "", operator, "", 200)
	state, _ = service.State(ctx)
	if len(state.User("local:operator").Modules) != 0 {
		t.Fatal("demotion retained module grants")
	}
	call("PATCH", "users/local:admin", `{"Enabled":false}`, root, rootCSRF, 400)
	call("DELETE", "users/local:admin", "", root, rootCSRF, 400)
	call("PATCH", "users/local:admin", `{"Admin":false}`, root, rootCSRF, 400)
}

func TestManagementViewMinimizesData(t *testing.T) {
	state := domain.State{Users: []domain.User{{ID: "u", Username: "name", Admin: true, SuperAdmin: true, Modules: []domain.Module{domain.ModuleAudit}}}, PasswordHashes: map[string]string{"u": "secret"}, LDAPConfiguration: []byte("secret"), Resources: map[string]domain.ResourceAddresses{"r": {netip.MustParsePrefix("10.1.0.0/24")}}, Instance: &domain.Config{}}
	for _, module := range []domain.Module{domain.ModuleSessions, domain.ModuleAccounts, domain.ModuleResources, domain.ModuleVPN, domain.ModuleDirectory, domain.ModuleAudit} {
		view := managementView(state, domain.User{Admin: true, Enabled: true, Modules: []domain.Module{module}})
		b, _ := json.Marshal(view)
		if strings.Contains(string(b), "secret") || strings.Contains(string(b), "Devices") {
			t.Fatal("secret or credential data exposed")
		}
		if module != domain.ModuleVPN && view["Instance"] != nil {
			t.Fatal("configuration leaked")
		}
		if module != domain.ModuleResources && view["Resources"] != nil {
			t.Fatal("resources leaked")
		}
		if module == domain.ModuleResources && strings.Contains(string(b), "SuperAdmin") {
			t.Fatal("selector exposed account roles")
		}
	}
	if permitted(domain.User{Admin: true, SuperAdmin: true, Enabled: true}, "POST /api/new-endpoint") {
		t.Fatal("unmapped endpoint allowed")
	}
}
