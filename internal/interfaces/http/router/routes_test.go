package router_test

import (
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
)

func TestAdminAccess(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	user, err := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Update(ctx, "test", "device.seed", func(s *domain.State) error {
		s.Devices = append(s.Devices, domain.Device{ID: "admin-device", UserID: "local:admin"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app := New(Options{DB: service, Sessions: func(context.Context) ([]vpn.Session, error) {
		return []vpn.Session{
			{CommonName: "admin-device", RemoteAddress: "192.0.2.1:1194", ConnectedAt: time.Unix(1, 0)},
			{CommonName: "admin-device", RemoteAddress: "192.0.2.2:1194", ConnectedAt: time.Unix(1, 0)},
			{CommonName: "unknown-device", ConnectedAt: time.Unix(1, 0)},
		}, nil
	}})
	send := func(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			request.AddCookie(cookie)
		}
		request.Header.Set("X-CSRF-Token", csrf)
		response := httptest.NewRecorder()
		app.ServeHTTP(response, request)
		return response
	}
	if response := send("GET", "/api/state", "", nil, ""); response.Code != 401 {
		t.Fatal(response.Code)
	}
	login := func(username, password string) (*http.Cookie, string) {
		body, _ := json.Marshal(map[string]string{"Username": username, "Password": password})
		response := send("POST", "/api/session", string(body), nil, "")
		if response.Code != 200 {
			t.Fatalf("%d %s", response.Code, response.Body)
		}
		var result struct{ CSRF string }
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		cookie := response.Result().Cookies()[0]
		if !cookie.HttpOnly {
			t.Fatal("unprotected cookie")
		}
		return cookie, result.CSRF
	}
	adminCookie, adminCSRF := login("admin", "test-password")
	aliceCookie, aliceCSRF := login("alice", "alice-password")
	if err := service.Update(ctx, "test", "detail.seed", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{"r": {netip.MustParsePrefix("10.1.0.1/32"), netip.MustParsePrefix("10.2.0.0/24")}}
		s.ResourceNames = map[string]string{"r": "研发服务"}
		s.DepartmentParents = map[string]string{"parent": "", "child": "parent"}
		s.Memberships = map[string]domain.Membership{user.ID: {Departments: []string{"child"}}}
		s.Grants = []domain.Grant{{Kind: domain.UserSubject, SubjectID: user.ID, ResourceID: "r"}, {Kind: domain.DepartmentSubject, SubjectID: "parent", ResourceID: "r"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	detailResponse := send("GET", "/api/users/"+user.ID, "", adminCookie, "")
	var detail struct {
		Resources []struct {
			Name      string
			Addresses []string
		}
		DirectResourceIDs  []string
		InheritedResources []struct{ ID string }
	}
	if err := json.Unmarshal(detailResponse.Body.Bytes(), &detail); err != nil || detailResponse.Code != 200 || len(detail.Resources) != 1 || detail.Resources[0].Name != "研发服务" || len(detail.Resources[0].Addresses) != 2 || len(detail.DirectResourceIDs) != 1 || len(detail.InheritedResources) != 1 || detail.InheritedResources[0].ID != "r" {
		t.Fatalf("unexpected user detail: %s, %v", detailResponse.Body, err)
	}
	if strings.Contains(detailResponse.Body.String(), "Password") {
		t.Fatal("detail exposed password state")
	}

	for _, tc := range []struct {
		method, path, body string
		cookie             *http.Cookie
		csrf               string
		code               int
	}{
		{"POST", "/api/users", "{}", adminCookie, "", 403},
		{"GET", "/api/directory", "", aliceCookie, "", 403},
		{"GET", "/api/users/local:admin", "", aliceCookie, "", 403},
		{"PUT", "/api/users/local:admin/resources", `{"ResourceIDs":[]}`, aliceCookie, aliceCSRF, 403},
		{"DELETE", "/api/users/local:admin", "", aliceCookie, aliceCSRF, 403},
		{"PUT", "/api/resources/test", `{"Addresses":["10.1.0.1"]}`, aliceCookie, aliceCSRF, 403},
		{"DELETE", "/api/users/local:admin", "", adminCookie, adminCSRF, 400},
		{"GET", "/api/sessions", "", aliceCookie, "", 403},
		{"POST", "/api/devices/admin-device/download", "", aliceCookie, aliceCSRF, 405},
		{"GET", "/api/me", "", aliceCookie, "", 200},
		{"PATCH", "/api/users/local:admin", `{"Admin":false}`, adminCookie, adminCSRF, 400},
	} {
		if response := send(tc.method, tc.path, tc.body, tc.cookie, tc.csrf); response.Code != tc.code {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, response.Code, response.Body)
		}
	}
	response := send("GET", "/api/sessions", "", adminCookie, "")
	var sessions struct {
		Available   bool
		OnlineUsers int
		Sessions    []struct{ UserID string }
	}
	if err := json.Unmarshal(response.Body.Bytes(), &sessions); response.Code != 200 || err != nil || !sessions.Available ||
		sessions.OnlineUsers != 1 || len(sessions.Sessions) != 3 || sessions.Sessions[0].UserID != "local:admin" || sessions.Sessions[2].UserID != "" {
		t.Fatalf("unexpected session identity and count: %s, %v", response.Body, err)
	}
	if err := service.Update(ctx, "local:admin", "role.promote", func(state *domain.State) error {
		state.Users[1].Admin = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if response := send("GET", "/api/directory", "", aliceCookie, ""); response.Code != 403 {
		t.Fatal(response.Code)
	}
	config := `{"ID":"ldap","URL":"ldaps://localhost:636","BindDN":"cn=reader,dc=test","BaseDN":"dc=test","Password":"test-bind-secret"}`
	for _, response := range []*httptest.ResponseRecorder{
		send("PUT", "/api/directory", config, adminCookie, adminCSRF),
		send("GET", "/api/directory", "", adminCookie, ""),
	} {
		if response.Code != 200 || strings.Contains(response.Body.String(), "test-bind-secret") || !strings.Contains(response.Body.String(), `"HasPassword":true`) {
			t.Fatalf("%d %s", response.Code, response.Body)
		}
	}
	// All transport settings round-trip without returning the stored bind password.
	for _, upgrade := range []bool{true, false} {
		body := fmt.Sprintf(`{"ID":"ldap","URL":"ldap://localhost:389","StartTLS":%t,"BindDN":"cn=reader,dc=test","BaseDN":"dc=test","Password":"test-bind-secret"}`, upgrade)
		if response := send("PUT", "/api/directory", body, adminCookie, adminCSRF); response.Code != 200 {
			t.Fatal(response.Code, response.Body)
		}
		response := send("GET", "/api/directory", "", adminCookie, "")
		if !strings.Contains(response.Body.String(), fmt.Sprintf(`"StartTLS":%t`, upgrade)) || strings.Contains(response.Body.String(), "test-bind-secret") {
			t.Fatal("transport settings or password redaction incorrect")
		}
	}
	changed := `{"ID":"ldap","URL":"ldap://localhost:389","StartTLS":true,"BindDN":"cn=reader,dc=test","BaseDN":"dc=test"}`
	if response := send("PUT", "/api/directory", changed, adminCookie, adminCSRF); response.Code != 400 {
		t.Fatal("transport change reused saved password", response.Code)
	}
	if err := service.ResetPassword(ctx, "local:admin", user.ID, "updated-password"); err != nil {
		t.Fatal(err)
	}
	if response := send("GET", "/api/me", "", aliceCookie, ""); response.Code != 401 {
		t.Fatal(response.Code)
	}
}
