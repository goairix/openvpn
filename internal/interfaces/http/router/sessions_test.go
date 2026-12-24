package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
)

type failingSessionAudit struct{ ManagementStore }

func (f failingSessionAudit) Record(context.Context, string, string) error {
	return errors.New("audit unavailable")
}

func TestDisconnectAccessAuditAndPreservedAccount(t *testing.T) {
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
	for _, name := range []string{"operator", "alice"} {
		if _, err := service.CreateAccount(ctx, "local:admin", name, name, "test-password"); err != nil {
			t.Fatal(err)
		}
	}
	enabled := true
	if err := service.UpdateAccount(ctx, "local:admin", "local:operator", nil, &enabled); err != nil {
		t.Fatal(err)
	}
	target := vpn.SessionTarget{ClientID: "0", CommonName: "dev-a", RemoteAddress: "192.0.2.1:1234", ConnectedAt: time.Unix(1700000000, 0).UTC()}
	calls := 0
	var gatewayErr error
	var cancelBrowser context.CancelFunc
	cancelDuringDisconnect := false
	app := New(Options{DB: service, Disconnect: func(ctx context.Context, got vpn.SessionTarget) error {
		calls++
		if !reflect.DeepEqual(got, target) {
			t.Errorf("wrong target: %+v", got)
		}
		if cancelDuringDisconnect {
			cancelBrowser()
			return ctx.Err()
		}
		return gatewayErr
	}})
	call := func(method, path, body string, cookie *http.Cookie, csrf string, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		requestCtx, cancel := context.WithCancel(r.Context())
		defer cancel()
		cancelBrowser = cancel
		r = r.WithContext(requestCtx)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, code, w.Body)
		}
		return w
	}
	login := func(name string) (*http.Cookie, string) {
		w := call("POST", "session", `{"Username":"`+name+`","Password":"test-password"}`, nil, "", 200)
		var result struct{ CSRF string }
		json.Unmarshal(w.Body.Bytes(), &result)
		return w.Result().Cookies()[0], result.CSRF
	}
	root, csrf := login("admin")
	operator, token := login("operator")
	alice, aliceCSRF := login("alice")
	body, _ := json.Marshal(target)
	call("POST", "sessions/disconnect", string(body), nil, "", 401)
	call("POST", "sessions/disconnect", string(body), alice, aliceCSRF, 403)
	call("POST", "sessions/disconnect", string(body), operator, token, 403)
	call("POST", "sessions/disconnect", string(body), root, "", 403)
	call("POST", "sessions/disconnect", `{}`, root, csrf, 400)
	if calls != 0 {
		t.Fatal("unauthorized or malformed request reached gateway")
	}
	if err := service.SetAdminModules(ctx, "local:admin", "local:operator", []domain.Module{domain.ModuleSessions}); err != nil {
		t.Fatal(err)
	}
	before, _ := service.State(ctx)
	call("POST", "sessions/disconnect", string(body), operator, token, 200)
	if calls != 1 {
		t.Fatal("disconnect was not executed")
	}
	after, _ := service.State(ctx)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("disconnect changed account, credentials or policy")
	}
	events, _ := service.Audit(ctx)
	last := events[len(events)-1]
	if last.Actor != "local:operator" || !strings.Contains(last.Action, "session.disconnect.succeeded") || !strings.Contains(last.Action, "192.0.2.1:1234") {
		t.Fatalf("missing successful audit: %+v", last)
	}
	cancelDuringDisconnect = true
	call("POST", "sessions/disconnect", string(body), root, csrf, 200)
	cancelDuringDisconnect = false
	events, _ = service.Audit(ctx)
	if !strings.Contains(events[len(events)-1].Action, "session.disconnect.succeeded") {
		t.Fatal("browser cancellation misreported completed disconnect")
	}
	gatewayErr = errors.New("会话已结束或已变化，请刷新列表")
	call("POST", "sessions/disconnect", string(body), root, csrf, 409)
	events, _ = service.Audit(ctx)
	if !strings.Contains(events[len(events)-1].Action, "session.disconnect.unconfirmed") {
		t.Fatal("gateway failure not audited")
	}
	if err := service.SetAdminModules(ctx, "local:admin", "local:operator", nil); err != nil {
		t.Fatal(err)
	}
	call("POST", "sessions/disconnect", string(body), operator, token, 403)
	app.options.DB = failingSessionAudit{service}
	call("POST", "sessions/disconnect", string(body), root, csrf, 500)
	if calls != 3 {
		t.Fatal("revoked or unaudited request reached gateway")
	}
	app.options.DB = service
	app.options.Disconnect = nil
	call("POST", "sessions/disconnect", string(body), root, csrf, 503)
}
