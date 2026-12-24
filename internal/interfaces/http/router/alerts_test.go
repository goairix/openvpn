package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
)

func TestAlertsCRUDSSRFSecretPreservationAndDelivery(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "admin-password"); err != nil {
		t.Fatal(err)
	}

	var received atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dispatcher := notify.NewDispatcher(auth.NetGuardOptions{
		AllowPrivate:  true,
		AllowLoopback: true,
		TLSConfig:     srv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	dCtx, cancel := context.WithCancel(ctx)
	dispatcher.Start(dCtx)
	defer func() { cancel(); dispatcher.Wait() }()

	handler := New(Options{DB: service, SecretBox: testSecretBox(t), Notifier: dispatcher})

	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	loginReq.Header.Set("X-Session-Realm", "admin")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	var loginOut struct{ CSRF string }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)
	cookie := loginRec.Result().Cookies()[0]

	send := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Session-Realm", "admin")
		req.Header.Set("X-CSRF-Token", loginOut.CSRF)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// SSRF metadata URL rejected.
	if rec := send(http.MethodPut, "/api/alerts", `{"Alerts":[{"ID":"w1","Name":"bad","URL":"https://169.254.169.254/hook","Format":"generic","Events":["policy.publish_failed"],"Enabled":true}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for metadata URL, got %d %s", rec.Code, rec.Body.String())
	}

	// Save valid webhook with encrypted secret.
	saveBody := `{"Alerts":[{"ID":"w1","Name":"运维群","URL":"` + srv.URL + `/hook","Format":"feishu","Secret":"sign-secret","Events":["admin.role_changed","policy.publish_failed"],"Enabled":true}]}`
	saveRec := send(http.MethodPut, "/api/alerts", saveBody)
	if saveRec.Code != http.StatusOK || !strings.Contains(saveRec.Body.String(), `"HasSecret":true`) || strings.Contains(saveRec.Body.String(), "sign-secret") {
		t.Fatalf("unexpected save response: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// Changing URL without re-entering or clearing secret must be rejected (400).
	changeURL := `{"Alerts":[{"ID":"w1","Name":"运维群","URL":"` + srv.URL + `/other","Format":"feishu","Events":["admin.role_changed"],"Enabled":true}]}`
	if rec := send(http.MethodPut, "/api/alerts", changeURL); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when changing URL without secret, got %d %s", rec.Code, rec.Body.String())
	}

	// Test endpoint delivers synchronously.
	testRec := send(http.MethodPost, "/api/alerts/test", `{"ID":"w1","Name":"运维群","URL":"`+srv.URL+`/hook","Format":"feishu"}`)
	if testRec.Code != http.StatusOK {
		t.Fatalf("POST /api/alerts/test failed: %d %s", testRec.Code, testRec.Body.String())
	}
	if received.Load() != 1 {
		t.Fatalf("expected 1 webhook delivery, got %d", received.Load())
	}

	// Changing admin modules emits AlertAdminRoleChanged asynchronously.
	alice, _ := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password")
	enable := true
	_ = service.UpdateAccount(ctx, "local:admin", alice.ID, nil, &enable)
	modRec := send(http.MethodPut, "/api/users/"+alice.ID+"/modules", `{"Modules":["resources"]}`)
	if modRec.Code != http.StatusOK {
		t.Fatalf("update modules failed: %d %s", modRec.Code, modRec.Body.String())
	}
	deadline := time.Now().Add(2 * time.Second)
	for received.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if received.Load() < 2 {
		t.Fatalf("expected async admin.role_changed webhook delivery, got count=%d", received.Load())
	}
}
