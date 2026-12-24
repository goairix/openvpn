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
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type fakePolicyGateway struct {
	applied gateway.Snapshot
	status  gateway.PolicyStatus
}

func (f *fakePolicyGateway) ApplyPolicy(_ context.Context, snapshot gateway.Snapshot) (gateway.PolicyStatus, error) {
	digest, _ := gateway.SnapshotDigest(snapshot)
	f.applied = snapshot
	f.status = gateway.PolicyStatus{Version: snapshot.Version, Digest: digest}
	return f.status, nil
}

func (f *fakePolicyGateway) ReadPolicy(_ context.Context) (gateway.PolicyStatus, error) {
	return f.status, nil
}

func (f *fakePolicyGateway) Isolate(_ context.Context, version uint64, addrs []netip.Addr) (gateway.PolicyStatus, error) {
	f.status.Version = version
	f.status.Isolated = append([]netip.Addr(nil), addrs...)
	return f.status, nil
}

func TestGrantTTLValidationUpsertAndReconcileExpiry(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "admin-password"); err != nil {
		t.Fatal(err)
	}
	alice, err := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{
			"res1": {netip.MustParsePrefix("10.20.0.10/32")},
		}
		s.ResourceNames = map[string]string{"res1": "生产数据库"}
		s.Devices = []domain.Device{{ID: "dev-alice", UserID: alice.ID, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	gw := &fakePolicyGateway{}
	handler := New(Options{DB: service, Publisher: newTestPublisher(service, gw)})

	send := func(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Session-Realm", "admin")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	loginRec := send(http.MethodPost, "/api/session", `{"Username":"admin","Password":"admin-password"}`, nil, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginOut struct{ CSRF string }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)
	cookie := loginRec.Result().Cookies()[0]

	// Reject past ExpiresAt.
	past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	if rec := send(http.MethodPost, "/api/grants", `{"Kind":"user","SubjectID":"`+alice.ID+`","ResourceID":"res1","ExpiresAt":"`+past+`"}`, cookie, loginOut.CSRF); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for past ExpiresAt, got %d %s", rec.Code, rec.Body.String())
	}
	// Reject >365d ExpiresAt.
	tooFar := time.Now().UTC().Add(366 * 24 * time.Hour).Format(time.RFC3339)
	if rec := send(http.MethodPost, "/api/grants", `{"Kind":"user","SubjectID":"`+alice.ID+`","ResourceID":"res1","ExpiresAt":"`+tooFar+`"}`, cookie, loginOut.CSRF); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >365d ExpiresAt, got %d %s", rec.Code, rec.Body.String())
	}

	// Create valid temporary grant and update its TTL via upsert without duplicating.
	ttl1 := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	ttl2 := time.Now().UTC().Add(4 * time.Hour).Truncate(time.Second)
	if rec := send(http.MethodPost, "/api/grants", `{"Kind":"user","SubjectID":"`+alice.ID+`","ResourceID":"res1","ExpiresAt":"`+ttl1.Format(time.RFC3339)+`"}`, cookie, loginOut.CSRF); rec.Code != http.StatusOK {
		t.Fatalf("grant create failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send(http.MethodPost, "/api/grants", `{"Kind":"user","SubjectID":"`+alice.ID+`","ResourceID":"res1","ExpiresAt":"`+ttl2.Format(time.RFC3339)+`"}`, cookie, loginOut.CSRF); rec.Code != http.StatusOK {
		t.Fatalf("grant upsert failed: %d %s", rec.Code, rec.Body.String())
	}
	st, _ := service.State(ctx)
	if len(st.Grants) != 1 || st.Grants[0].ExpiresAt == nil || !st.Grants[0].ExpiresAt.Equal(ttl2) {
		t.Fatalf("expected 1 upserted grant with ttl2, got %+v", st.Grants)
	}

	// DELETE without ExpiresAt still revokes by logical key.
	if rec := send(http.MethodDelete, "/api/grants", `{"Kind":"user","SubjectID":"`+alice.ID+`","ResourceID":"res1"}`, cookie, loginOut.CSRF); rec.Code != http.StatusOK {
		t.Fatalf("grant delete failed: %d %s", rec.Code, rec.Body.String())
	}
	st, _ = service.State(ctx)
	if len(st.Grants) != 0 {
		t.Fatalf("expected 0 grants after delete, got %+v", st.Grants)
	}

	// Seed an already-expired grant to verify GET /api/users/{id}, GET /api/state filtering, and Reconcile reaping.
	expired := time.Now().UTC().Add(-time.Second)
	if err := service.Update(ctx, "test", "seed.expired", func(s *domain.State) error {
		s.Grants = []domain.Grant{{Kind: domain.UserSubject, SubjectID: alice.ID, ResourceID: "res1", ExpiresAt: &expired}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Views omit already-expired grant even before Reconcile runs.
	detailRec := send(http.MethodGet, "/api/users/"+alice.ID, "", cookie, "")
	if detailRec.Code != http.StatusOK {
		t.Fatalf("user detail failed: %d %s", detailRec.Code, detailRec.Body.String())
	}
	var detailOut struct {
		DirectResourceIDs []string
		Resources         []any
	}
	_ = json.Unmarshal(detailRec.Body.Bytes(), &detailOut)
	if len(detailOut.DirectResourceIDs) != 0 || len(detailOut.Resources) != 0 {
		t.Fatalf("expired grant leaked in userDetail: %+v", detailOut)
	}
	stateRec := send(http.MethodGet, "/api/state", "", cookie, "")
	var stateOut struct {
		Data struct {
			Grants []domain.Grant
		}
	}
	_ = json.Unmarshal(stateRec.Body.Bytes(), &stateOut)
	if len(stateOut.Data.Grants) != 0 {
		t.Fatalf("expired grant leaked in state: %+v", stateOut.Data.Grants)
	}

	// Reconcile removes the expired grant, publishes clean snapshot, and writes grant.expire audit.
	if err := handler.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	st, _ = service.State(ctx)
	if len(st.Grants) != 0 {
		t.Fatalf("Reconcile did not remove expired grant: %+v", st.Grants)
	}
	if len(gw.applied.Devices) != 1 || len(gw.applied.Devices[0].Destinations) != 0 {
		t.Fatalf("published snapshot still contains expired destination: %+v", gw.applied.Devices)
	}
	events, _ := service.Audit(ctx)
	entries := auditEntries(events, st)
	last := entries[len(entries)-1]
	if last.Operation != "限时授权到期自动撤销" || !strings.Contains(last.Detail, "1") {
		t.Fatalf("unexpected grant.expire audit entry: %+v", last)
	}
}
