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
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type fakeDeviceGateway struct {
	revoked []string
}

func (f *fakeDeviceGateway) IssueDevice(_ context.Context, cfg gateway.DeviceConfig) (string, error) {
	return "ovpn-profile-" + cfg.ID + "-" + cfg.TunnelIP.String(), nil
}

func (f *fakeDeviceGateway) RevokeDevice(_ context.Context, id string) error {
	f.revoked = append(f.revoked, id)
	return nil
}

func TestMultiDeviceLifecycleCapLoweringAndIDORProtection(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "devices.db"))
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
	acctAdmin, err := service.CreateAccount(ctx, "local:admin", "acctadmin", "AcctAdmin", "acctadmin-pass")
	if err != nil {
		t.Fatal(err)
	}
	enableAdmin := true
	_ = service.UpdateAccount(ctx, "local:admin", acctAdmin.ID, nil, &enableAdmin)
	_ = service.SetAdminModules(ctx, "local:admin", acctAdmin.ID, []domain.Module{domain.ModuleAccounts})

	if err := service.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.Instance = &domain.Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
		s.Resources = map[string]domain.ResourceAddresses{"r1": {netip.MustParsePrefix("10.0.0.10/32")}}
		s.ResourceNames = map[string]string{"r1": "内网服务"}
		s.Grants = []domain.Grant{{Kind: domain.UserSubject, SubjectID: alice.ID, ResourceID: "r1"}}
		// Legacy unnamed device + a SuperAdmin device + a Site device for IDOR testing.
		s.Sites = map[string]domain.Site{"site-1": {ID: "site-1", Name: "机房", Protocol: domain.ProtocolOpenVPN, Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}}}
		s.Devices = []domain.Device{
			{ID: "dev-legacy-alice", UserID: alice.ID, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true, AccountProfile: true},
			{ID: "dev-super-1", UserID: "local:admin", TunnelIP: netip.MustParseAddr("10.8.0.3"), Enabled: true, AccountProfile: true},
			{ID: "dev-site-1", SiteID: "site-1", TunnelIP: netip.MustParseAddr("10.8.0.4"), Enabled: true},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	gw := &fakePolicyGateway{}
	devGW := &fakeDeviceGateway{}
	pub := newTestPublisher(service, gw)
	credSvc := &credential.Service{
		DB:  service,
		VPN: devGW,
		Publish: func(ctx context.Context) error {
			res := pub.PublishLatest(ctx)
			return res.Err
		},
	}
	handler := New(Options{DB: service, Publisher: pub, Devices: credSvc})

	login := func(realm, u, p string) (*http.Cookie, string) {
		body, _ := json.Marshal(map[string]string{"Username": u, "Password": p})
		req := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(string(body)))
		req.Header.Set("X-Session-Realm", realm)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s: %d %s", u, rec.Code, rec.Body.String())
		}
		var out struct{ CSRF string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Result().Cookies()[0], out.CSRF
	}

	aliceCookie, aliceCSRF := login("personal", "alice", "alice-password")
	send := func(realm, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Session-Realm", realm)
		req.AddCookie(cookie)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Legacy empty-body POST /api/me/profile reuses dev-legacy-alice seamlessly.
	legacyRec := send("personal", http.MethodPost, "/api/me/profile", "", aliceCookie, aliceCSRF)
	if legacyRec.Code != http.StatusOK || legacyRec.Header().Get("X-Device-ID") != "dev-legacy-alice" {
		t.Fatalf("legacy profile download failed: %d id=%q body=%s", legacyRec.Code, legacyRec.Header().Get("X-Device-ID"), legacyRec.Body.String())
	}

	// Create 2 more named OpenVPN devices (reaching default limit 3).
	dev2Rec := send("personal", http.MethodPost, "/api/me/devices", `{"Protocol":"openvpn","Name":"MacBook Pro"}`, aliceCookie, aliceCSRF)
	if dev2Rec.Code != http.StatusOK {
		t.Fatalf("create device 2: %d %s", dev2Rec.Code, dev2Rec.Body.String())
	}
	dev2ID := dev2Rec.Header().Get("X-Device-ID")
	dev3Rec := send("personal", http.MethodPost, "/api/me/devices", `{"Protocol":"openvpn","Name":"iPhone"}`, aliceCookie, aliceCSRF)
	if dev3Rec.Code != http.StatusOK {
		t.Fatalf("create device 3: %d %s", dev3Rec.Code, dev3Rec.Body.String())
	}
	// 4th device exceeds default cap of 3.
	if dev4Rec := send("personal", http.MethodPost, "/api/me/devices", `{"Protocol":"openvpn","Name":"iPad"}`, aliceCookie, aliceCSRF); dev4Rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 cap exceeded on 4th device, got %d %s", dev4Rec.Code, dev4Rec.Body.String())
	}

	// Lowering MaxDevicesPerProtocol to 1 must NOT fail ValidateVPNs or block other writes.
	adminCookie, adminCSRF := login("admin", "admin", "admin-password")
	if rec := send("admin", http.MethodPut, "/api/security/policy", `{"RequireAdminMFA":false,"MaxDevicesPerProtocol":1}`, adminCookie, adminCSRF); rec.Code != http.StatusOK {
		t.Fatalf("lowering MaxDevicesPerProtocol failed: %d %s", rec.Code, rec.Body.String())
	}

	// IDOR: ordinary acctadmin cannot delete site device or SuperAdmin device via Alice's user URL.
	acctCookie, acctCSRF := login("admin", "acctadmin", "acctadmin-pass")
	for _, targetDev := range []string{"dev-site-1", "dev-super-1"} {
		if rec := send("admin", http.MethodDelete, "/api/users/"+alice.ID+"/devices/"+targetDev, "", acctCookie, acctCSRF); rec.Code != http.StatusNotFound {
			t.Fatalf("IDOR delete %s expected 404, got %d %s", targetDev, rec.Code, rec.Body.String())
		}
	}
	// Ordinary acctadmin cannot delete SuperAdmin's device via SuperAdmin's URL either (403 CanManageAccount).
	if rec := send("admin", http.MethodDelete, "/api/users/local:admin/devices/dev-super-1", "", acctCookie, acctCSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting SuperAdmin device, got %d %s", rec.Code, rec.Body.String())
	}

	// Alice can revoke her own dev2 while dev-legacy-alice stays active.
	if rec := send("personal", http.MethodDelete, "/api/me/devices/"+dev2ID, "", aliceCookie, aliceCSRF); rec.Code != http.StatusOK {
		t.Fatalf("self revoke device 2 failed: %d %s", rec.Code, rec.Body.String())
	}
	listRec := send("personal", http.MethodGet, "/api/me/devices", "", aliceCookie, "")
	var listOut struct {
		Devices               []deviceView
		MaxDevicesPerProtocol int
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	if len(listOut.Devices) != 2 || listOut.MaxDevicesPerProtocol != 1 {
		t.Fatalf("unexpected remaining devices: %+v", listOut)
	}

	// Rejected WireGuard IncludeDNS request must NOT mint or leak a new device.
	_ = service.SaveWireGuard(ctx, "local:admin", domain.WireGuardConfig{
		Enabled:       true,
		Port:          51820,
		PublicHost:    "vpn.example.com",
		TunnelNetwork: netip.MustParsePrefix("10.9.0.0/24"),
		MTU:           1420,
	})
	if rec := send("personal", http.MethodPost, "/api/me/devices", `{"Protocol":"wireguard","Name":"NoLeak","IncludeDNS":true}`, aliceCookie, aliceCSRF); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for IncludeDNS without SplitDNS configured, got %d %s", rec.Code, rec.Body.String())
	}
	listAfter := send("personal", http.MethodGet, "/api/me/devices", "", aliceCookie, "")
	var listAfterOut struct{ Devices []deviceView }
	_ = json.Unmarshal(listAfter.Body.Bytes(), &listAfterOut)
	if len(listAfterOut.Devices) != 2 {
		t.Fatalf("rejected IncludeDNS leaked a device: %+v", listAfterOut.Devices)
	}
}
