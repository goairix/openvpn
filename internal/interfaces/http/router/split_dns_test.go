package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

func TestSplitDNSUpgradeSafetyAuthorizationAndWireGuardProfile(t *testing.T) {
	// 1. OpenVPN legacy on-disk config (DNS without DNSSearch) remains upgrade-safe in Normalize/Render,
	// while ValidateSplitDNS rejects new admin submissions lacking DNSSearch.
	legacyCfg := domain.Config{
		ListenIP:      netip.MustParseAddr("0.0.0.0"),
		Port:          1194,
		TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		DNS:           []netip.Addr{netip.MustParseAddr("10.0.0.53")},
	}
	if _, err := instance.Render(t.TempDir(), legacyCfg); err != nil {
		t.Fatalf("legacy OpenVPN config must remain renderable for upgrade safety: %v", err)
	}
	if err := instance.ValidateSplitDNS(legacyCfg); err == nil {
		t.Fatal("ValidateSplitDNS accepted DNS without DNSSearch")
	}
	legacyCfg.DNSSearch = []string{"corp.internal"}
	if err := instance.ValidateSplitDNS(legacyCfg); err != nil {
		t.Fatalf("ValidateSplitDNS rejected paired DNS + DNSSearch: %v", err)
	}

	// 2. WireGuard SplitDNS validation & nil normalization (prevents [] != nil Verify mismatch).
	wgCfg := domain.WireGuardConfig{
		Enabled:         true,
		Port:            51820,
		PublicHost:      "vpn.example.com",
		TunnelNetwork:   netip.MustParsePrefix("10.9.0.0/24"),
		MTU:             1420,
		SplitDNS:        []netip.Addr{},
		SplitDNSDomains: []string{},
	}
	wgCfg.NormalizeSplitDNS()
	if wgCfg.SplitDNS != nil || wgCfg.SplitDNSDomains != nil {
		t.Fatalf("expected empty SplitDNS slices normalized to nil, got %+v", wgCfg)
	}
	wgCfg.SplitDNS = []netip.Addr{netip.MustParseAddr("10.0.0.53")}
	if err := wgCfg.Validate(); err == nil {
		t.Fatal("accepted WireGuard SplitDNS without SplitDNSDomains")
	}
	wgCfg.SplitDNSDomains = []string{"Corp.Internal"}
	wgCfg.NormalizeSplitDNS()
	if err := wgCfg.Validate(); err != nil || wgCfg.SplitDNSDomains[0] != "corp.internal" {
		t.Fatalf("valid WireGuard SplitDNS failed: %+v err=%v", wgCfg, err)
	}

	// 3. Policy UserCanAccessDNS distinguishes tcp:443-only from udp:53 or L3 access.
	dnsIP := netip.MustParseAddr("10.0.0.53")
	st := domain.State{
		Users: []domain.User{{ID: "local:alice", Username: "alice", Enabled: true}},
		Resources: map[string]domain.ResourceAddresses{
			"r-https": {netip.MustParsePrefix("10.0.0.53/32")},
		},
		ResourcePorts: map[string][]domain.PortRule{
			"r-https": {{Protocol: "tcp", From: 443, To: 443}},
		},
		Grants: []domain.Grant{{Kind: domain.UserSubject, SubjectID: "local:alice", ResourceID: "r-https"}},
	}
	if policy.UserCanAccessDNS(st, st.Users[0], []netip.Addr{dnsIP}, time.Now().UTC()) {
		t.Fatal("tcp:443-only resource must not satisfy DNS access check")
	}
	st.ResourcePorts["r-https"] = []domain.PortRule{{Protocol: "udp", From: 53, To: 53}}
	if !policy.UserCanAccessDNS(st, st.Users[0], []netip.Addr{dnsIP}, time.Now().UTC()) {
		t.Fatal("udp:53 resource should satisfy DNS access check")
	}

	// 4. WireGuard Runtime.Profile emits DNS for authorized user opt-in and rejects site DNS.
	wgDir := t.TempDir()
	rt, err := wireguard.Open(wgDir)
	if err != nil {
		t.Fatal(err)
	}
	const userDevID = "dev-00000000000000000000000000000001"
	const siteDevID = "dev-00000000000000000000000000000002"
	userPub, err := rt.EnsureKey(context.Background(), userDevID)
	if err != nil {
		t.Fatal(err)
	}
	sitePub, err := rt.EnsureKey(context.Background(), siteDevID)
	if err != nil {
		t.Fatal(err)
	}
	appliedPolicy := domain.WireGuardPolicy{
		Config: wgCfg,
		Peers: []domain.WireGuardPeer{
			{DeviceID: userDevID, PublicKey: userPub, TunnelIP: netip.MustParseAddr("10.9.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.53/32")}},
			{DeviceID: siteDevID, PublicKey: sitePub, TunnelIP: netip.MustParseAddr("10.9.0.3"), SiteID: "site-1"},
		},
	}
	appliedBytes, _ := json.Marshal(appliedPolicy)
	if err := os.WriteFile(filepath.Join(wgDir, "wireguard", "applied.json"), appliedBytes, 0600); err != nil {
		t.Fatal(err)
	}

	prof, err := rt.Profile(context.Background(), wireguard.ProfileRequest{
		DeviceID:   userDevID,
		PublicKey:  userPub,
		Address:    netip.MustParseAddr("10.9.0.2"),
		Endpoint:   "vpn.example.com:51820",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.53/32")},
		DNS:        []netip.Addr{dnsIP},
		DNSDomains: []string{"corp.internal"},
	})
	if err != nil || !strings.Contains(prof, "DNS = 10.0.0.53, corp.internal\n") {
		t.Fatalf("expected DNS line in user profile, got err=%v profile=%s", err, prof)
	}
	if _, err := rt.Profile(context.Background(), wireguard.ProfileRequest{
		DeviceID:         siteDevID,
		PublicKey:        sitePub,
		Address:          netip.MustParseAddr("10.9.0.3"),
		Endpoint:         "vpn.example.com:51820",
		AllowedIPs:       []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
		KeepaliveSeconds: 25,
		DNS:              []netip.Addr{dnsIP},
		DNSDomains:       []string{"corp.internal"},
	}); err == nil {
		t.Fatal("site node profile must never accept DNS")
	}

	// 5. Admin previewConfig rejects OpenVPN DNS without DNSSearch.
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "split.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	_ = service.BootstrapAdmin(ctx, "admin", "admin-password")
	handler := New(Options{DB: service, ReadConfig: func(context.Context) (*instance.Config, error) { return nil, nil }})
	loginRec := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	loginReq.Header.Set("X-Session-Realm", "admin")
	handler.ServeHTTP(loginRec, loginReq)
	var out struct{ CSRF string }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &out)
	prevReq := httptest.NewRequest(http.MethodPost, "/api/config/preview", strings.NewReader(`{"ListenIP":"0.0.0.0","Port":1194,"TunnelNetwork":"10.8.0.0/24","DNS":["10.0.0.53"]}`))
	prevReq.Header.Set("X-Session-Realm", "admin")
	prevReq.Header.Set("X-CSRF-Token", out.CSRF)
	prevReq.AddCookie(loginRec.Result().Cookies()[0])
	prevRec := httptest.NewRecorder()
	handler.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for OpenVPN DNS without DNSSearch, got %d %s", prevRec.Code, prevRec.Body.String())
	}
}
