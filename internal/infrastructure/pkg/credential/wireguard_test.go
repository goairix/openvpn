package credential

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

type wgStub struct {
	keys          *wireguard.Runtime
	removeErr     error
	duringProfile func()
	last          wireguard.ProfileRequest
}

func (w *wgStub) EnsureKey(ctx context.Context, id string) (string, error) {
	return w.keys.EnsureKey(ctx, id)
}
func (w *wgStub) RemoveKey(context.Context, string) error { return w.removeErr }
func (w *wgStub) Profile(_ context.Context, q wireguard.ProfileRequest) (string, error) {
	w.last = q
	if w.duringProfile != nil {
		w.duringProfile()
	}
	return "wireguard-profile", nil
}
func wgService(t *testing.T) (*Service, *application.Service, *wgStub) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	app := application.New(db)
	if err = app.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	if _, err = app.CreateLocalUser(ctx, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	if err = app.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.Instance = &domain.Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
		s.WireGuard = &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}
		s.Resources = map[string]domain.ResourceAddresses{"home": {netip.MustParsePrefix("192.168.10.0/24")}}
		s.Grants = []domain.Grant{{Kind: domain.UserSubject, SubjectID: "local:alice", ResourceID: "home"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keys, err := wireguard.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wg := &wgStub{keys: keys}
	return &Service{DB: app, VPN: new(vpnStub), WireGuard: wg, Publish: func(context.Context) error { return nil }}, app, wg
}
func TestWireGuardCredentialLifecycle(t *testing.T) {
	ctx := context.Background()
	s, app, wg := wgService(t)
	ov, err := s.DownloadForUser(ctx, "local:alice")
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard)
	if err != nil || first.DeviceID != second.DeviceID || first.DeviceID == ov.DeviceID {
		t.Fatal("protocol identity collision", err)
	}
	if wg.last.Address.String() != "10.90.0.2" || wg.last.AllowedIPs[0].String() != "192.168.10.0/24" {
		t.Fatal("wrong binding/routes")
	}
	wg.removeErr = errors.New("peer not removed")
	if err = s.Revoke(ctx, first.DeviceID, "local:alice"); err == nil {
		t.Fatal("revocation falsely confirmed")
	}
	state, _ := app.State(ctx)
	for _, d := range state.Devices {
		if d.ID == first.DeviceID && d.Revoked {
			t.Fatal("unconfirmed key reused")
		}
		if d.ID == ov.DeviceID && !d.Enabled {
			t.Fatal("OpenVPN affected")
		}
	}
	if _, err = s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard); err == nil {
		t.Fatal("reissued before old identity gone")
	}
	wg.removeErr = nil
	if err = s.Revoke(ctx, first.DeviceID, "local:alice"); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard)
	if err != nil || fresh.DeviceID == first.DeviceID {
		t.Fatal("key reset failed", err)
	}
}
func TestWireGuardDownloadRace(t *testing.T) {
	s, app, wg := wgService(t)
	ctx := context.Background()
	wg.duringProfile = func() {
		if err := app.Update(ctx, "test", "revoke-during-export", func(st *domain.State) error { st.Grants = nil; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard); err == nil {
		t.Fatal("returned config after revocation")
	}
	state, _ := app.State(ctx)
	for _, d := range state.Devices {
		if len(d.ExportedRoutes) > 0 {
			t.Fatal("failed export recorded successful")
		}
	}
}
func TestDisableUserRevokesBothProtocols(t *testing.T) {
	s, app, _ := wgService(t)
	ctx := context.Background()
	if _, err := s.DownloadForUser(ctx, "local:alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard); err != nil {
		t.Fatal(err)
	}
	disabled := false
	if err := app.UpdateAccount(ctx, "local:admin", "local:alice", &disabled, nil); err != nil {
		t.Fatal(err)
	}
	state, _ := app.State(ctx)
	for _, d := range state.Devices {
		if d.Enabled {
			t.Fatal("disabled user still enabled")
		}
	}
	snapshot, _ := app.Latest(ctx)
	if len(snapshot.Devices) > 0 || len(snapshot.WireGuard.Peers) > 0 {
		t.Fatal("disabled identity still published")
	}
}

type wgDirectorySource struct{ disabled bool }

func (s wgDirectorySource) Fetch(context.Context) (directory.Snapshot, error) {
	return directory.Snapshot{Source: "ldap", Users: []directory.User{{ID: "alice", Username: "alice", DisplayName: "Directory Alice", Disabled: s.disabled}}}, nil
}
func TestWireGuardDirectoryIsolation(t *testing.T) {
	ctx := context.Background()
	s, app, _ := wgService(t)
	if err := directory.Sync(ctx, app, wgDirectorySource{}, "local:admin"); err != nil {
		t.Fatal(err)
	}
	state, _ := app.State(ctx)
	var external string
	for _, u := range state.Users {
		if u.Source == "ldap" {
			external = u.ID
		}
	}
	if _, err := s.DownloadForProtocol(ctx, external, domain.ProtocolWireGuard); err == nil {
		t.Fatal("same name inherited local grants")
	}
	if err := app.SetUserResources(ctx, "local:admin", external, []string{"home"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DownloadForProtocol(ctx, external, domain.ProtocolWireGuard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DownloadForUser(ctx, external); err != nil {
		t.Fatal(err)
	}
	local, err := s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard)
	if err != nil {
		t.Fatal(err)
	}
	if err = directory.Sync(ctx, app, wgDirectorySource{disabled: true}, "local:admin"); err != nil {
		t.Fatal(err)
	}
	state, _ = app.State(ctx)
	for _, d := range state.Devices {
		if d.UserID == external && (d.Enabled || d.Pending) {
			t.Fatal("directory disabled binding retained")
		}
		if d.ID == local.DeviceID && !d.Enabled {
			t.Fatal("directory disabled local identity")
		}
	}
}
func TestWireGuardSiteLifecycle(t *testing.T) {
	s, app, _ := wgService(t)
	ctx := context.Background()
	if err := app.Update(ctx, "test", "wg-only", func(st *domain.State) error { st.Instance = nil; st.Resources = nil; st.Grants = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	site, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "Home", Enabled: true, Protocol: domain.ProtocolWireGuard, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := s.DownloadForSite(ctx, "local:admin", site.ID)
	if err != nil || profile.Protocol != domain.ProtocolWireGuard {
		t.Fatal("WG-only site export", err)
	}
	site.Enabled = false
	if _, err = app.SaveSite(ctx, "local:admin", site); err != nil {
		t.Fatal(err)
	}
	site.Protocol = domain.ProtocolOpenVPN
	if _, err = app.SaveSite(ctx, "local:admin", site); err == nil {
		t.Fatal("protocol switched before revocation")
	}
	if err = s.Revoke(ctx, profile.DeviceID, "local:admin"); err != nil {
		t.Fatal(err)
	}
}

func TestNodeRotationKeepsAddress(t *testing.T) {
	ctx := context.Background()
	s, app, wg := wgService(t)
	node, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "compute", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DownloadForProtocol(ctx, "local:alice", domain.ProtocolWireGuard); err != nil {
		t.Fatal(err)
	}
	if wg.last.Address == node.TunnelAddress {
		t.Fatal("user occupied node address")
	}
	first, err := s.DownloadForSite(ctx, "local:admin", node.ID)
	if err != nil {
		t.Fatal(err)
	}
	ip := wg.last.Address
	if err = s.Revoke(ctx, first.DeviceID, "local:admin"); err != nil {
		t.Fatal(err)
	}
	second, err := s.DownloadForSite(ctx, "local:admin", node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.DeviceID == second.DeviceID || wg.last.Address != ip || ip != node.TunnelAddress {
		t.Fatal("rotation changed address or reused identity")
	}
}

func TestDeletedNodeAddressRelease(t *testing.T) {
	ctx := context.Background()
	s, app, _ := wgService(t)
	n, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "compute", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := s.DownloadForSite(ctx, "local:admin", n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = app.DeleteSite(ctx, "local:admin", n.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.ReleaseDeletedSiteAddress(ctx, "local:admin", n.ID); err == nil {
		t.Fatal("released live key")
	}
	if err = s.Revoke(ctx, profile.DeviceID, "local:admin"); err != nil {
		t.Fatal(err)
	}
	s.Publish = func(context.Context) error { return errors.New("confirmation lost") }
	if err = s.ReleaseDeletedSiteAddress(ctx, "local:admin", n.ID); err == nil {
		t.Fatal("released without confirmation")
	}
	st, _ := app.State(ctx)
	if st.Sites[n.ID].TunnelAddress != n.TunnelAddress {
		t.Fatal("reservation lost")
	}
	s.Publish = func(context.Context) error { return nil }
	if err = s.ReleaseDeletedSiteAddress(ctx, "local:admin", n.ID); err != nil {
		t.Fatal(err)
	}
	st, _ = app.State(ctx)
	if st.Sites[n.ID].TunnelAddress.IsValid() {
		t.Fatal("reservation not released")
	}
}

func TestConcurrentNodeDownloads(t *testing.T) {
	ctx := context.Background()
	first, app, wg := wgService(t)
	node, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "compute", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Independent service locks model two controllers; their repository and key runtime are shared.
	second := &Service{DB: app, WireGuard: &wgStub{keys: wg.keys}, Publish: first.Publish}
	var workers sync.WaitGroup
	results := make(chan Delivery, 2)
	for _, service := range []*Service{first, second} {
		workers.Go(func() {
			for attempt := 0; attempt < 8; attempt++ {
				delivery, err := service.DownloadForSite(ctx, "local:admin", node.ID)
				if err == nil {
					results <- delivery
					return
				}
			}
			t.Error("concurrent download never settled")
		})
	}
	workers.Wait()
	close(results)
	ids := map[string]bool{}
	for d := range results {
		ids[d.DeviceID] = true
	}
	st, err := app.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, d := range st.Devices {
		if d.SiteID == node.ID && !d.Revoked {
			active++
			if d.TunnelIP != node.TunnelAddress || d.Pending || !d.Enabled {
				t.Fatal("invalid active node binding", d.ID)
			}
		}
	}
	if len(ids) != 1 || active != 1 {
		t.Fatal("duplicate node identities", len(ids), active)
	}
}
