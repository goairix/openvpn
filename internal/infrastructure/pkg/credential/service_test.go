package credential

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type vpnStub struct{ issued, revoked int }

func (v *vpnStub) IssueDevice(_ context.Context, config gateway.DeviceConfig) (string, error) {
	if !config.AccountProfile {
		panic("expected an account profile")
	}
	v.issued++
	return "profile", nil
}
func (v *vpnStub) RevokeDevice(context.Context, string) error { v.revoked++; return nil }

func TestDownloadRequiresEffectiveResourceGrant(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	user, err := app.CreateLocalUser(ctx, "alice", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	vpn := new(vpnStub)
	service := Service{DB: app, VPN: vpn, Publish: func(context.Context) error { return nil }}
	if _, err := service.DownloadForUser(ctx, user.ID); err == nil {
		t.Fatal("download without a grant")
	}
	if err := app.Update(ctx, "tester", "grant", func(state *domain.State) error {
		state.Instance = &domain.Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/29")}
		state.Resources = map[string]domain.ResourceAddresses{"office": {netip.MustParsePrefix("10.30.0.0/24")}}
		state.DepartmentParents = map[string]string{"root": "", "child": "root"}
		state.Memberships = map[string]domain.Membership{user.ID: {Departments: []string{"child"}}}
		state.Grants = []domain.Grant{{Kind: domain.DepartmentSubject, SubjectID: "root", ResourceID: "office"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	first, err := service.DownloadForUser(ctx, user.ID)
	if err != nil || first.Profile != "profile" {
		t.Fatalf("%+v %v", first, err)
	}
	second, err := service.DownloadForUser(ctx, user.ID)
	if err != nil || first.DeviceID != second.DeviceID {
		t.Fatalf("download changed identity: %+v %v", second, err)
	}
	state, err := db.State(ctx)
	if err != nil || len(state.Devices) != 1 {
		t.Fatalf("download allocated another credential: %+v %v", state.Devices, err)
	}
	if err := app.Update(ctx, "tester", "revoke", func(state *domain.State) error { state.Grants = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := service.DownloadForUser(ctx, user.ID); err == nil {
		t.Fatal("download after grant was revoked")
	}
	snapshot, err := db.Latest(ctx)
	if err != nil || len(snapshot.Devices) != 1 || len(snapshot.Devices[0].Destinations) != 0 {
		t.Fatalf("revocation did not clear access: %+v %v", snapshot, err)
	}
}
