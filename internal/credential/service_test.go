package credential

import (
	"context"
	"net/netip"
	"openvpn-management/internal/application"
	"openvpn-management/internal/domain"
	"path/filepath"
	"testing"
	"time"

	"openvpn-management/internal/gateway"
	"openvpn-management/internal/store"
)

type vpnStub struct{ issued, revoked int }

func (v *vpnStub) IssueDevice(context.Context, gateway.DeviceConfig) (string, error) {
	v.issued++
	return "profile", nil
}
func (v *vpnStub) RevokeDevice(context.Context, string) error { v.revoked++; return nil }

func TestServiceIssuesOnlyToEligibleLocalUser(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := application.New(db).CreateLocalUser(ctx, "alice", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	vpn := new(vpnStub)
	service := Service{DB: application.New(db), VPN: vpn, Network: netip.MustParsePrefix("10.8.0.0/29"), Publish: func(context.Context) error { return nil }}
	if _, err := service.Issue(ctx, user.ID, "Laptop", "tester"); err == nil {
		t.Fatal("issued to ineligible user")
	}
	if err := application.New(db).Update(ctx, "tester", "eligible", func(state *domain.State) error { state.Users[0].Eligible = true; return nil }); err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Issue(ctx, user.ID, "Laptop", "tester")
	if err != nil || delivery.Profile != "profile" || delivery.DeviceID == "" || vpn.issued != 1 {
		t.Fatalf("%+v, %v", delivery, err)
	}
	if _, err := service.Download(ctx, delivery.DeviceID); err != nil {
		t.Fatal(err)
	}
	if err := application.New(db).Update(ctx, "tester", "device.expire", func(state *domain.State) error {
		state.Devices[0].DeliveryUntil = time.Now().Add(-time.Second)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Download(ctx, delivery.DeviceID); err == nil {
		t.Fatal("expired delivery accepted")
	}
	if err := service.Revoke(ctx, delivery.DeviceID, "tester"); err != nil || vpn.revoked != 1 {
		t.Fatalf("revoke: %v", err)
	}
	state, err := db.State(ctx)
	if err != nil || state.Devices[0].Enabled || !state.Devices[0].Revoked {
		t.Fatalf("%+v, %v", state.Devices, err)
	}
}
