package gateway

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestApplyPolicyLinux(t *testing.T) {
	if os.Getenv("OPENVPN_INTEGRATION") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	firewall, err := NewFirewall("tun-test")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists, err := readPolicy(ctx); exists || err != nil {
		t.Fatalf("expected clean network namespace: exists=%t, error=%v", exists, err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", managedTable).Run() })
	first := Snapshot{Version: 1, Devices: []DevicePolicy{
		{TunnelIP: netip.MustParseAddr("10.8.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}},
	}}
	for _, snapshot := range []Snapshot{{}, first, first, {Version: 2}} {
		status, err := firewall.ApplyPolicy(ctx, snapshot)
		if err != nil || status.Version != snapshot.Version {
			t.Fatalf("apply version %d: status=%+v error=%v", snapshot.Version, status, err)
		}
	}
	for _, snapshot := range []Snapshot{first, {Version: 2, Devices: first.Devices}} {
		if _, err := firewall.ApplyPolicy(ctx, snapshot); err == nil {
			t.Fatalf("accepted stale or conflicting version %d", snapshot.Version)
		}
	}
	status, err := firewall.ReadPolicy(ctx)
	if err != nil || status.Version != 2 {
		t.Fatalf("active status=%+v error=%v", status, err)
	}
}
