package firewall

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
	firewall, err := NewFirewall(Interfaces{OpenVPN: "tun-test"})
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
	for _, snapshot := range []Snapshot{{}, first, first} {
		status, err := firewall.ApplyPolicy(ctx, snapshot)
		if err != nil || status.Version != snapshot.Version {
			t.Fatalf("apply version %d: status=%+v error=%v", snapshot.Version, status, err)
		}
	}
	if err := firewall.BlockOnStart(ctx); err != nil {
		t.Fatal(err)
	}
	blocked, err := firewall.ReadPolicy(ctx)
	if err != nil || !blocked.Blocked || blocked.Version != first.Version {
		t.Fatalf("startup block: %+v, %v", blocked, err)
	}
	if _, err := firewall.ApplyPolicy(ctx, Snapshot{}); err == nil {
		t.Fatal("startup block allowed an older version")
	}
	resumed, err := firewall.ApplyPolicy(ctx, first)
	if err != nil || resumed.Blocked || resumed.Version != first.Version {
		t.Fatalf("startup restore: %+v, %v", resumed, err)
	}
	ip := first.Devices[0].TunnelIP
	isolated, err := firewall.Isolate(ctx, 1, []netip.Addr{ip})
	if err != nil || len(isolated.Isolated) != 1 || isolated.Isolated[0] != ip {
		t.Fatalf("isolate: %+v, %v", isolated, err)
	}
	status, err := firewall.ApplyPolicy(ctx, Snapshot{Version: 2})
	if err != nil || status.Version != 2 || len(status.Isolated) != 0 {
		t.Fatalf("apply replacement: %+v, %v", status, err)
	}
	for _, snapshot := range []Snapshot{first, {Version: 2, Devices: first.Devices}} {
		if _, err := firewall.ApplyPolicy(ctx, snapshot); err == nil {
			t.Fatalf("accepted stale or conflicting version %d", snapshot.Version)
		}
	}
	status, err = firewall.ReadPolicy(ctx)
	if err != nil || status.Version != 2 {
		t.Fatalf("active status=%+v error=%v", status, err)
	}
}

func TestSitePublicationBarrierCallbacks(t *testing.T) {
	if os.Getenv("OPENVPN_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux nftables")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	firewall, err := NewFirewall(Interfaces{OpenVPN: "tun-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("nft", "delete", "table", "inet", managedTable).Run()
		_ = exec.Command("nft", "delete", "table", "inet", configBarrierTable).Run()
	})
	firewall.PrepareRuntime = func(ctx context.Context, _ Snapshot) (bool, error) { return true, firewall.ConfigBarrier(ctx, true) }
	firewall.CompleteRuntime = func(ctx context.Context) error { return firewall.ConfigBarrier(ctx, false) }
	status, err := firewall.ApplyPolicy(ctx, Snapshot{Version: 1})
	if err != nil || status.ConfigPaused {
		t.Fatal(status, err)
	}
}
