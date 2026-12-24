package coordinator

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

func TestDiagnosticsCollectNonSecretSummary(t *testing.T) {
	dir := t.TempDir()
	pub := record{
		Phase: "complete",
		Snapshot: domain.Snapshot{
			Version: 7,
			NAT:     true,
			Devices: []domain.DevicePolicy{
				{TunnelIP: netip.MustParseAddr("10.9.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}},
				{TunnelIP: netip.MustParseAddr("10.9.0.3")}, // empty destinations should not count
			},
		},
	}
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "publication.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}

	expiry := time.Now().UTC().Add(400 * 24 * time.Hour)
	source := diagnosticsSource{
		dir: dir,
		readPolicy: func(context.Context) (dataplane.PolicyStatus, error) {
			return dataplane.PolicyStatus{Version: 7, Isolated: []netip.Addr{netip.MustParseAddr("10.9.0.9")}}, nil
		},
		readReady:     func(context.Context) bool { return true },
		readCertAfter: func() (time.Time, error) { return expiry, nil },
	}
	diag := source.collect(context.Background())
	if diag.Firewall.Version != 7 || !diag.Firewall.NAT || diag.Firewall.AuthorizedDevices != 1 || diag.Firewall.IsolatedCount != 1 {
		t.Fatalf("unexpected firewall diagnostics: %+v", diag.Firewall)
	}
	if diag.OpenVPN.ServerCertDays < 398 || diag.OpenVPN.ServerCertDays > 401 {
		t.Fatalf("unexpected server cert days: %d", diag.OpenVPN.ServerCertDays)
	}
	encoded, err := json.Marshal(diag)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "PRIVATE KEY") {
		t.Fatal("diagnostics must never expose key material")
	}
}
