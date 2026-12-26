package mesh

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

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestMeshRuntimeKeypairAndApplySnapshot(t *testing.T) {
	dir := t.TempDir()
	rt, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	pub1 := rt.PublicKey()
	if pub1 == "" {
		t.Fatal("expected non-empty mesh public key")
	}
	info, err := os.Stat(filepath.Join(dir, "mesh", "mesh.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected mesh.key mode 0600, got perm=%v err=%v", info.Mode().Perm(), err)
	}
	// Re-opening preserves the exact same identity.
	rt2, err := Open(dir)
	if err != nil || rt2.PublicKey() != pub1 {
		t.Fatalf("re-open changed key: got %q want %q err=%v", rt2.PublicKey(), pub1, err)
	}

	// HTTP endpoint returns public key without leaking private key.
	mux := http.NewServeMux()
	rt.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mesh/public-key", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mesh/public-key = %d", rec.Code)
	}
	var payload map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &payload)
	if payload["PublicKey"] != pub1 || payload["Interface"] != InterfaceName {
		t.Fatalf("unexpected /mesh/public-key body: %+v", payload)
	}

	// Verify ApplySnapshot invokes structured ip/wg commands cleanly.
	var calls []string
	rt.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	err = rt.ApplySnapshot(context.Background(), domain.Snapshot{
		Version: 1,
		MeshBackbone: &domain.MeshBackbonePolicy{
			Enabled:    true,
			ListenPort: 51821,
			MTU:        1420,
			CIDRV4:     netip.MustParsePrefix("100.127.0.0/16"),
			LocalIP:    netip.MustParseAddr("100.127.0.1"),
			Peers: []domain.MeshPeerPolicy{
				{
					GatewayID:  "hk-edge-01",
					PublicKey:  "peerPubKeyBase64==",
					Endpoint:   "43.132.45.18:51821",
					MeshIP:     netip.MustParseAddr("100.127.0.2"),
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.127.0.2/32"), netip.MustParsePrefix("10.30.0.0/16")},
				},
			},
			CrossGatewayRoutes: []domain.CrossGatewayRoutePolicy{
				{Destination: netip.MustParsePrefix("10.30.0.0/16"), ViaMeshIP: netip.MustParseAddr("100.127.0.2")},
			},
		},
	})
	if err != nil {
		t.Fatalf("ApplySnapshot: %v", err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "wg syncconf wg-mesh") || !strings.Contains(joined, "ip route replace 10.30.0.0/16 via 100.127.0.2 dev wg-mesh") {
		t.Fatalf("missing expected wg/ip commands:\n%s", joined)
	}
}
