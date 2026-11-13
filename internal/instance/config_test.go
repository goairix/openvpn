package instance

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(path, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	controller := Controller{Dir: dir, Restart: func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("restart failed")
		}
		return nil
	}}
	config := Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
	if err := controller.PublishConfig(context.Background(), config); err == nil {
		t.Fatal("reported success")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "previous" || calls != 2 {
		t.Fatalf("rollback: %q, %v, calls=%d", data, err, calls)
	}
}

func TestConfigNetworkValidation(t *testing.T) {
	config := Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		Routes: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}}
	if _, err := Render(t.TempDir(), config); err == nil {
		t.Fatal("accepted overlapping route")
	}
	config.Routes = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	rendered, err := Render(t.TempDir(), config)
	if err != nil || !strings.Contains(rendered, "ccd-exclusive") || !strings.Contains(rendered, "crl-verify") {
		t.Fatalf("render: %v, %s", err, rendered)
	}
}
