package runtimevpn

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"openvpn-management/internal/gateway"
)

func TestDeviceBindingIsUnique(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "device-a"), []byte("ifconfig-push 10.8.0.2 255.255.255.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct {
		id, address string
		allowed     bool
	}{
		{"device-a", "10.8.0.2", true},
		{"device-a", "10.8.0.3", false},
		{"device-b", "10.8.0.2", false},
		{"device-b", "10.8.0.3", true},
	} {
		err := validateBinding(dir, gateway.DeviceConfig{ID: input.id, TunnelIP: netip.MustParseAddr(input.address)})
		if (err == nil) != input.allowed {
			t.Fatalf("%+v: %v", input, err)
		}
	}
}
