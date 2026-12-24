//go:build !linux

package qos

import (
	"context"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// Apply is a no-op on non-Linux hosts; Linux gateways enforce downlink QoS via tc_linux.go.
func Apply(_ context.Context, _ map[domain.VPNProtocol]string, _ []DeviceRate) error {
	return nil
}
