package service

import (
	"errors"
	"net/netip"
	"testing"

	crederr "github.com/goairix/openvpn/internal/domain/credential/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestAllocatorNormalizeNameAndCap(t *testing.T) {
	a := NewDeviceAllocator()

	name, err := a.NormalizeDeviceName("  MacBook Pro  ")
	if err != nil || name != "MacBook Pro" {
		t.Fatalf("unexpected normalized name: %q err=%v", name, err)
	}
	if _, err := a.NormalizeDeviceName("bad\nname"); !errors.Is(err, crederr.ErrInvalidDeviceName) {
		t.Fatalf("expected ErrInvalidDeviceName for newline, got %v", err)
	}
	if err := a.CheckDeviceCap(3, 3, valueobject.ProtocolOpenVPN); !errors.Is(err, crederr.ErrDeviceLimitReached) {
		t.Fatalf("expected ErrDeviceLimitReached, got %v", err)
	}
	if err := a.CheckDeviceCap(2, 3, valueobject.ProtocolWireGuard); err != nil {
		t.Fatalf("expected under cap allowed, got %v", err)
	}
}

func TestAllocatorTunnelIPSkipsNetworkGatewayBroadcastAndUsed(t *testing.T) {
	a := NewDeviceAllocator()
	pool := netip.MustParsePrefix("10.8.0.0/29") // .0 net, .1 gw, .2..6 hosts, .7 bcast
	used := []netip.Addr{netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("10.8.0.3")}
	ip, err := a.AllocateTunnelIP(pool, used)
	if err != nil || ip != netip.MustParseAddr("10.8.0.4") {
		t.Fatalf("expected 10.8.0.4, got %s err=%v", ip, err)
	}
}
