package service

import (
	"errors"
	"net/netip"
	"testing"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	"github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestTopologyValidatorOverlappingPrefixesAndPublicHostGuard(t *testing.T) {
	v := NewTopologyValidator()
	wg := &model.WireGuardConfig{
		Enabled:       true,
		Port:          51820,
		PublicHost:    "203.0.113.10",
		TunnelNetwork: netip.MustParsePrefix("10.200.0.0/24"),
		MTU:           1420,
	}

	// 1. Two LAN sites with overlapping prefixes rejected.
	err := v.Validate(model.TopologySnapshot{
		WireGuard: wg,
		Sites: map[string]model.Site{
			"s1": {ID: "s1", Name: "S1", Protocol: valueobject.ProtocolWireGuard, AccessMode: model.SiteAccessLAN, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}, Enabled: true},
			"s2": {ID: "s2", Name: "S2", Protocol: valueobject.ProtocolWireGuard, AccessMode: model.SiteAccessLAN, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.10.1.0/24")}, Enabled: true},
		},
	})
	if !errors.Is(err, neterr.ErrTopologyConflict) {
		t.Fatalf("expected ErrTopologyConflict for overlapping site prefixes, got %v", err)
	}

	// 2. Mapped access prefix containing public VPN endpoint rejected.
	err = v.Validate(model.TopologySnapshot{
		WireGuard: wg,
		Sites: map[string]model.Site{
			"s1": {
				ID:          "s1",
				Name:        "Mapped",
				Protocol:    valueobject.ProtocolWireGuard,
				AccessMode:  model.SiteAccessLAN,
				Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("203.0.113.0/24")}},
				MappingPort: 52010,
				Enabled:     true,
			},
		},
	})
	if !errors.Is(err, neterr.ErrTopologyConflict) {
		t.Fatalf("expected ErrTopologyConflict for mapped prefix containing public host, got %v", err)
	}
}

func TestTopologyValidatorMappingPortReservationAndRange(t *testing.T) {
	v := NewTopologyValidator()
	wg := &model.WireGuardConfig{
		Enabled:       true,
		Port:          51820,
		PublicHost:    "vpn.example.com",
		TunnelNetwork: netip.MustParsePrefix("10.200.0.0/24"),
		MTU:           1420,
	}

	// Out of default range 52000-52199.
	err := v.Validate(model.TopologySnapshot{
		WireGuard: wg,
		Sites: map[string]model.Site{
			"s1": {
				ID:          "s1",
				Name:        "S1",
				Protocol:    valueobject.ProtocolWireGuard,
				AccessMode:  model.SiteAccessLAN,
				Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("10.240.1.0/24")}},
				MappingPort: 51999,
			},
		},
	})
	if !errors.Is(err, neterr.ErrInvalidMappingPort) {
		t.Fatalf("expected ErrInvalidMappingPort for out-of-range port, got %v", err)
	}

	// Deleted node with unreleased MappingPort still reserves the port against new nodes.
	err = v.Validate(model.TopologySnapshot{
		WireGuard: wg,
		Sites: map[string]model.Site{
			"old": {
				ID:          "old",
				Name:        "Old",
				Protocol:    valueobject.ProtocolWireGuard,
				AccessMode:  model.SiteAccessLAN,
				Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("10.240.1.0/24")}},
				MappingPort: 52005,
				Deleted:     true,
			},
			"new": {
				ID:          "new",
				Name:        "New",
				Protocol:    valueobject.ProtocolWireGuard,
				AccessMode:  model.SiteAccessLAN,
				Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")},
				Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.2.0/24"), Access: netip.MustParsePrefix("10.240.2.0/24")}},
				MappingPort: 52005,
			},
		},
	})
	if !errors.Is(err, neterr.ErrMappingPortInUse) {
		t.Fatalf("expected ErrMappingPortInUse when deleted node holds port, got %v", err)
	}
}

func TestWireGuardSplitDNSValidation(t *testing.T) {
	cfg := model.WireGuardConfig{
		Enabled:         true,
		Port:            51820,
		PublicHost:      "vpn.example.com",
		TunnelNetwork:   netip.MustParsePrefix("10.200.0.0/24"),
		MTU:             1420,
		SplitDNS:        []netip.Addr{netip.MustParseAddr("10.10.0.53")},
		SplitDNSDomains: nil,
	}
	if err := cfg.Validate(); !errors.Is(err, neterr.ErrInvalidWireGuardConfig) {
		t.Fatalf("expected Split DNS pairing error, got %v", err)
	}
	cfg.SplitDNSDomains = []string{"corp.internal"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid Split DNS config, got %v", err)
	}
}
