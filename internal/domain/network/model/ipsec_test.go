package model

import (
	"net/netip"
	"testing"
)

func TestIPsecConfigValidateRejectsSwanctlInjection(t *testing.T) {
	base := IPsecConfig{
		Enabled:       true,
		PublicHost:    "vpn.example.com",
		TunnelNetwork: netip.MustParsePrefix("10.99.0.0/24"),
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid IPsecConfig, got %v", err)
	}

	for _, badID := range []string{
		"vpn.example.com\n}\nconnections { evil {} }",
		"vpn.example.com { bad }",
		"vpn example.com",
		`vpn"example.com`,
		"vpn;example.com",
	} {
		cfg := base
		cfg.ServerID = badID
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected invalid ServerID %q to be rejected", badID)
		}
	}

	badDom := base
	badDom.DNSDomains = []string{"corp.internal;evil"}
	if err := badDom.Validate(); err == nil {
		t.Fatal("expected invalid DNSDomains entry to be rejected")
	}

	good := base
	good.ServerID = "vpn-gw@example.com"
	good.DNSDomains = []string{"corp.internal"}
	if err := good.Validate(); err != nil {
		t.Fatalf("expected valid ServerID/DNSDomains to pass, got %v", err)
	}
}
