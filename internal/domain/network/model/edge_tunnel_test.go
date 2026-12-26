package model

import "testing"

func TestTunnelServiceValidation(t *testing.T) {
	strictPolicy := EdgeTunnelPolicy{AllowPublicTunnels: false, PortRangeStart: 30000, PortRangeEnd: 39999}
	openPolicy := EdgeTunnelPolicy{AllowPublicTunnels: true, PortRangeStart: 30000, PortRangeEnd: 39999}

	zt := TunnelService{
		Name:        "PG ReadOnly",
		ConnectorID: "conn-aws",
		Protocol:    TunnelProtoTCP,
		LocalTarget: "10.80.12.5:5432",
		AccessMode:  TunnelAccessZeroTrust,
		ResourceID:  "res-pg",
		Enabled:     true,
	}
	if err := zt.NormalizeAndValidate(strictPolicy); err != nil {
		t.Fatalf("valid zero_trust tunnel rejected: %v", err)
	}

	pub := TunnelService{
		Name:               "Demo Hook",
		ConnectorID:        "conn-aws",
		Protocol:           TunnelProtoHTTPS,
		LocalTarget:        "10.80.2.88:8080",
		AccessMode:         TunnelAccessPublic,
		PublicHost:         "hook.vpn.example.com",
		AllowedSourceCIDRs: []string{"198.51.100.1"},
		RateLimitRPS:       20,
		Enabled:            true,
	}
	if err := pub.NormalizeAndValidate(strictPolicy); err == nil {
		t.Fatal("expected public tunnel creation to fail when AllowPublicTunnels=false")
	}
	if err := pub.NormalizeAndValidate(openPolicy); err != nil {
		t.Fatalf("valid public tunnel rejected when allowed: %v", err)
	}
	if pub.RateLimitBurst != 40 || pub.AllowedSourceCIDRs[0] != "198.51.100.1/32" {
		t.Fatalf("unexpected normalization: burst=%d cidrs=%v", pub.RateLimitBurst, pub.AllowedSourceCIDRs)
	}

	// Missing resource on zero_trust
	badZT := zt
	badZT.ResourceID = ""
	if err := badZT.NormalizeAndValidate(openPolicy); err == nil {
		t.Fatal("expected zero_trust without ResourceID to fail")
	}

	// Out-of-range listen port
	badPort := zt
	badPort.ListenPort = 80
	if err := badPort.NormalizeAndValidate(openPolicy); err == nil {
		t.Fatal("expected out-of-range listen port to fail")
	}

	// Cloud metadata target blocked
	badMeta := zt
	badMeta.LocalTarget = "169.254.169.254:80"
	if err := badMeta.NormalizeAndValidate(openPolicy); err == nil {
		t.Fatal("expected cloud metadata LocalTarget to fail")
	}
}
