package model

import "testing"

func TestSNIMuxConfigNormalizeAndValidate(t *testing.T) {
	cfg := SNIMuxConfig{Enabled: true}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("default valid config failed: %v", err)
	}
	if cfg.DeployMode != SNIDeployUnified || cfg.HandshakeTimeoutSec != DefaultSNIHandshakeTimeoutSec || cfg.MaxHelloBytes != DefaultSNIMaxHelloBytes {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	bad := SNIMuxConfig{DeployMode: "unknown"}
	if err := bad.NormalizeAndValidate(); err == nil {
		t.Fatal("expected invalid deploy mode error")
	}
	badTimeout := SNIMuxConfig{HandshakeTimeoutSec: 99}
	if err := badTimeout.NormalizeAndValidate(); err == nil {
		t.Fatal("expected excessive handshake timeout error")
	}
	badLocal := SNIMuxConfig{LocalWSTunnelAddr: "192.168.1.5:8443"}
	if err := badLocal.NormalizeAndValidate(); err == nil {
		t.Fatal("expected non-loopback LocalWSTunnelAddr rejection")
	}
}

func TestTLSPassthroughRouteValidation(t *testing.T) {
	valid := TLSPassthroughRoute{
		Name:           "MQTT TLS",
		SNIHost:        "MQTT.IOT.Example.com.",
		TargetKind:     SNITargetDirect,
		TargetAddr:     "10.20.0.10:8883",
		AllowedCIDRs:   []string{"203.0.113.5", "198.51.100.0/24"},
		MaxConnections: 200,
		Enabled:        true,
	}
	if err := valid.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid route rejected: %v", err)
	}
	if valid.SNIHost != "mqtt.iot.example.com" {
		t.Fatalf("SNIHost not normalized: %q", valid.SNIHost)
	}
	if len(valid.AllowedCIDRs) != 2 || valid.AllowedCIDRs[0] != "203.0.113.5/32" {
		t.Fatalf("AllowedCIDRs not normalized: %v", valid.AllowedCIDRs)
	}

	cases := []struct {
		name  string
		route TLSPassthroughRoute
	}{
		{
			name:  "wildcard sni",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "*.example.com", TargetKind: SNITargetDirect, TargetAddr: "10.0.0.1:443"},
		},
		{
			name:  "ip sni",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "1.2.3.4", TargetKind: SNITargetDirect, TargetAddr: "10.0.0.1:443"},
		},
		{
			name:  "direct loopback ssrf",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "a.example.com", TargetKind: SNITargetDirect, TargetAddr: "127.0.0.1:8080"},
		},
		{
			name:  "direct metadata ssrf",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "a.example.com", TargetKind: SNITargetDirect, TargetAddr: "169.254.169.254:80"},
		},
		{
			name:  "connector metadata ssrf",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "a.example.com", TargetKind: SNITargetConnector, ConnectorID: "conn-1", TargetAddr: "169.254.169.254:80"},
		},
		{
			name:  "connector missing id",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "a.example.com", TargetKind: SNITargetConnector, TargetAddr: "10.0.0.1:8443"},
		},
		{
			name:  "invalid cidr",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "a.example.com", TargetKind: SNITargetDirect, TargetAddr: "10.0.0.1:443", AllowedCIDRs: []string{"not-a-cidr"}},
		},
		{
			name:  "unknown target kind",
			route: TLSPassthroughRoute{Name: "a", SNIHost: "a.example.com", TargetKind: "bogus", TargetAddr: "10.0.0.1:443"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.route
			if err := r.NormalizeAndValidate(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
