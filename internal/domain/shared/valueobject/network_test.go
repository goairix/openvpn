package valueobject

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"
)

func TestResourceAddressesUnmarshalLegacyAndSlice(t *testing.T) {
	var single ResourceAddresses
	if err := json.Unmarshal([]byte(`"10.0.0.1/32"`), &single); err != nil {
		t.Fatalf("unmarshal legacy single prefix: %v", err)
	}
	if len(single) != 1 || single[0] != netip.MustParsePrefix("10.0.0.1/32") {
		t.Fatalf("unexpected legacy addresses: %v", single)
	}

	var multi ResourceAddresses
	if err := json.Unmarshal([]byte(`["10.0.0.0/24","10.0.1.5/32"]`), &multi); err != nil {
		t.Fatalf("unmarshal slice prefixes: %v", err)
	}
	if len(multi) != 2 || multi[0] != netip.MustParsePrefix("10.0.0.0/24") || multi[1] != netip.MustParsePrefix("10.0.1.5/32") {
		t.Fatalf("unexpected multi addresses: %v", multi)
	}
}

func TestPortRuleValidateAndString(t *testing.T) {
	valid := []struct {
		rule PortRule
		want string
	}{
		{PortRule{Protocol: "tcp", From: 5432, To: 5432}, "tcp:5432"},
		{PortRule{Protocol: "udp", From: 53, To: 53}, "udp:53"},
		{PortRule{Protocol: "tcp", From: 8000, To: 8080}, "tcp:8000-8080"},
	}
	for _, tc := range valid {
		if err := tc.rule.Validate(); err != nil {
			t.Fatalf("expected valid rule %+v, got %v", tc.rule, err)
		}
		if got := tc.rule.String(); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}

	invalid := []PortRule{
		{Protocol: "icmp", From: 80, To: 80},
		{Protocol: "tcp", From: 0, To: 80},
		{Protocol: "tcp", From: 8080, To: 8000},
	}
	for _, rule := range invalid {
		if err := rule.Validate(); err == nil {
			t.Fatalf("expected invalid rule %+v to fail validation", rule)
		}
	}
}

func TestValidDeploymentIDAndWireGuardKey(t *testing.T) {
	if !ValidDeploymentID("wg-0123456789ab") {
		t.Fatal("expected valid deployment id")
	}
	if ValidDeploymentID("wg-INVALID") || ValidDeploymentID("node-1") {
		t.Fatal("expected invalid deployment ids to be rejected")
	}

	var zero [32]byte
	if ValidWireGuardKey(base64.StdEncoding.EncodeToString(zero[:])) {
		t.Fatal("expected all-zero WireGuard key to be rejected")
	}
	var good [32]byte
	good[0] = 7
	goodKey := base64.StdEncoding.EncodeToString(good[:])
	if !ValidWireGuardKey(goodKey) {
		t.Fatalf("expected valid WireGuard key %q to pass", goodKey)
	}
	if ValidWireGuardKey("not-base64") {
		t.Fatal("expected malformed key to be rejected")
	}
}
