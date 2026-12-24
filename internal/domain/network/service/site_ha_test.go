package service

import (
	"net/netip"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestSiteHAElectorFailoverStickyAndCooldownFailback(t *testing.T) {
	elector := NewSiteHAElector()
	cfg := model.SiteHAConfig{FailoverSeconds: 30, AutoFailback: false, FailbackCooldownSeconds: 300}
	sites := map[string]model.Site{
		"site-primary": {ID: "site-primary", Name: "Primary", HAGroupID: "dc-bj", HAPriority: 10, Enabled: true, Protocol: valueobject.ProtocolWireGuard, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")}},
		"site-standby": {ID: "site-standby", Name: "Standby", HAGroupID: "dc-bj", HAPriority: 20, Enabled: true, Protocol: valueobject.ProtocolWireGuard, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")}},
	}
	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// 1. Both healthy -> primary (priority 10) elected.
	active, evs := elector.Evaluate(cfg, sites, map[string]bool{"site-primary": true, "site-standby": true}, t0)
	if active["dc-bj"] != "site-primary" || len(evs) != 0 {
		t.Fatalf("expected site-primary elected, got %v evs=%v", active, evs)
	}

	// 2. Primary drops for 15s (< 30s threshold) -> stay on primary (hysteresis).
	active, evs = elector.Evaluate(cfg, sites, map[string]bool{"site-primary": false, "site-standby": true}, t0.Add(10*time.Second))
	if active["dc-bj"] != "site-primary" || len(evs) != 0 {
		t.Fatalf("must not failover immediately before threshold")
	}
	active, evs = elector.Evaluate(cfg, sites, map[string]bool{"site-primary": false, "site-standby": true}, t0.Add(25*time.Second))
	if active["dc-bj"] != "site-primary" || len(evs) != 0 {
		t.Fatalf("must not failover at 15s unhealthy")
	}

	// 3. Primary remains down at 40s (>= 30s) -> failover to standby!
	active, evs = elector.Evaluate(cfg, sites, map[string]bool{"site-primary": false, "site-standby": true}, t0.Add(40*time.Second))
	if active["dc-bj"] != "site-standby" || len(evs) != 1 || evs[0].ToSiteID != "site-standby" {
		t.Fatalf("expected failover to site-standby, got %v evs=%+v", active, evs)
	}

	// 4. Primary recovers while AutoFailback=false -> stays sticky on standby!
	active, evs = elector.Evaluate(cfg, sites, map[string]bool{"site-primary": true, "site-standby": true}, t0.Add(10*time.Minute))
	if active["dc-bj"] != "site-standby" || len(evs) != 0 {
		t.Fatalf("expected sticky standby when AutoFailback=false, got %v", active)
	}

	// 5. Enable AutoFailback (300s cooldown) -> stays on standby until 300s continuous health, then fails back.
	cfg.AutoFailback = true
	active, _ = elector.Evaluate(cfg, sites, map[string]bool{"site-primary": true, "site-standby": true}, t0.Add(11*time.Minute))
	if active["dc-bj"] != "site-standby" {
		t.Fatalf("must wait for failback cooldown")
	}
	active, evs = elector.Evaluate(cfg, sites, map[string]bool{"site-primary": true, "site-standby": true}, t0.Add(16*time.Minute))
	if active["dc-bj"] != "site-primary" || len(evs) != 1 {
		t.Fatalf("expected failback to site-primary after 300s cooldown, got %v evs=%+v", active, evs)
	}
}

func TestTopologyValidatorAllowsIdenticalPrefixHAPeersAndRejectsMismatch(t *testing.T) {
	v := NewTopologyValidator()
	prefix := netip.MustParsePrefix("10.50.0.0/16")
	snap := model.TopologySnapshot{
		Sites: map[string]model.Site{
			"s1": {ID: "s1", Name: "Primary", Protocol: valueobject.ProtocolOpenVPN, HAGroupID: "dc-bj", HAPriority: 10, Prefixes: []netip.Prefix{prefix}, Enabled: true},
			"s2": {ID: "s2", Name: "Standby", Protocol: valueobject.ProtocolOpenVPN, HAGroupID: "dc-bj", HAPriority: 20, Prefixes: []netip.Prefix{prefix}, Enabled: true},
		},
	}
	if err := v.ValidateSites(snap); err != nil {
		t.Fatalf("expected identical-prefix HA peers to pass validation, got %v", err)
	}
	// Mismatched prefixes within the same HA group must be rejected.
	snap.Sites["s2"] = model.Site{ID: "s2", Name: "Standby", Protocol: valueobject.ProtocolOpenVPN, HAGroupID: "dc-bj", HAPriority: 20, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.51.0.0/16")}, Enabled: true}
	if err := v.ValidateSites(snap); err == nil {
		t.Fatalf("expected mismatched HA prefixes to fail validation")
	}
	// Different HA groups sharing overlapping prefixes must be rejected.
	snap.Sites["s2"] = model.Site{ID: "s2", Name: "Other", Protocol: valueobject.ProtocolOpenVPN, HAGroupID: "dc-sh", HAPriority: 20, Prefixes: []netip.Prefix{prefix}, Enabled: true}
	if err := v.ValidateSites(snap); err == nil {
		t.Fatalf("expected overlapping prefixes across different HA groups to fail validation")
	}
}
