package service_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	accesscmd "github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

type manualClock struct {
	now time.Time
}

func (c *manualClock) Now() time.Time { return c.now }

func TestFQDNResolverGraceWindowAntiRebindingAndNoStorm(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "fqdn.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", DisplayName: "Admin", Admin: true, SuperAdmin: true, Enabled: true},
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true},
		}
		state.Devices = []domain.Device{
			{ID: "dev-alice", UserID: "local:alice", Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	mgmt := legacyapp.New(db)
	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	resRepo := accessrepo.NewResourceRepository(committer)
	grantRepo := accessrepo.NewGrantRepository(committer)
	fqdnRepo := accessrepo.NewFQDNRepository(db, committer)
	ids := sharedadapter.NewCryptoIDGenerator()

	clk := &manualClock{now: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	resSvc := accessapp.NewResourceService(resRepo, grantRepo, committer, ids)
	grantSvc := accessapp.NewGrantService(resRepo, grantRepo, committer, clk)

	// Create a domain-only resource and grant it to alice.
	resID, err := resSvc.Save(ctx, "local:admin", accesscmd.SaveResourceCommand{
		ID:      "gitlab",
		Name:    "Internal GitLab",
		Domains: []string{"git.corp.internal"},
	})
	if err != nil {
		t.Fatalf("save domain resource: %v", err)
	}
	if err := grantSvc.Add(ctx, "local:admin", accesscmd.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: resID,
	}); err != nil {
		t.Fatalf("add grant: %v", err)
	}

	// Wire custom DNS answers including unsafe rebinding targets.
	currentIPs := []netip.Addr{
		netip.MustParseAddr("10.20.0.10"),
		netip.MustParseAddr("127.0.0.1"),       // loopback -> rejected
		netip.MustParseAddr("169.254.169.254"), // cloud metadata -> rejected
		netip.MustParseAddr("0.0.0.0"),         // unspecified -> rejected
		netip.MustParseAddr("224.0.0.1"),       // multicast -> rejected
		netip.MustParseAddr("255.255.255.255"), // broadcast -> rejected
	}
	lookup := func(_ context.Context, dom string, _ []netip.Addr) ([]netip.Addr, error) {
		if dom == "git.corp.internal" {
			return currentIPs, nil
		}
		return nil, nil
	}

	var fqdnSvc *accessapp.FQDNResolverService
	mgmt.SetDynamicProvider(func(c context.Context) legacyapp.DynamicPolicyInputs {
		m, _ := fqdnSvc.ActiveResolvedMap(c)
		return legacyapp.DynamicPolicyInputs{
			Now:             clk.Now(),
			ResolvedDomains: m,
		}
	})
	fqdnSvc = accessapp.NewFQDNResolverService(fqdnRepo, committer, nil, clk, lookup, mgmt.SyncDynamicPolicy, nil)

	// Configure grace = 300s, refresh = 60s.
	cfg, err := fqdnSvc.SaveConfig(ctx, "local:admin", accessmodel.FQDNConfig{
		DNSServers:             []netip.Addr{netip.MustParseAddr("10.20.0.53")},
		RefreshIntervalSeconds: 60,
		GraceSeconds:           300,
	})
	if err != nil {
		t.Fatalf("save fqdn config: %v", err)
	}
	if cfg.RefreshIntervalSeconds != 60 || cfg.GraceSeconds != 300 || len(cfg.DNSServers) != 1 {
		t.Fatalf("unexpected saved config: %+v", cfg)
	}

	// First refresh: 1 safe IP resolved, 5 unsafe rejected, policy version bumped.
	sum1, err := fqdnSvc.RefreshNow(ctx, "local:admin")
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if sum1.ResolvedCount != 1 || sum1.RejectedCount != 5 || !sum1.PolicyChanged {
		t.Fatalf("expected 1 resolved, 5 rejected, policy changed; got %+v", sum1)
	}

	// Second refresh with identical answer: no policy version bump (no storm).
	sum2, err := fqdnSvc.RefreshNow(ctx, "system")
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if sum2.PolicyChanged {
		t.Fatalf("expected no policy change on identical DNS result, got %+v", sum2)
	}

	// Rotate DNS answer to 10.20.0.11 after 120s (within 300s grace window).
	clk.now = clk.now.Add(120 * time.Second)
	currentIPs = []netip.Addr{netip.MustParseAddr("10.20.0.11")}
	sum3, err := fqdnSvc.RefreshNow(ctx, "system")
	if err != nil {
		t.Fatalf("rotation refresh: %v", err)
	}
	if !sum3.PolicyChanged {
		t.Fatalf("expected policy change on DNS rotation, got %+v", sum3)
	}
	active, err := fqdnSvc.ActiveResolvedMap(ctx)
	if err != nil {
		t.Fatalf("active resolved map: %v", err)
	}
	if len(active["git.corp.internal"]) != 2 {
		t.Fatalf("expected both old (grace) and new IPs active, got %v", active["git.corp.internal"])
	}

	// Advance past grace window of old IP (320s after first resolution).
	clk.now = clk.now.Add(200 * time.Second)
	if _, err := fqdnSvc.RefreshNow(ctx, "system"); err != nil {
		t.Fatalf("post-grace refresh: %v", err)
	}
	activeAfter, err := fqdnSvc.ActiveResolvedMap(ctx)
	if err != nil {
		t.Fatalf("active resolved map after grace: %v", err)
	}
	if len(activeAfter["git.corp.internal"]) != 1 || activeAfter["git.corp.internal"][0] != netip.MustParsePrefix("10.20.0.11/32") {
		t.Fatalf("expected only 10.20.0.11/32 after grace expired, got %v", activeAfter["git.corp.internal"])
	}

	// Verify simulator allows access to the newly resolved IP and denies the pruned old IP.
	simSvc := accessapp.NewSimulateService(grantRepo, nil, clk, nil, nil, fqdnSvc)
	resAllow, err := simSvc.Simulate(ctx, accesscmd.SimulatePolicyCommand{
		UserID:            "local:alice",
		TargetIP:          "10.20.0.11",
		CallerIsSuper:     true,
		CallerCanAccounts: true,
	})
	if err != nil || !resAllow.Allowed {
		t.Fatalf("expected 10.20.0.11 allowed, got allowed=%v err=%v", resAllow.Allowed, err)
	}
	resDeny, err := simSvc.Simulate(ctx, accesscmd.SimulatePolicyCommand{
		UserID:            "local:alice",
		TargetIP:          "10.20.0.10",
		CallerIsSuper:     true,
		CallerCanAccounts: true,
	})
	if err != nil || resDeny.Allowed {
		t.Fatalf("expected expired grace IP 10.20.0.10 denied, got allowed=%v err=%v", resDeny.Allowed, err)
	}
}

func TestFQDNSitePrefixContainmentAndTunnelPoolExclusion(t *testing.T) {
	tunnelPool := netip.MustParsePrefix("10.8.0.0/24")
	if accessmodel.IsSafeFQDNTargetIP(netip.MustParseAddr("10.8.0.5"), tunnelPool) {
		t.Fatalf("tunnel pool IP must be rejected by anti-rebinding filter")
	}

	sitePrefix := netip.MustParsePrefix("10.50.0.0/16")
	snap, err := accesssvc.BuildSnapshot(1, accessmodel.CompileInput{
		Now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Users: []accessmodel.PolicyUser{
			{ID: "u1", Enabled: true},
		},
		Devices: []accessmodel.PolicyDevice{
			{ID: "d1", UserID: "u1", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
			{ID: "s1", SiteID: "site-a", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.10"), Enabled: true},
		},
		Sites: map[string]accessmodel.SiteView{
			"site-a": {
				ID:       "site-a",
				Name:     "Site A",
				Protocol: valueobject.ProtocolOpenVPN,
				Enabled:  true,
				Prefixes: []netip.Prefix{sitePrefix},
			},
		},
		ResourceDomains: map[string][]string{
			"svc-a": {"app.sitea.internal"},
		},
		ResourceSites: map[string]string{
			"svc-a": "site-a",
		},
		ResolvedDomains: map[string][]netip.Prefix{
			"app.sitea.internal": {
				netip.MustParsePrefix("10.50.1.20/32"), // inside site-a -> allowed
				netip.MustParsePrefix("10.99.1.20/32"), // outside site-a -> must be dropped!
			},
		},
		Grants: []accessmodel.Grant{
			{Kind: accessmodel.UserSubject, SubjectID: "u1", ResourceID: "svc-a"},
		},
	})
	if err != nil {
		t.Fatalf("compile snapshot: %v", err)
	}
	if len(snap.Devices) != 1 || len(snap.Devices[0].Destinations) != 1 {
		t.Fatalf("expected exactly 1 allowed destination inside site prefix, got %+v", snap.Devices)
	}
	if snap.Devices[0].Destinations[0] != netip.MustParsePrefix("10.50.1.20/32") {
		t.Fatalf("unexpected destination: %v", snap.Devices[0].Destinations[0])
	}
}
