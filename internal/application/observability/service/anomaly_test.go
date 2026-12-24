package service_test

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

type stubIsolator struct {
	isolated  []netip.Addr
	published int
}

func (s *stubIsolator) IsolateDevices(_ context.Context, ips []netip.Addr) error {
	s.isolated = append(s.isolated, ips...)
	return nil
}

func (s *stubIsolator) Publish(_ context.Context) error {
	s.published++
	return nil
}

func TestAnomalyServiceDedupAutoIsolateAndResolveUnisolate(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "anomaly.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true},
		}
		state.Devices = []domain.Device{
			{ID: "dev-alice", UserID: "local:alice", Name: "Laptop", Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
			{ID: "dev-site", SiteID: "site-1", Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.10"), Enabled: true},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	flowRepo := obsrepo.NewFlowLogRepository(db, committer)
	anmRepo := obsrepo.NewAnomalyRepository(db, committer)
	iso := &stubIsolator{}
	clk := &fixedObsClock{now: time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)}
	ids := sharedadapter.NewCryptoIDGenerator()

	svc := obsapp.NewAnomalyService(anmRepo, flowRepo, committer, nil, nil, iso, nil, ids, clk)

	pol := obsmodel.DefaultAnomalyPolicy()
	pol.Enabled = true
	pol.ScanDenyThreshold = 5
	pol.ScanWindowMinutes = 5
	pol.AutoIsolateOnScan = true
	if _, err := svc.SavePolicy(ctx, "local:admin", pol); err != nil {
		t.Fatalf("save anomaly policy: %v", err)
	}

	// Insert 5 distinct denied targets for user device + 6 for site device.
	var records []obsmodel.FlowLogRecord
	for i := 1; i <= 5; i++ {
		records = append(records, obsmodel.FlowLogRecord{
			BucketStart: clk.now.Truncate(time.Minute),
			Action:      "deny",
			Protocol:    "tcp",
			SrcTunnelIP: "10.8.0.2",
			DstIP:       fmt.Sprintf("10.30.0.%d", i),
			DstPort:     22,
			DeviceID:    "dev-alice",
			UserID:      "local:alice",
			Username:    "alice",
			DeviceName:  "Laptop",
			Hits:        1,
			FirstSeen:   clk.now.Add(-10 * time.Second),
			LastSeen:    clk.now,
		})
	}
	for i := 1; i <= 6; i++ {
		records = append(records, obsmodel.FlowLogRecord{
			BucketStart: clk.now.Truncate(time.Minute),
			Action:      "deny",
			Protocol:    "tcp",
			SrcTunnelIP: "10.8.0.10",
			DstIP:       fmt.Sprintf("10.30.0.%d", i),
			DstPort:     80,
			DeviceID:    "dev-site",
			UserID:      "site-1",
			Username:    "site",
			Hits:        1,
			FirstSeen:   clk.now.Add(-10 * time.Second),
			LastSeen:    clk.now,
		})
	}
	if err := flowRepo.UpsertFlowLogs(ctx, records); err != nil {
		t.Fatalf("seed flow logs: %v", err)
	}

	// First evaluation: detects 1 anomaly for alice and auto-isolates 10.8.0.2 (never isolates site 10.8.0.10).
	if err := svc.EvaluateFlows(ctx); err != nil {
		t.Fatalf("evaluate flows: %v", err)
	}
	if len(iso.isolated) != 1 || iso.isolated[0] != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("expected only 10.8.0.2 isolated, got %v", iso.isolated)
	}

	// Second evaluation 2 minutes later: deduplicated within 15m window -> still only 1 anomaly and 1 isolation!
	clk.now = clk.now.Add(2 * time.Minute)
	if err := svc.EvaluateFlows(ctx); err != nil {
		t.Fatalf("second evaluate: %v", err)
	}
	page, err := svc.Query(ctx, obsmodel.AnomalyFilter{Status: obsmodel.AnomalyStatusOpen})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("expected 1 deduplicated open anomaly, got %+v err=%v", page, err)
	}
	if !page.Items[0].AutoIsolated {
		t.Fatalf("expected AutoIsolated=true on event")
	}

	// Resolve with unisolate=true -> status updated and clean policy published!
	resolved, err := svc.Resolve(ctx, "local:admin", page.Items[0].ID, obsmodel.AnomalyStatusResolved, "verified benign scan", true)
	if err != nil {
		t.Fatalf("resolve anomaly: %v", err)
	}
	if resolved.Status != obsmodel.AnomalyStatusResolved || iso.published != 1 {
		t.Fatalf("expected resolved status and 1 clean publish, got status=%s published=%d", resolved.Status, iso.published)
	}
}
