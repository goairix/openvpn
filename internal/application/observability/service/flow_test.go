package service_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

type stubFlowReader struct {
	events  []obsmodel.GatewayFlowEvent
	nextSeq uint64
}

func (s *stubFlowReader) FetchFlows(_ context.Context, afterSeq uint64, _ int) ([]obsmodel.GatewayFlowEvent, uint64, error) {
	var out []obsmodel.GatewayFlowEvent
	for _, ev := range s.events {
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	return out, s.nextSeq, nil
}

type fixedObsClock struct{ now time.Time }

func (c *fixedObsClock) Now() time.Time { return c.now }

func TestFlowLogServiceCollectQueryExportAndRetention(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "flow.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:alice", Username: "=alice", DisplayName: "Alice", Enabled: true},
		}
		state.Devices = []domain.Device{
			{ID: "dev-1", UserID: "local:alice", Name: "MacBook", Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	repo := obsrepo.NewFlowLogRepository(db, committer)
	clk := &fixedObsClock{now: time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)}
	reader := &stubFlowReader{
		events: []obsmodel.GatewayFlowEvent{
			{
				Seq:         1,
				BucketStart: clk.now.Truncate(time.Minute),
				Action:      "deny",
				Protocol:    "tcp",
				SrcIP:       "10.8.0.2",
				DstIP:       "10.20.0.50",
				DstPort:     22,
				Hits:        4,
				FirstSeen:   clk.now.Add(-30 * time.Second),
				LastSeen:    clk.now,
			},
		},
		nextSeq: 1,
	}

	svc := obsapp.NewFlowLogService(repo, committer, reader, clk)

	// Mode defaults to off -> CollectOnce collects 0.
	n, err := svc.CollectOnce(ctx)
	if err != nil || n != 0 {
		t.Fatalf("expected 0 when mode=off, got %d err=%v", n, err)
	}

	// Enable deny logging with 7-day retention.
	if _, err := svc.SaveConfig(ctx, "local:admin", obsmodel.FlowAuditConfig{Mode: obsmodel.FlowAuditModeDeny, RetentionDays: 7}); err != nil {
		t.Fatalf("save flow audit config: %v", err)
	}
	n, err = svc.CollectOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 collected event, got %d err=%v", n, err)
	}

	page, err := svc.Query(ctx, obsmodel.FlowLogFilter{Action: "deny", DstIP: "10.20.0.50"})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("unexpected query result: %+v err=%v", page, err)
	}
	if page.Items[0].UserID != "local:alice" || page.Items[0].DeviceID != "dev-1" || page.Items[0].Hits != 4 {
		t.Fatalf("expected enriched user/device metadata, got %+v", page.Items[0])
	}

	// Verify CSV formula-injection neutralization on username "=alice".
	csvData, err := svc.ExportCSV(ctx, obsmodel.FlowLogFilter{})
	if err != nil {
		t.Fatalf("export csv: %v", err)
	}
	if !strings.Contains(string(csvData), "'=alice") {
		t.Fatalf("expected formula-neutralized username '=alice in CSV:\n%s", csvData)
	}

	// Advance clock by 8 days (> 7-day retention) and verify purge removes old records.
	clk.now = clk.now.Add(8 * 24 * time.Hour)
	if _, err := svc.CollectOnce(ctx); err != nil {
		t.Fatalf("purge pass: %v", err)
	}
	pageAfter, err := svc.Query(ctx, obsmodel.FlowLogFilter{})
	if err != nil || pageAfter.Total != 0 {
		t.Fatalf("expected expired flow logs purged, got %+v err=%v", pageAfter, err)
	}
}
