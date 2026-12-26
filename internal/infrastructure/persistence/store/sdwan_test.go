package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

func TestStoreSDWANMigration012AndCRUD(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sdwan.db")
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	if err := db.InsertLinkQualitySamples(ctx, []netmodel.LinkQualitySample{
		{
			GatewayID:  "cn-sh-gw",
			TargetKind: netmodel.LinkKindMesh,
			TargetID:   "hk-edge-01",
			TargetAddr: "100.127.0.2",
			SampledAt:  now,
			RTTMs:      28.5,
			JitterMs:   2.1,
			LossPct:    0.0,
			Reachable:  true,
			Status:     "healthy",
		},
	}); err != nil {
		t.Fatalf("InsertLinkQualitySamples: %v", err)
	}
	samples, err := db.ListRecentLinkQuality(ctx, "cn-sh-gw", netmodel.LinkKindMesh, 10)
	if err != nil || len(samples) != 1 || samples[0].TargetID != "hk-edge-01" || !samples[0].Reachable {
		t.Fatalf("ListRecentLinkQuality: %+v err=%v", samples, err)
	}

	if err := db.InsertFailoverEvent(ctx, netmodel.LinkFailoverEvent{
		CreatedAt: now,
		Scope:     "exit:exit-hk",
		FromID:    "hk-edge-01",
		ToID:      "sg-edge-02",
		Kind:      "failover",
		Reason:    "RTT 380ms > 300ms",
		Actor:     "system",
	}); err != nil {
		t.Fatalf("InsertFailoverEvent: %v", err)
	}
	events, err := db.ListFailoverEvents(ctx, 10)
	if err != nil || len(events) != 1 || events[0].ToID != "sg-edge-02" {
		t.Fatalf("ListFailoverEvents: %+v err=%v", events, err)
	}
	if err := db.PurgeLinkQualitySamples(ctx, now.Add(time.Hour)); err != nil {
		t.Fatalf("PurgeLinkQualitySamples: %v", err)
	}
	_ = db.Close()

	// Verify migration 012 is idempotent on re-open.
	db2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("re-open db (migration 012 idempotency): %v", err)
	}
	_ = db2.Close()
}
