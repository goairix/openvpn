package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

func TestStoreDNSLogsUpsertQueryAndPurge(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	records := []obsmodel.DNSQueryLogRecord{
		{
			GatewayID:   "default",
			BucketStart: base,
			SrcTunnelIP: "10.8.0.2",
			QName:       "db.corp.internal",
			QType:       "A",
			Action:      "nxdomain",
			UserID:      "u1",
			Username:    "alice",
			DeviceID:    "dev-1",
			DeviceName:  "Alice Laptop",
			Hits:        2,
			FirstSeen:   base,
			LastSeen:    base.Add(10 * time.Second),
		},
		{
			GatewayID:   "default",
			BucketStart: base.Add(-48 * time.Hour),
			SrcTunnelIP: "10.8.0.2",
			QName:       "old.corp.internal",
			QType:       "A",
			Action:      "allow",
			Answer:      "10.20.0.10",
			UserID:      "u1",
			Username:    "alice",
			Hits:        1,
			FirstSeen:   base.Add(-48 * time.Hour),
			LastSeen:    base.Add(-48 * time.Hour),
		},
	}
	if err := s.UpsertDNSLogs(ctx, records); err != nil {
		t.Fatalf("UpsertDNSLogs: %v", err)
	}
	// Merge higher hits on the same bucket.
	records[0].Hits = 7
	records[0].LastSeen = base.Add(45 * time.Second)
	if err := s.UpsertDNSLogs(ctx, records[:1]); err != nil {
		t.Fatalf("UpsertDNSLogs merge: %v", err)
	}

	page, err := s.QueryDNSLogs(ctx, obsmodel.DNSQueryLogFilter{Action: "nxdomain", QName: "db.corp"})
	if err != nil {
		t.Fatalf("QueryDNSLogs: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].Hits != 7 {
		t.Fatalf("unexpected query page: %+v", page)
	}

	if err := s.PurgeOldDNSLogs(ctx, base.Add(-24*time.Hour)); err != nil {
		t.Fatalf("PurgeOldDNSLogs: %v", err)
	}
	all, err := s.QueryDNSLogs(ctx, obsmodel.DNSQueryLogFilter{})
	if err != nil {
		t.Fatalf("QueryDNSLogs after purge: %v", err)
	}
	if all.Total != 1 || all.Items[0].QName != "db.corp.internal" {
		t.Fatalf("expected old row purged, got %+v", all)
	}
}
