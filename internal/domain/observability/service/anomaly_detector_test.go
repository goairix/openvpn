package service

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

func TestAnomalyDetectorRules(t *testing.T) {
	now := time.Date(2026, 12, 24, 19, 30, 0, 0, time.UTC) // 03:30 Asia/Shanghai (off-hours)
	pol := model.DefaultAnomalyPolicy()
	pol.Enabled = true
	pol.ScanDenyThreshold = 5
	pol.ScanWindowMinutes = 5
	pol.TravelWindowMinutes = 60
	pol.OffHoursEnabled = true
	pol.OffHoursMBThreshold = 100
	pol.AutoIsolateOnScan = true

	// 1. Internal scan: 5 distinct targets for user dev-1, plus 6 distinct targets for site device (must be skipped!).
	var denied []model.FlowLogRecord
	for i := 1; i <= 5; i++ {
		denied = append(denied, model.FlowLogRecord{
			Action: "deny", Protocol: "tcp", SrcTunnelIP: "10.8.0.2",
			DstIP: fmt.Sprintf("10.20.0.%d", i), DstPort: 22,
			DeviceID: "dev-1", UserID: "u1", Username: "alice", Hits: 2, LastSeen: now.Add(-1 * time.Minute),
		})
	}
	for i := 1; i <= 6; i++ {
		denied = append(denied, model.FlowLogRecord{
			Action: "deny", Protocol: "tcp", SrcTunnelIP: "10.8.0.10",
			DstIP: fmt.Sprintf("10.20.0.%d", i), DstPort: 443,
			DeviceID: "dev-site", UserID: "u-site", Username: "site", Hits: 1, LastSeen: now.Add(-1 * time.Minute),
		})
	}
	scans := DetectInternalScan(pol, denied, map[string]bool{"dev-site": true}, now)
	if len(scans) != 1 || scans[0].DeviceID != "dev-1" || !scans[0].ShouldAutoIsolate {
		t.Fatalf("expected 1 scan anomaly on dev-1 with AutoIsolate=true, got %+v", scans)
	}

	// 2. Impossible travel: same user from CN and US within 60m.
	countryMap := map[string]string{
		"1.2.3.4": "CN",
		"5.6.7.8": "US",
	}
	lookup := func(ip netip.Addr) string { return countryMap[ip.String()] }
	sessions := []model.SessionObservation{
		{UserID: "u1", Username: "alice", DeviceID: "dev-1", TunnelIP: "10.8.0.2", RemoteIP: netip.MustParseAddr("1.2.3.4"), ObservedAt: now.Add(-20 * time.Minute)},
		{UserID: "u1", Username: "alice", DeviceID: "dev-2", TunnelIP: "10.8.0.3", RemoteIP: netip.MustParseAddr("5.6.7.8"), ObservedAt: now, BytesTotal: 150 * 1024 * 1024},
	}
	travels := DetectImpossibleTravel(pol, sessions, lookup, now)
	if len(travels) != 1 || travels[0].Severity != model.AnomalySeverityCritical || travels[0].DeviceID != "dev-2" {
		t.Fatalf("expected critical impossible_travel anomaly, got %+v", travels)
	}

	// 3. Off-hours exfil: 150 MB > 100 MB at 03:30 Asia/Shanghai.
	exfils := DetectOffHoursExfil(pol, sessions, now)
	if len(exfils) != 1 || exfils[0].RuleKind != model.AnomalyRuleOffHoursExfil {
		t.Fatalf("expected 1 offhours_exfil anomaly, got %+v", exfils)
	}
	// During work hours (06:00 UTC = 14:00 Asia/Shanghai), no off-hours anomaly should fire.
	workTime := time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC)
	if got := DetectOffHoursExfil(pol, sessions, workTime); len(got) != 0 {
		t.Fatalf("expected no offhours anomaly during work hours, got %+v", got)
	}
}
