package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

func TestStoreEdgeConnectorsServicesAndLogs(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "edge.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	conn := netmodel.EdgeConnector{
		ID:          "conn-sz",
		Name:        "Shenzhen Edge",
		GatewayID:   "default",
		TokenPrefix: "gax_cn_1234",
		TokenHash:   "sha256-hash-1",
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := db.SaveConnector(ctx, conn); err != nil {
		t.Fatalf("SaveConnector: %v", err)
	}
	got, found, err := db.LookupConnectorByTokenHash(ctx, "sha256-hash-1")
	if err != nil || !found || got.ID != "conn-sz" || !got.Enabled {
		t.Fatalf("LookupConnectorByTokenHash: got=%+v found=%v err=%v", got, found, err)
	}
	if err := db.RotateConnectorToken(ctx, "conn-sz", "gax_cn_9999", "sha256-hash-2", now.Add(time.Minute)); err != nil {
		t.Fatalf("RotateConnectorToken: %v", err)
	}
	if _, foundOld, _ := db.LookupConnectorByTokenHash(ctx, "sha256-hash-1"); foundOld {
		t.Fatal("old connector token hash should no longer resolve")
	}
	if err := db.TouchConnectorTelemetry(ctx, "conn-sz", "198.51.100.7", "v1.3.0", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("TouchConnectorTelemetry: %v", err)
	}

	exp := now.Add(24 * time.Hour)
	svc := netmodel.TunnelService{
		ID:                 "svc-demo",
		Name:               "Demo Web",
		ConnectorID:        "conn-sz",
		Protocol:           netmodel.TunnelProtoHTTPS,
		LocalTarget:        "10.60.1.20:3000",
		AccessMode:         netmodel.TunnelAccessPublic,
		PublicHost:         "demo.vpn.example.com",
		AllowedSourceCIDRs: []string{"198.51.100.0/24"},
		RateLimitRPS:       30,
		RateLimitBurst:     60,
		MaxConnections:     64,
		ExpiresAt:          &exp,
		Enabled:            true,
	}
	if err := db.SaveTunnelService(ctx, svc); err != nil {
		t.Fatalf("SaveTunnelService: %v", err)
	}
	byHost, found, err := db.FindTunnelServiceByPublicHost(ctx, "DEMO.VPN.EXAMPLE.COM.")
	if err != nil || !found || byHost.ID != "svc-demo" || len(byHost.AllowedSourceCIDRs) != 1 || byHost.ExpiresAt == nil {
		t.Fatalf("FindTunnelServiceByPublicHost: got=%+v found=%v err=%v", byHost, found, err)
	}

	if err := db.InsertEdgeAccessLog(ctx, netmodel.EdgeAccessLog{
		GatewayID: "default",
		CreatedAt: now,
		Kind:      netmodel.EdgeLogKindProxyHTTP,
		Actor:     "alice",
		SourceIP:  "198.51.100.2",
		Protocol:  "HTTP CONNECT",
		Target:    "10.99.0.1:6379",
		Action:    "deny",
		Reason:    "private escape blocked",
	}); err != nil {
		t.Fatalf("InsertEdgeAccessLog: %v", err)
	}
	logs, err := db.ListEdgeAccessLogs(ctx, netmodel.EdgeAccessLogFilter{Kind: netmodel.EdgeLogKindProxyHTTP, Action: "deny"})
	if err != nil || len(logs) != 1 || logs[0].Actor != "alice" {
		t.Fatalf("ListEdgeAccessLogs: logs=%+v err=%v", logs, err)
	}
	if err := db.PurgeEdgeAccessLogs(ctx, now.Add(time.Hour)); err != nil {
		t.Fatalf("PurgeEdgeAccessLogs: %v", err)
	}
	if err := db.DeleteTunnelService(ctx, "svc-demo"); err != nil {
		t.Fatalf("DeleteTunnelService: %v", err)
	}
	if err := db.DeleteConnector(ctx, "conn-sz"); err != nil {
		t.Fatalf("DeleteConnector: %v", err)
	}
}
