package service

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	netrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/network"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

func TestEdgeMuxServiceRuntimeModeLocking(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "edgemux.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	repo := netrepo.NewRepository(committer, db)
	svc := NewEdgeMuxService(repo, committer, sharedadapter.NewCryptoIDGenerator())

	// Case 1: Only unified (-enable-sni-mux) is started; edge_gateway must be blocked.
	runtimeState := netmodel.SNIMuxRuntimeStatus{
		UnifiedReady:      true,
		UnifiedListenAddr: "0.0.0.0:443",
		EdgeGatewayReady:  false,
		EdgeGatewayReason: "集群中未检测到启用 --edge-listen 参数的在线边缘网关",
		LockedMode:        netmodel.SNIDeployUnified,
	}
	svc.SetRuntimeProbe(func(context.Context) netmodel.SNIMuxRuntimeStatus { return runtimeState })

	readCfg, err := svc.ReadConfig(ctx)
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if readCfg.Runtime == nil || readCfg.Runtime.LockedMode != netmodel.SNIDeployUnified {
		t.Fatalf("expected LockedMode=unified, got %+v", readCfg.Runtime)
	}

	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             true,
		DeployMode:          netmodel.SNIDeployEdgeGateway,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err == nil || !strings.Contains(err.Error(), "--edge-listen") {
		t.Fatalf("expected rejection for unavailable edge_gateway mode, got %v", err)
	}

	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             true,
		DeployMode:          netmodel.SNIDeployUnified,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err != nil {
		t.Fatalf("expected unified save to succeed, got %v", err)
	}

	// Case 2: Both modes started, but engine is currently Enabled on unified -> hot flip to edge_gateway must be blocked.
	runtimeState = netmodel.SNIMuxRuntimeStatus{
		UnifiedReady:      true,
		UnifiedListenAddr: "0.0.0.0:443",
		EdgeGatewayReady:  true,
		EdgeGateways:      []netmodel.EdgeMuxGatewayListener{{GatewayID: "sg-01", Name: "SG Edge", ListenAddr: "0.0.0.0:443"}},
	}
	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             true,
		DeployMode:          netmodel.SNIDeployEdgeGateway,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err == nil || !strings.Contains(err.Error(), "请先关闭总开关") {
		t.Fatalf("expected hot mode flip rejection while enabled, got %v", err)
	}

	// Disabling first allows switching to edge_gateway and re-enabling.
	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             false,
		DeployMode:          netmodel.SNIDeployUnified,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err != nil {
		t.Fatalf("disable unified: %v", err)
	}
	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             true,
		DeployMode:          netmodel.SNIDeployEdgeGateway,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err != nil {
		t.Fatalf("enable edge_gateway after disable: %v", err)
	}

	// Case 3: Neither mode is started -> turning OFF an existing enabled config is still allowed, turning ON is blocked.
	runtimeState = netmodel.SNIMuxRuntimeStatus{
		UnifiedReady:      false,
		UnifiedReason:     "控制面未开启 -enable-sni-mux",
		EdgeGatewayReady:  false,
		EdgeGatewayReason: "未检测到 --edge-listen 边缘网关",
	}
	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             false,
		DeployMode:          netmodel.SNIDeployEdgeGateway,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err != nil {
		t.Fatalf("expected turning OFF without listeners to succeed, got %v", err)
	}
	if _, err := svc.SaveConfig(ctx, "local:admin", netmodel.SNIMuxConfig{
		Enabled:             true,
		DeployMode:          netmodel.SNIDeployUnified,
		HandshakeTimeoutSec: 3,
		MaxHelloBytes:       16384,
	}); err == nil || !strings.Contains(err.Error(), "-enable-sni-mux") {
		t.Fatalf("expected turning ON without listeners to fail, got %v", err)
	}
}
