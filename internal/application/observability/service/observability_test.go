package service

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsservice "github.com/goairix/openvpn/internal/domain/observability/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

type stubDispatcher struct {
	validateErr error
	sent        []obsmodel.AlertTarget
	syncStatus  int
	syncErr     error
}

func (s *stubDispatcher) ValidateURL(string) error { return s.validateErr }
func (s *stubDispatcher) Enqueue(targets []obsmodel.AlertTarget, _ obsmodel.AlertMessage) {
	s.sent = append(s.sent, targets...)
}
func (s *stubDispatcher) SendSync(context.Context, obsmodel.AlertTarget, obsmodel.AlertMessage) (int, time.Duration, error) {
	return s.syncStatus, 5 * time.Millisecond, s.syncErr
}

type stubTelemetrySource struct {
	snapshot TelemetryInput
}

func (s *stubTelemetrySource) Collect(context.Context) (TelemetryInput, error) {
	return s.snapshot, nil
}

func TestAuditQueryOrderWithExactAndFractionalUTC(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := db.Record(ctx, "local:alice", "mfa.enable"); err != nil {
		t.Fatalf("record 1: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	if err := db.Record(ctx, "local:alice", "alerts.configure"); err != nil {
		t.Fatalf("record 2: %v", err)
	}

	svc := NewAuditService(obsrepo.NewAuditRepository(db), obsservice.NewAuditFormatter())
	resp, err := svc.Query(ctx, command.AuditQueryCommand{
		Actor:    "local:alice",
		Page:     1,
		PageSize: 10,
	})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if resp.Total != 2 || len(resp.Items) != 2 {
		t.Fatalf("expected 2 items, got total=%d len=%d", resp.Total, len(resp.Items))
	}
	if resp.Items[0].Action != "alerts.configure" || resp.Items[1].Action != "mfa.enable" {
		t.Fatalf("expected reverse chronological order, got %+v", resp.Items)
	}
}

func TestAlertSaveEncryptsSecretAndMasksRead(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	repo := obsrepo.NewAlertConfigRepository(committer)
	disp := &stubDispatcher{}

	// 1. Without encryption key, saving a webhook with Secret must fail with KindConflict.
	noKeySvc := NewAlertService(repo, committer, disp, sharedadapter.NewSecretCipher(nil), sharedadapter.NewCryptoIDGenerator(), sharedadapter.NewSystemClock())
	_, err = noKeySvc.Save(ctx, "admin", command.SaveAlertsCommand{
		Alerts: []command.AlertWebhookInput{{
			Name:    "Ops",
			URL:     "https://hooks.example.com/a",
			Format:  "generic",
			Secret:  "top-secret",
			Events:  []obsmodel.AlertEvent{obsmodel.AlertPolicyPublishFailed},
			Enabled: true,
		}},
	})
	if !errors.Is(err, obserr.ErrEncryptionRequired) {
		t.Fatalf("expected ErrEncryptionRequired, got %v", err)
	}
	var de *sharederr.DomainError
	if !errors.As(err, &de) || de.Kind != sharederr.KindConflict {
		t.Fatalf("expected KindConflict, got %+v", de)
	}

	// 2. With encryption key, secret is encrypted at rest and masked on read.
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secretbox: %v", err)
	}
	svc := NewAlertService(repo, committer, disp, sharedadapter.NewSecretCipher(box), sharedadapter.NewCryptoIDGenerator(), sharedadapter.NewSystemClock())
	saved, err := svc.Save(ctx, "admin", command.SaveAlertsCommand{
		Alerts: []command.AlertWebhookInput{{
			Name:    "Ops",
			URL:     "https://hooks.example.com/a",
			Format:  "generic",
			Secret:  "top-secret",
			Events:  []obsmodel.AlertEvent{obsmodel.AlertPolicyPublishFailed},
			Enabled: true,
		}},
	})
	if err != nil {
		t.Fatalf("save alerts: %v", err)
	}
	if len(saved.Alerts) != 1 || !saved.Alerts[0].HasSecret || !saved.EncryptionConfigured {
		t.Fatalf("unexpected saved view: %+v", saved)
	}
	raw, err := repo.List(ctx)
	if err != nil || len(raw) != 1 || !secretbox.IsEncrypted(raw[0].EncryptedSecret) {
		t.Fatalf("expected encrypted secret in repo, got %+v err=%v", raw, err)
	}
}

func TestHistoryMetricsSampleAndRender(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	src := &stubTelemetrySource{
		snapshot: TelemetryInput{
			UsersEnabled:           3,
			UsersDisabled:          1,
			DevicesOpenVPNActive:   2,
			DevicesWireGuardActive: 1,
			PolicyDesiredVersion:   5,
			PolicyActiveVersion:    5,
			PolicyApplied:          true,
			GatewayHealthy:         true,
			OpenVPNLiveOK:          true,
			OpenVPNLive: []LiveOpenVPNSession{{
				CommonName:    "dev-1",
				ClientID:      "cid-1",
				TunnelIP:      "10.8.0.2",
				RemoteAddress: "198.51.100.10:50000",
				ConnectedAt:   now.Add(-60 * time.Second),
				BytesReceived: 1024,
				BytesSent:     2048,
			}},
			DevicesByID: map[string]DeviceOwnerInfo{
				"dev-1": {DeviceID: "dev-1", UserID: "local:alice", Username: "alice", DeviceName: "MacBook", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: "10.8.0.2"},
			},
		},
	}
	svc := NewHistoryMetricsService(obsrepo.NewSessionHistoryRepository(db), src)
	svc.RecordPublish(true, 250*time.Millisecond)
	svc.Sample(ctx, now, 90)

	out := svc.RenderPrometheusMetrics()
	for _, want := range []string{
		"openvpn_active_sessions 1",
		`vpn_users_total{status="enabled"} 3`,
		"vpn_policy_desired_version 5",
		"vpn_policy_applied 1",
		`vpn_policy_publish_total{result="applied"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q:\n%s", want, out)
		}
	}

	page, err := svc.QueryHistory(ctx, command.SessionHistoryQueryCommand{Protocol: "openvpn", Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("query history: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].BytesRx != 1024 || page.Items[0].BytesTx != 2048 {
		t.Fatalf("unexpected history page: %+v", page)
	}
}
