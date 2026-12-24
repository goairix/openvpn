package observability

import (
	"context"
	"errors"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// FlowLogRepository combines SQL flow_logs storage with statedoc FlowAuditConfig and device ownership lookup.
type FlowLogRepository struct {
	db        *store.Store
	committer *uow.PolicyCommitter
}

var _ obsrepo.FlowLogRepository = (*FlowLogRepository)(nil)

// NewFlowLogRepository constructs a FlowLogRepository.
func NewFlowLogRepository(db *store.Store, committer *uow.PolicyCommitter) *FlowLogRepository {
	return &FlowLogRepository{db: db, committer: committer}
}

func (r *FlowLogRepository) UpsertFlowLogs(ctx context.Context, records []obsmodel.FlowLogRecord) error {
	return r.db.UpsertFlowLogs(ctx, records)
}

func (r *FlowLogRepository) QueryFlowLogs(ctx context.Context, filter obsmodel.FlowLogFilter) (obsmodel.FlowLogPage, error) {
	return r.db.QueryFlowLogs(ctx, filter)
}

func (r *FlowLogRepository) PurgeOldFlowLogs(ctx context.Context, before time.Time) error {
	return r.db.PurgeOldFlowLogs(ctx, before)
}

func (r *FlowLogRepository) ReadFlowAuditConfig(ctx context.Context) (obsmodel.FlowAuditConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return obsmodel.FlowAuditConfig{}, err
	}
	cfg := obsmodel.FlowAuditConfig{
		Mode:          obsmodel.FlowAuditModeOff,
		RetentionDays: obsmodel.DefaultFlowRetentionDays,
	}
	if state.FlowAudit != nil {
		if state.FlowAudit.Mode != "" {
			cfg.Mode = state.FlowAudit.Mode
		}
		if state.FlowAudit.RetentionDays > 0 {
			cfg.RetentionDays = state.FlowAudit.RetentionDays
		}
	}
	return cfg, nil
}

func (r *FlowLogRepository) SaveFlowAuditConfig(ctx context.Context, cfg obsmodel.FlowAuditConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("FlowLogRepository.SaveFlowAuditConfig must be called inside WithinPolicyTx")
	}
	state.FlowAudit = &domain.FlowAuditConfig{
		Mode:          cfg.Mode,
		RetentionDays: cfg.RetentionDays,
	}
	return nil
}

func (r *FlowLogRepository) DeviceOwnersByTunnelIP(ctx context.Context) (map[string]obsmodel.FlowDeviceOwner, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	users := make(map[string]string, len(state.Users))
	for _, u := range state.Users {
		users[u.ID] = u.Username
	}
	out := make(map[string]obsmodel.FlowDeviceOwner, len(state.Devices))
	for _, d := range state.Devices {
		if !d.TunnelIP.IsValid() {
			continue
		}
		owner := obsmodel.FlowDeviceOwner{
			DeviceID:   d.ID,
			UserID:     d.UserID,
			Username:   users[d.UserID],
			DeviceName: d.Name,
			IsSite:     d.SiteID != "",
		}
		if d.SiteID != "" {
			if s, ok := state.Sites[d.SiteID]; ok {
				owner.DeviceName = s.Name
			}
		}
		out[d.TunnelIP.String()] = owner
	}
	return out, nil
}
