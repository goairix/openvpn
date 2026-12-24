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

// AnomalyRepository persists security anomaly events in SQL and AnomalyPolicy in statedoc.
type AnomalyRepository struct {
	db        *store.Store
	committer *uow.PolicyCommitter
}

var _ obsrepo.AnomalyRepository = (*AnomalyRepository)(nil)

// NewAnomalyRepository constructs an AnomalyRepository.
func NewAnomalyRepository(db *store.Store, committer *uow.PolicyCommitter) *AnomalyRepository {
	return &AnomalyRepository{db: db, committer: committer}
}

func (r *AnomalyRepository) InsertAnomaly(ctx context.Context, ev obsmodel.AnomalyEvent) error {
	return r.db.InsertAnomaly(ctx, ev)
}

func (r *AnomalyRepository) HasRecentAnomaly(ctx context.Context, ruleKind, userID, deviceID string, since time.Time) (bool, error) {
	return r.db.HasRecentAnomaly(ctx, ruleKind, userID, deviceID, since)
}

func (r *AnomalyRepository) GetAnomaly(ctx context.Context, id string) (obsmodel.AnomalyEvent, bool, error) {
	return r.db.GetAnomaly(ctx, id)
}

func (r *AnomalyRepository) QueryAnomalies(ctx context.Context, filter obsmodel.AnomalyFilter) (obsmodel.AnomalyPage, error) {
	return r.db.QueryAnomalies(ctx, filter)
}

func (r *AnomalyRepository) ResolveAnomaly(ctx context.Context, id, status, actor, comment string, resolvedAt time.Time) error {
	return r.db.ResolveAnomaly(ctx, id, status, actor, comment, resolvedAt)
}

func (r *AnomalyRepository) QueryRecentDeniedFlows(ctx context.Context, since time.Time) ([]obsmodel.FlowLogRecord, error) {
	return r.db.QueryRecentDeniedFlows(ctx, since)
}

func (r *AnomalyRepository) ReadAnomalyPolicy(ctx context.Context) (obsmodel.AnomalyPolicy, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return obsmodel.DefaultAnomalyPolicy(), err
	}
	if state.AnomalyPolicy == nil {
		return obsmodel.DefaultAnomalyPolicy(), nil
	}
	p := state.AnomalyPolicy
	out := obsmodel.AnomalyPolicy{
		Enabled:             p.Enabled,
		ScanDenyThreshold:   p.ScanDenyThreshold,
		ScanWindowMinutes:   p.ScanWindowMinutes,
		TravelWindowMinutes: p.TravelWindowMinutes,
		OffHoursEnabled:     p.OffHoursEnabled,
		OffHoursTimezone:    p.OffHoursTimezone,
		WorkStartHour:       p.WorkStartHour,
		WorkEndHour:         p.WorkEndHour,
		OffHoursMBThreshold: p.OffHoursMBThreshold,
		AutoIsolateOnScan:   p.AutoIsolateOnScan,
		AutoIsolateOnTravel: p.AutoIsolateOnTravel,
	}
	_ = out.NormalizeAndValidate()
	return out, nil
}

func (r *AnomalyRepository) SaveAnomalyPolicy(ctx context.Context, p obsmodel.AnomalyPolicy) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("AnomalyRepository.SaveAnomalyPolicy must be called inside WithinPolicyTx")
	}
	state.AnomalyPolicy = &domain.AnomalyPolicy{
		Enabled:             p.Enabled,
		ScanDenyThreshold:   p.ScanDenyThreshold,
		ScanWindowMinutes:   p.ScanWindowMinutes,
		TravelWindowMinutes: p.TravelWindowMinutes,
		OffHoursEnabled:     p.OffHoursEnabled,
		OffHoursTimezone:    p.OffHoursTimezone,
		WorkStartHour:       p.WorkStartHour,
		WorkEndHour:         p.WorkEndHour,
		OffHoursMBThreshold: p.OffHoursMBThreshold,
		AutoIsolateOnScan:   p.AutoIsolateOnScan,
		AutoIsolateOnTravel: p.AutoIsolateOnTravel,
	}
	return nil
}
