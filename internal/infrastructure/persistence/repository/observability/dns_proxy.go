package observability

import (
	"context"
	"errors"
	"slices"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// DNSLogRepository persists gateway DNS proxy config in statedoc and DNS query audit logs in SQL.
type DNSLogRepository struct {
	db        *store.Store
	committer *uow.PolicyCommitter
}

var _ obsrepo.DNSLogRepository = (*DNSLogRepository)(nil)

// NewDNSLogRepository constructs a DNSLogRepository.
func NewDNSLogRepository(db *store.Store, committer *uow.PolicyCommitter) *DNSLogRepository {
	return &DNSLogRepository{db: db, committer: committer}
}

func (r *DNSLogRepository) ReadDNSProxyConfig(ctx context.Context) (obsmodel.DNSProxyConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return obsmodel.DNSProxyConfig{}, err
	}
	cfg := obsmodel.DNSProxyConfig{
		ListenPort:           obsmodel.DefaultDNSProxyPort,
		Upstreams:            []string{},
		PrivateDomains:       []string{},
		EnforceAuthorization: true,
		RetentionDays:        obsmodel.DefaultDNSLogRetentionDays,
	}
	if state.DNSProxy != nil {
		cfg.Enabled = state.DNSProxy.Enabled
		if state.DNSProxy.ListenPort != 0 {
			cfg.ListenPort = state.DNSProxy.ListenPort
		}
		if len(state.DNSProxy.Upstreams) > 0 {
			cfg.Upstreams = slices.Clone(state.DNSProxy.Upstreams)
		}
		if len(state.DNSProxy.PrivateDomains) > 0 {
			cfg.PrivateDomains = slices.Clone(state.DNSProxy.PrivateDomains)
		}
		cfg.EnforceAuthorization = state.DNSProxy.EnforceAuthorization
		if state.DNSProxy.RetentionDays > 0 {
			cfg.RetentionDays = state.DNSProxy.RetentionDays
		}
	}
	return cfg, nil
}

func (r *DNSLogRepository) SaveDNSProxyConfig(ctx context.Context, cfg obsmodel.DNSProxyConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("DNSLogRepository.SaveDNSProxyConfig must be called inside WithinPolicyTx")
	}
	state.DNSProxy = &domain.DNSProxyConfig{
		Enabled:              cfg.Enabled,
		ListenPort:           cfg.ListenPort,
		Upstreams:            slices.Clone(cfg.Upstreams),
		PrivateDomains:       slices.Clone(cfg.PrivateDomains),
		EnforceAuthorization: cfg.EnforceAuthorization,
		RetentionDays:        cfg.RetentionDays,
	}
	return nil
}

func (r *DNSLogRepository) UpsertDNSLogs(ctx context.Context, records []obsmodel.DNSQueryLogRecord) error {
	return r.db.UpsertDNSLogs(ctx, records)
}

func (r *DNSLogRepository) QueryDNSLogs(ctx context.Context, filter obsmodel.DNSQueryLogFilter) (obsmodel.DNSQueryLogPage, error) {
	return r.db.QueryDNSLogs(ctx, filter)
}

func (r *DNSLogRepository) PurgeOldDNSLogs(ctx context.Context, before time.Time) error {
	return r.db.PurgeOldDNSLogs(ctx, before)
}

func (r *DNSLogRepository) DeviceOwnersByTunnelIP(ctx context.Context) (map[string]obsmodel.FlowDeviceOwner, error) {
	return (&FlowLogRepository{db: r.db, committer: r.committer}).DeviceOwnersByTunnelIP(ctx)
}
