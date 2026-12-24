package access

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// FQDNRepository combines SQL fqdn_resolutions storage with statedoc FQDNConfig access.
type FQDNRepository struct {
	db        *store.Store
	committer *uow.PolicyCommitter
}

var _ accessrepo.FQDNRepository = (*FQDNRepository)(nil)

// NewFQDNRepository constructs an FQDNRepository.
func NewFQDNRepository(db *store.Store, committer *uow.PolicyCommitter) *FQDNRepository {
	return &FQDNRepository{db: db, committer: committer}
}

func (r *FQDNRepository) LoadActiveResolutions(ctx context.Context, now time.Time) ([]accessmodel.FQDNResolution, error) {
	return r.db.LoadActiveFQDNResolutions(ctx, now)
}

func (r *FQDNRepository) UpsertResolutions(ctx context.Context, dom string, ips []netip.Addr, resolvedAt, graceUntil time.Time) error {
	return r.db.UpsertFQDNResolutions(ctx, dom, ips, resolvedAt, graceUntil)
}

func (r *FQDNRepository) PruneExpiredResolutions(ctx context.Context, now time.Time) error {
	return r.db.PruneExpiredFQDNResolutions(ctx, now)
}

func (r *FQDNRepository) ReadFQDNConfig(ctx context.Context) (accessmodel.FQDNConfig, []string, []netip.Prefix, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.FQDNConfig{}, nil, nil, err
	}
	var cfg accessmodel.FQDNConfig
	if state.FQDN != nil {
		cfg = accessmodel.FQDNConfig{
			DNSServers:             slices.Clone(state.FQDN.DNSServers),
			RefreshIntervalSeconds: state.FQDN.RefreshIntervalSeconds,
			GraceSeconds:           state.FQDN.GraceSeconds,
			EnableIPv6:             state.FQDN.EnableIPv6,
		}
	}
	domainSet := make([]string, 0)
	for _, list := range state.ResourceDomains {
		for _, d := range list {
			if !slices.Contains(domainSet, d) {
				domainSet = append(domainSet, d)
			}
		}
	}
	slices.Sort(domainSet)
	var pools []netip.Prefix
	if state.Instance != nil {
		if state.Instance.TunnelNetwork.IsValid() {
			pools = append(pools, state.Instance.TunnelNetwork)
		}
		if state.Instance.TunnelNetworkV6.IsValid() {
			pools = append(pools, state.Instance.TunnelNetworkV6)
		}
	}
	if state.WireGuard != nil {
		if state.WireGuard.TunnelNetwork.IsValid() {
			pools = append(pools, state.WireGuard.TunnelNetwork)
		}
		if state.WireGuard.TunnelNetworkV6.IsValid() {
			pools = append(pools, state.WireGuard.TunnelNetworkV6)
		}
	}
	return cfg, domainSet, pools, nil
}

func (r *FQDNRepository) SaveFQDNConfig(ctx context.Context, cfg accessmodel.FQDNConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("FQDNRepository.SaveFQDNConfig must be called inside WithinPolicyTx")
	}
	if len(cfg.DNSServers) == 0 && cfg.RefreshIntervalSeconds == 0 && cfg.GraceSeconds == 0 && !cfg.EnableIPv6 {
		state.FQDN = nil
		return nil
	}
	state.FQDN = &domain.FQDNConfig{
		DNSServers:             slices.Clone(cfg.DNSServers),
		RefreshIntervalSeconds: cfg.RefreshIntervalSeconds,
		GraceSeconds:           cfg.GraceSeconds,
		EnableIPv6:             cfg.EnableIPv6,
	}
	return nil
}
