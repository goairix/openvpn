package observability

import (
	"context"
	"errors"
	"slices"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// SyslogRepository persists SyslogConfig inside the atomic statedoc state.
type SyslogRepository struct {
	committer *uow.PolicyCommitter
}

var _ obsrepo.SyslogRepository = (*SyslogRepository)(nil)

// NewSyslogRepository constructs a SyslogRepository.
func NewSyslogRepository(committer *uow.PolicyCommitter) *SyslogRepository {
	return &SyslogRepository{committer: committer}
}

func (r *SyslogRepository) ReadSyslogConfig(ctx context.Context) (obsmodel.SyslogConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return obsmodel.SyslogConfig{}, err
	}
	if state.Syslog == nil {
		return obsmodel.SyslogConfig{
			Protocol:   "tls",
			Port:       6514,
			Facility:   16,
			AppName:    "openvpn-admin",
			Categories: []string{obsmodel.SyslogCategoryAudit, obsmodel.SyslogCategoryAnomaly, obsmodel.SyslogCategoryAlert},
		}, nil
	}
	return obsmodel.SyslogConfig{
		Enabled:            state.Syslog.Enabled,
		Protocol:           state.Syslog.Protocol,
		Host:               state.Syslog.Host,
		Port:               state.Syslog.Port,
		Facility:           state.Syslog.Facility,
		AppName:            state.Syslog.AppName,
		TLSServerName:      state.Syslog.TLSServerName,
		CACertPEM:          state.Syslog.CACertPEM,
		InsecureSkipVerify: state.Syslog.InsecureSkipVerify,
		Categories:         slices.Clone(state.Syslog.Categories),
	}, nil
}

func (r *SyslogRepository) SaveSyslogConfig(ctx context.Context, cfg obsmodel.SyslogConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("SyslogRepository.SaveSyslogConfig must be called inside WithinPolicyTx")
	}
	state.Syslog = &domain.SyslogConfig{
		Enabled:            cfg.Enabled,
		Protocol:           cfg.Protocol,
		Host:               cfg.Host,
		Port:               cfg.Port,
		Facility:           cfg.Facility,
		AppName:            cfg.AppName,
		TLSServerName:      cfg.TLSServerName,
		CACertPEM:          cfg.CACertPEM,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		Categories:         slices.Clone(cfg.Categories),
	}
	return nil
}
