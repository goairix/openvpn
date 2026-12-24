package service

import (
	"context"
	"fmt"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// QoSService manages per-user/device VPN bandwidth shaping configuration.
type QoSService struct {
	repo netrepo.NetworkConfigRepository
	uow  sharedport.PolicyUnitOfWork
}

// NewQoSService constructs a QoSService.
func NewQoSService(repo netrepo.NetworkConfigRepository, uow sharedport.PolicyUnitOfWork) *QoSService {
	return &QoSService{repo: repo, uow: uow}
}

// Read returns the current QoS policy.
func (s *QoSService) Read(ctx context.Context) (netmodel.QoSPolicy, error) {
	return s.repo.ReadQoS(ctx)
}

// Save validates and persists the QoS policy inside an atomic policy transaction.
func (s *QoSService) Save(ctx context.Context, actorID string, policy netmodel.QoSPolicy) error {
	if err := policy.NormalizeAndValidate(); err != nil {
		return err
	}
	var defDown, defUp uint32
	if policy.DefaultLimit != nil {
		defDown, defUp = policy.DefaultLimit.DownlinkKbps, policy.DefaultLimit.UplinkKbps
	}
	action := fmt.Sprintf("qos.configure enabled=%t default_down=%d default_up=%d overrides=%d",
		policy.Enabled, defDown, defUp, len(policy.UserOverrides))
	return s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveQoS(txCtx, policy)
	})
}
