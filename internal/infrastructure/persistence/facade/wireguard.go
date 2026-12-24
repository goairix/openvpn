package facade

import (
	"context"
	"fmt"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// SaveWireGuard commits configuration, desired policy and audit through the existing repository.
func (s *Service) SaveWireGuard(ctx context.Context, actor string, config domain.WireGuardConfig) error {
	if config.MTU == 0 {
		config.MTU = 1420
	}
	config.NormalizeSplitDNS()
	return s.Update(ctx, actor, "wireguard.configure", func(st *domain.State) error {
		if !st.User(actor).Can(domain.ModuleWireGuard) {
			return domain.ErrForbidden
		}
		if st.WireGuard != nil && st.WireGuard.TunnelNetwork != config.TunnelNetwork {
			for _, n := range st.Sites {
				if n.TunnelAddress.IsValid() {
					return fmt.Errorf("请先删除节点并释放预约地址再修改地址池")
				}
			}
			for _, d := range st.Devices {
				if d.Protocol == domain.ProtocolWireGuard && !d.Revoked {
					return fmt.Errorf("请先吊销 WireGuard 凭证再修改地址池")
				}
			}
		}
		st.WireGuard = &config
		return nil
	})
}
