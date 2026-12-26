package network

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/egressproxy"
)

// ManagedProxyAuthorizer connects egressproxy.Server to platform API tokens, resource policy simulation,
// outbound reverse tunnel connectors, and controlled Exit Node policies.
type ManagedProxyAuthorizer struct {
	Tokens  *authapp.APITokenService
	Sim     *accessapp.SimulateService
	Tunnels *netapp.EdgeTunnelService
	Configs netrepo.NetworkConfigRepository
}

var _ egressproxy.Authorizer = (*ManagedProxyAuthorizer)(nil)

func (a *ManagedProxyAuthorizer) Authorize(
	ctx context.Context,
	cred egressproxy.Credential,
	host string,
	port uint16,
	resolvedIPs []netip.Addr,
	sourceIP string,
) (egressproxy.Decision, error) {
	cfg, err := a.Configs.ReadManagedProxy(ctx)
	if err != nil {
		return egressproxy.Decision{}, err
	}
	sess, kind, ok, err := a.Tokens.AuthenticateBearer(ctx, cred.Secret, sourceIP)
	if err != nil {
		return egressproxy.Decision{}, err
	}
	if !ok {
		return egressproxy.Decision{Authenticated: false, Allowed: false, Reason: "无效或已过期的代理令牌"}, nil
	}
	if kind == authmodel.TokenKindPersonalSync && !cfg.AllowPersonalToken {
		return egressproxy.Decision{Authenticated: false, Allowed: false, Actor: sess.User.Username, Reason: "平台未启用个人同步令牌代理鉴权"}, nil
	}
	if kind == authmodel.TokenKindServiceAccount && !cfg.AllowServiceToken {
		return egressproxy.Decision{Authenticated: false, Allowed: false, Actor: sess.User.Username, Reason: "平台未启用服务账号令牌代理鉴权"}, nil
	}

	actor := sess.User.Username
	if kind == authmodel.TokenKindPersonalSync {
		// 1. Check matching zero_trust outbound connector TunnelService by LocalTarget host:port.
		if a.Tunnels != nil {
			wantTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))
			if svcs, err := a.Tunnels.ListServices(ctx); err == nil {
				for _, svc := range svcs {
					if !svc.Enabled || svc.AccessMode != netmodel.TunnelAccessZeroTrust {
						continue
					}
					if strings.EqualFold(strings.TrimSpace(svc.LocalTarget), wantTarget) {
						dec, err := a.Tunnels.EvaluateZeroTrustAccess(ctx, svc, sess.User.ID, sourceIP)
						if err == nil && dec.Allowed {
							return egressproxy.Decision{
								Authenticated:  true,
								Allowed:        true,
								Actor:          actor,
								AllowPrivate:   true,
								ViaConnectorID: svc.ConnectorID,
								ViaServiceID:   svc.ID,
								Reason:         "命中穿透资源授权 (" + svc.ID + ")",
							}, nil
						}
					}
				}
			}
		}

		// 2. Check private/managed resource authorization via SimulateService for every resolved IP.
		if a.Sim != nil && len(resolvedIPs) > 0 {
			allMatched := true
			for _, ip := range resolvedIPs {
				simRes, simErr := a.Sim.Simulate(ctx, command.SimulatePolicyCommand{
					UserID:        sess.User.ID,
					TargetIP:      ip.String(),
					Protocol:      "tcp",
					Port:          port,
					SourceIP:      sourceIP,
					CallerIsSuper: true,
				})
				if simErr != nil || !simRes.Allowed {
					allMatched = false
					break
				}
			}
			if allMatched {
				return egressproxy.Decision{
					Authenticated: true,
					Allowed:       true,
					Actor:         actor,
					AllowPrivate:  true,
					Reason:        "命中已授权内网资源策略",
				}, nil
			}
		}

		// 3. Fallback: controlled public ExitNode (AllowPrivate=false -> private escape guard enforced by egressproxy).
		exitCfg, err := a.Configs.ReadExitNode(ctx)
		if err == nil && exitCfg.Enabled && slices.Contains(exitCfg.AllowedUsers, sess.User.ID) {
			return egressproxy.Decision{
				Authenticated: true,
				Allowed:       true,
				Actor:         actor,
				AllowPrivate:  false,
				Reason:        "命中受控公网出口节点策略",
			}, nil
		}
		return egressproxy.Decision{
			Authenticated: true,
			Allowed:       false,
			Actor:         actor,
			Reason:        "策略拒绝：未命中已授权资源或公网出口白名单",
		}, nil
	}

	// Service Account token: controlled public egress only (AllowPrivate=false strictly blocks private RFC 1918 escape).
	exitCfg, err := a.Configs.ReadExitNode(ctx)
	if err == nil && exitCfg.Enabled {
		return egressproxy.Decision{
			Authenticated: true,
			Allowed:       true,
			Actor:         actor,
			AllowPrivate:  false,
			Reason:        "服务账号公网出口放行（私网隔离保护）",
		}, nil
	}
	return egressproxy.Decision{
		Authenticated: true,
		Allowed:       false,
		Actor:         actor,
		Reason:        "策略拒绝：未开启公网出口节点",
	}, nil
}
