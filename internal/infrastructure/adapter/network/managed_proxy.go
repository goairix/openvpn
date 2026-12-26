package network

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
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

var (
	_ egressproxy.Authorizer       = (*ManagedProxyAuthorizer)(nil)
	_ egressproxy.PreAuthenticator = (*ManagedProxyAuthorizer)(nil)
)

// Authenticate validates proxy credentials during SOCKS5 RFC 1929 subnegotiation without leaking target/DNS state.
func (a *ManagedProxyAuthorizer) Authenticate(ctx context.Context, cred egressproxy.Credential, sourceIP string) (string, bool, string, error) {
	cfg, err := a.Configs.ReadManagedProxy(ctx)
	if err != nil {
		return "", false, "读取代理配置失败", err
	}
	sess, kind, ok, err := a.Tokens.AuthenticateBearer(ctx, cred.Secret, sourceIP)
	if err != nil {
		return "", false, "鉴权错误", err
	}
	if !ok {
		return "", false, "无效或已过期的代理令牌", nil
	}
	if kind == authmodel.TokenKindPersonalSync && !cfg.AllowPersonalToken {
		return sess.User.Username, false, "平台未启用个人同步令牌代理鉴权", nil
	}
	if kind == authmodel.TokenKindServiceAccount && !cfg.AllowServiceToken {
		return sess.User.Username, false, "平台未启用服务账号令牌代理鉴权", nil
	}
	return sess.User.Username, true, "", nil
}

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
		// 1. Check matching zero_trust TCP/HTTP(S) outbound connector TunnelService by LocalTarget host:port.
		if a.Tunnels != nil {
			wantTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))
			if svcs, err := a.Tunnels.ListServices(ctx); err == nil {
				for _, svc := range svcs {
					if !svc.Enabled || svc.AccessMode != netmodel.TunnelAccessZeroTrust || svc.Protocol == netmodel.TunnelProtoUDP {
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

		// 3. Fallback: controlled public ExitNode (user, descendant departments, or groups).
		if exitAllowed, err := a.Configs.CanUserUseExitNode(ctx, sess.User.ID); err == nil && exitAllowed {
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

	// Service Account token: require non-ReadOnly token with explicit VPN or Resources module scope,
	// and restrict strictly to controlled public egress (AllowPrivate=false).
	if sess.ReadOnly || (!sess.User.Can(idmodel.ModuleVPN) && !sess.User.Can(idmodel.ModuleResources)) {
		return egressproxy.Decision{
			Authenticated: true,
			Allowed:       false,
			Actor:         actor,
			Reason:        "策略拒绝：只读或无 VPN/资源 模块授权的服务账号不可使用托管代理",
		}, nil
	}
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
