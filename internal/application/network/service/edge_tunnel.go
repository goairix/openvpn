package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// ConnectorTargetSpec is the sanitized target entry pushed to an online edge connector's local allowlist.
type ConnectorTargetSpec struct {
	ServiceID  string
	Protocol   string
	TargetAddr string
}

// ConnectorLiveStatus is live runtime telemetry reported by the reverse tunnel hub.
type ConnectorLiveStatus struct {
	Online        bool
	RemoteIP      string
	Version       string
	RTTMs         int64
	ActiveStreams int
	LastSeenAt    time.Time
}

// ConnectorHubPort abstracts the live outbound reverse tunnel session hub.
type ConnectorHubPort interface {
	SyncTargets(connectorID string, targets []ConnectorTargetSpec) error
	Dial(ctx context.Context, connectorID, serviceID, protocol string) (net.Conn, error)
	Disconnect(connectorID string)
	Status(connectorID string) (ConnectorLiveStatus, bool)
	AllStatuses() map[string]ConnectorLiveStatus
}

// ResourceAccessDecision reports whether a user may access a managed resource under zero-trust policy.
type ResourceAccessDecision struct {
	Allowed        bool
	Reason         string
	ResourceName   string
	StepUpRequired bool
	StepUpActive   bool
}

// ResourceAccessPort evaluates zero-trust resource grants, conditions, and Step-Up state.
type ResourceAccessPort interface {
	CheckResourceAccess(ctx context.Context, userID, resourceID, sourceIP string) (ResourceAccessDecision, error)
}

// PublicAccessDecision reports the result of checking a controlled public tunnel service.
type PublicAccessDecision struct {
	Allowed     bool
	RateLimited bool
	Reason      string
}

type tokenBucket struct {
	tokens   float64
	lastTime time.Time
}

// EdgeTunnelService orchestrates outbound reverse tunnel connectors, L7/L4 tunnel services,
// controlled public safety guardrails, and edge access auditing.
type EdgeTunnelService struct {
	configs netrepo.NetworkConfigRepository
	tunnels netrepo.EdgeTunnelRepository
	uow     sharedport.PolicyUnitOfWork
	ids     sharedport.IDGenerator
	clock   sharedport.Clock
	hub     ConnectorHubPort
	access  ResourceAccessPort

	rlMu    sync.Mutex
	buckets map[string]*tokenBucket
}

// NewEdgeTunnelService constructs an EdgeTunnelService.
func NewEdgeTunnelService(
	configs netrepo.NetworkConfigRepository,
	tunnels netrepo.EdgeTunnelRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	hub ConnectorHubPort,
	access ResourceAccessPort,
) *EdgeTunnelService {
	return &EdgeTunnelService{
		configs: configs,
		tunnels: tunnels,
		uow:     uow,
		ids:     ids,
		clock:   clock,
		hub:     hub,
		access:  access,
		buckets: make(map[string]*tokenBucket),
	}
}

func (s *EdgeTunnelService) now() time.Time {
	if s.clock != nil {
		return s.clock.Now().UTC()
	}
	return time.Now().UTC()
}

// HashConnectorToken hashes a raw connector token with SHA-256 for storage and lookup.
func HashConnectorToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func generateConnectorToken() (raw, prefix, hash string, err error) {
	var b [24]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", "", err
	}
	raw = "gax_cn_" + hex.EncodeToString(b[:])
	prefix = raw[:15]
	hash = HashConnectorToken(raw)
	return raw, prefix, hash, nil
}

// ReadPolicy returns the global outbound tunnel safety policy.
func (s *EdgeTunnelService) ReadPolicy(ctx context.Context) (netmodel.EdgeTunnelPolicy, error) {
	return s.configs.ReadEdgeTunnelPolicy(ctx)
}

// SavePolicy updates the global outbound tunnel safety policy (including AllowPublicTunnels kill-switch).
func (s *EdgeTunnelService) SavePolicy(ctx context.Context, actorID string, policy netmodel.EdgeTunnelPolicy) (netmodel.EdgeTunnelPolicy, error) {
	if err := policy.NormalizeAndValidate(); err != nil {
		return netmodel.EdgeTunnelPolicy{}, err
	}
	action := fmt.Sprintf("edge_tunnel.policy allow_public=%t ports=%d-%d",
		policy.AllowPublicTunnels, policy.PortRangeStart, policy.PortRangeEnd)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.configs.SaveEdgeTunnelPolicy(txCtx, policy)
	})
	if err != nil {
		return netmodel.EdgeTunnelPolicy{}, wrapNetworkTxError(err)
	}
	return policy, nil
}

// ListConnectors lists all connectors enriched with live hub status.
func (s *EdgeTunnelService) ListConnectors(ctx context.Context) ([]netmodel.EdgeConnector, error) {
	items, err := s.tunnels.ListConnectors(ctx)
	if err != nil {
		return nil, err
	}
	var live map[string]ConnectorLiveStatus
	if s.hub != nil {
		live = s.hub.AllStatuses()
	}
	for i := range items {
		if st, ok := live[items[i].ID]; ok {
			items[i].Online = st.Online
			items[i].RTTMs = st.RTTMs
			items[i].ActiveStreams = st.ActiveStreams
			if st.RemoteIP != "" {
				items[i].LastRemoteIP = st.RemoteIP
			}
			if st.Version != "" {
				items[i].LastVersion = st.Version
			}
			if !st.LastSeenAt.IsZero() {
				t := st.LastSeenAt
				items[i].LastSeenAt = &t
			}
		}
	}
	return items, nil
}

// CreateConnector registers a new outbound edge connector and returns its one-time raw token.
func (s *EdgeTunnelService) CreateConnector(ctx context.Context, actorID string, req netmodel.EdgeConnector) (netmodel.IssuedEdgeConnector, error) {
	if err := req.NormalizeAndValidate(); err != nil {
		return netmodel.IssuedEdgeConnector{}, err
	}
	if req.ID == "" {
		hexID, err := s.ids.NewHex(6)
		if err != nil {
			return netmodel.IssuedEdgeConnector{}, err
		}
		req.ID = "conn-" + hexID
	} else {
		if _, exists, err := s.tunnels.GetConnector(ctx, req.ID); err != nil {
			return netmodel.IssuedEdgeConnector{}, err
		} else if exists {
			return netmodel.IssuedEdgeConnector{}, sharederr.ErrConflict.WithMessage("连接器 ID 已存在: " + req.ID)
		}
	}
	raw, prefix, hash, err := generateConnectorToken()
	if err != nil {
		return netmodel.IssuedEdgeConnector{}, err
	}
	now := s.now()
	req.TokenPrefix = prefix
	req.TokenHash = hash
	req.Enabled = true
	req.CreatedAt = now
	req.UpdatedAt = now

	if err := s.tunnels.SaveConnector(ctx, req); err != nil {
		return netmodel.IssuedEdgeConnector{}, err
	}
	_ = s.configs.RecordAudit(ctx, actorID, "edge_connector.create id="+req.ID+" name="+req.Name)
	return netmodel.IssuedEdgeConnector{Connector: req, Token: raw}, nil
}

// RotateConnectorToken issues a new raw token, invalidates the previous hash, and disconnects the live session.
func (s *EdgeTunnelService) RotateConnectorToken(ctx context.Context, actorID, id string) (netmodel.IssuedEdgeConnector, error) {
	conn, ok, err := s.tunnels.GetConnector(ctx, id)
	if err != nil {
		return netmodel.IssuedEdgeConnector{}, err
	}
	if !ok {
		return netmodel.IssuedEdgeConnector{}, sharederr.ErrNotFound.WithMessage("未找到指定连接器")
	}
	raw, prefix, hash, err := generateConnectorToken()
	if err != nil {
		return netmodel.IssuedEdgeConnector{}, err
	}
	now := s.now()
	if err := s.tunnels.RotateConnectorToken(ctx, id, prefix, hash, now); err != nil {
		return netmodel.IssuedEdgeConnector{}, err
	}
	if s.hub != nil {
		s.hub.Disconnect(id)
	}
	conn.TokenPrefix = prefix
	conn.TokenHash = hash
	conn.UpdatedAt = now
	_ = s.configs.RecordAudit(ctx, actorID, "edge_connector.rotate_token id="+id)
	return netmodel.IssuedEdgeConnector{Connector: conn, Token: raw}, nil
}

// DeleteConnector deletes an edge connector after verifying no tunnel services or SNI routes still reference it.
func (s *EdgeTunnelService) DeleteConnector(ctx context.Context, actorID, id string) error {
	services, err := s.tunnels.ListTunnelServices(ctx)
	if err != nil {
		return err
	}
	for _, svc := range services {
		if svc.ConnectorID == id {
			return sharederr.ErrConflict.WithMessage("该连接器仍绑定了穿透服务，请先删除对应服务")
		}
	}
	if sniRoutes, err := s.configs.ListSNIRoutes(ctx); err == nil {
		for _, rt := range sniRoutes {
			if rt.TargetKind == netmodel.SNITargetConnector && rt.ConnectorID == id {
				return sharederr.ErrConflict.WithMessage("该连接器仍被 443 SNI 透传路由引用，请先解绑对应路由")
			}
		}
	}
	if err := s.tunnels.DeleteConnector(ctx, id); err != nil {
		return err
	}
	if s.hub != nil {
		s.hub.Disconnect(id)
	}
	_ = s.configs.RecordAudit(ctx, actorID, "edge_connector.delete id="+id)
	return nil
}

// VerifyConnectorToken validates a raw gax_cn_* token without mutating connector telemetry.
func (s *EdgeTunnelService) VerifyConnectorToken(ctx context.Context, rawToken string) (netmodel.EdgeConnector, bool, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, "gax_cn_") {
		return netmodel.EdgeConnector{}, false, nil
	}
	wantHash := HashConnectorToken(rawToken)
	conn, found, err := s.tunnels.LookupConnectorByTokenHash(ctx, wantHash)
	if err != nil {
		return netmodel.EdgeConnector{}, false, err
	}
	if !found || !conn.Enabled || subtle.ConstantTimeCompare([]byte(conn.TokenHash), []byte(wantHash)) != 1 {
		return netmodel.EdgeConnector{}, false, nil
	}
	return conn, true, nil
}

// AuthenticateConnector verifies a raw gax_cn_* token and returns the connector and its active target allowlist.
func (s *EdgeTunnelService) AuthenticateConnector(ctx context.Context, rawToken, remoteIP, version string) (netmodel.EdgeConnector, []ConnectorTargetSpec, error) {
	conn, ok, err := s.VerifyConnectorToken(ctx, rawToken)
	if err != nil {
		return netmodel.EdgeConnector{}, nil, err
	}
	if !ok {
		return netmodel.EdgeConnector{}, nil, sharederr.ErrUnauthorized.WithMessage("连接器令牌无效或已停用")
	}
	_ = s.tunnels.TouchConnectorTelemetry(ctx, conn.ID, remoteIP, version, s.now())
	targets, err := s.TargetsForConnector(ctx, conn.ID)
	if err != nil {
		return netmodel.EdgeConnector{}, nil, err
	}
	return conn, targets, nil
}

// SyncConnectorTargets pushes the latest compiled target allowlist to connectorID if online.
func (s *EdgeTunnelService) SyncConnectorTargets(ctx context.Context, connectorID string) {
	if s.hub == nil || strings.TrimSpace(connectorID) == "" {
		return
	}
	if targets, err := s.TargetsForConnector(ctx, connectorID); err == nil {
		_ = s.hub.SyncTargets(connectorID, targets)
	}
}

// TargetsForConnector compiles the current enabled target allowlist for one connector.
func (s *EdgeTunnelService) TargetsForConnector(ctx context.Context, connectorID string) ([]ConnectorTargetSpec, error) {
	services, err := s.tunnels.ListTunnelServices(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ConnectorTargetSpec, 0)
	for _, svc := range services {
		if svc.Enabled && svc.ConnectorID == connectorID {
			out = append(out, ConnectorTargetSpec{
				ServiceID:  svc.ID,
				Protocol:   svc.Protocol,
				TargetAddr: svc.LocalTarget,
			})
		}
	}
	// Also include enabled SNI passthrough routes targeting this connector.
	if sniRoutes, err := s.configs.ListSNIRoutes(ctx); err == nil {
		for _, rt := range sniRoutes {
			if rt.Enabled && rt.TargetKind == netmodel.SNITargetConnector && rt.ConnectorID == connectorID {
				out = append(out, ConnectorTargetSpec{
					ServiceID:  rt.ID,
					Protocol:   netmodel.TunnelProtoTCP,
					TargetAddr: rt.TargetAddr,
				})
			}
		}
	}
	return out, nil
}

// ListServices lists all configured reverse tunnel services.
func (s *EdgeTunnelService) ListServices(ctx context.Context) ([]netmodel.TunnelService, error) {
	return s.tunnels.ListTunnelServices(ctx)
}

// GetService fetches one tunnel service by ID.
func (s *EdgeTunnelService) GetService(ctx context.Context, id string) (netmodel.TunnelService, bool, error) {
	return s.tunnels.GetTunnelService(ctx, id)
}

// FindServiceByPublicHost resolves an L7 tunnel service by its dedicated PublicHost.
func (s *EdgeTunnelService) FindServiceByPublicHost(ctx context.Context, host string) (netmodel.TunnelService, bool, error) {
	return s.tunnels.FindTunnelServiceByPublicHost(ctx, host)
}

// SaveService validates and persists a TunnelService, then pushes updated target allowlists to the live connector.
func (s *EdgeTunnelService) SaveService(ctx context.Context, actorID string, svc netmodel.TunnelService) (netmodel.TunnelService, error) {
	policy, err := s.configs.ReadEdgeTunnelPolicy(ctx)
	if err != nil {
		return netmodel.TunnelService{}, err
	}
	if err := svc.NormalizeAndValidate(policy); err != nil {
		return netmodel.TunnelService{}, err
	}
	if _, ok, err := s.tunnels.GetConnector(ctx, svc.ConnectorID); err != nil {
		return netmodel.TunnelService{}, err
	} else if !ok {
		return netmodel.TunnelService{}, sharederr.ErrNotFound.WithMessage("未找到指定的所属连接器")
	}
	if svc.PublicHost != "" {
		if conflict, err := s.configs.HasPublicHostConflict(ctx, svc.PublicHost); err != nil {
			return netmodel.TunnelService{}, err
		} else if conflict != "" {
			return netmodel.TunnelService{}, sharederr.ErrConflict.WithMessage("公网域名与 " + conflict + " 冲突: " + svc.PublicHost)
		}
	}
	if svc.AccessMode == netmodel.TunnelAccessZeroTrust && svc.ResourceID != "" {
		if ok, err := s.configs.HasResource(ctx, svc.ResourceID); err != nil {
			return netmodel.TunnelService{}, err
		} else if !ok {
			return netmodel.TunnelService{}, sharederr.ErrNotFound.WithMessage("未找到绑定的零信任受管资源: " + svc.ResourceID)
		}
	}

	existing, err := s.tunnels.ListTunnelServices(ctx)
	if err != nil {
		return netmodel.TunnelService{}, err
	}
	var prevConnectorID string
	for _, item := range existing {
		if item.ID == svc.ID {
			svc.CreatedAt = item.CreatedAt
			prevConnectorID = item.ConnectorID
			continue
		}
		if svc.PublicHost != "" && strings.EqualFold(item.PublicHost, svc.PublicHost) {
			return netmodel.TunnelService{}, sharederr.ErrConflict.WithMessage("公网域名已被其他穿透服务占用: " + svc.PublicHost)
		}
		if svc.ListenPort != 0 && item.ListenPort == svc.ListenPort && item.Protocol == svc.Protocol {
			return netmodel.TunnelService{}, sharederr.ErrConflict.WithMessage(fmt.Sprintf("受控端口 %d/%s 已被占用", svc.ListenPort, svc.Protocol))
		}
	}
	if svc.ID == "" {
		hexID, err := s.ids.NewHex(6)
		if err != nil {
			return netmodel.TunnelService{}, err
		}
		svc.ID = "svc-" + hexID
	}
	if err := s.tunnels.SaveTunnelService(ctx, svc); err != nil {
		return netmodel.TunnelService{}, err
	}
	s.SyncConnectorTargets(ctx, svc.ConnectorID)
	if prevConnectorID != "" && prevConnectorID != svc.ConnectorID {
		s.SyncConnectorTargets(ctx, prevConnectorID)
	}
	_ = s.configs.RecordAudit(ctx, actorID, fmt.Sprintf("edge_tunnel_service.save id=%s proto=%s mode=%s", svc.ID, svc.Protocol, svc.AccessMode))
	return svc, nil
}

// DeleteService removes a TunnelService and immediately revokes its target from the live connector allowlist.
func (s *EdgeTunnelService) DeleteService(ctx context.Context, actorID, id string) error {
	existing, found, err := s.tunnels.GetTunnelService(ctx, id)
	if err != nil {
		return err
	}
	if !found {
		return sharederr.ErrNotFound.WithMessage("未找到指定穿透服务")
	}
	if err := s.tunnels.DeleteTunnelService(ctx, id); err != nil {
		return err
	}
	if s.hub != nil {
		if targets, err := s.TargetsForConnector(ctx, existing.ConnectorID); err == nil {
			_ = s.hub.SyncTargets(existing.ConnectorID, targets)
		}
	}
	_ = s.configs.RecordAudit(ctx, actorID, "edge_tunnel_service.delete id="+id)
	return nil
}

// EvaluatePublicAccess enforces the global AllowPublicTunnels kill-switch, service enabled/expiry,
// source IP CIDR allowlist, and per-IP token bucket rate limiting for controlled public tunnel services.
func (s *EdgeTunnelService) EvaluatePublicAccess(ctx context.Context, svc netmodel.TunnelService, sourceIP string) (PublicAccessDecision, error) {
	if !svc.Enabled {
		return PublicAccessDecision{Allowed: false, Reason: "穿透服务已停用"}, nil
	}
	if svc.AccessMode != netmodel.TunnelAccessPublic {
		return PublicAccessDecision{Allowed: false, Reason: "该服务未开启公开模式"}, nil
	}
	policy, err := s.configs.ReadEdgeTunnelPolicy(ctx)
	if err != nil {
		return PublicAccessDecision{}, err
	}
	if !policy.AllowPublicTunnels {
		return PublicAccessDecision{Allowed: false, Reason: "平台全局公开穿透开关已关闭"}, nil
	}
	now := s.now()
	if svc.ExpiresAt != nil && !svc.ExpiresAt.IsZero() && now.After(*svc.ExpiresAt) {
		return PublicAccessDecision{Allowed: false, Reason: "公开穿透服务已超过有效截止时间"}, nil
	}
	if len(svc.AllowedSourceCIDRs) > 0 && !matchSourceCIDRs(sourceIP, svc.AllowedSourceCIDRs) {
		return PublicAccessDecision{Allowed: false, Reason: "来源 IP 不在允许的公开访问白名单内"}, nil
	}
	if svc.RateLimitRPS > 0 {
		burst := svc.RateLimitBurst
		if burst <= 0 {
			burst = svc.RateLimitRPS * 2
		}
		if !s.allowRate(svc.ID, sourceIP, svc.RateLimitRPS, burst, now) {
			return PublicAccessDecision{Allowed: false, RateLimited: true, Reason: "触发公开穿透每 IP 速率限制"}, nil
		}
	}
	return PublicAccessDecision{Allowed: true}, nil
}

func (s *EdgeTunnelService) allowRate(serviceID, sourceIP string, rps, burst int, now time.Time) bool {
	key := serviceID + "|" + sourceIP
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	if len(s.buckets) > 8192 {
		// Evict stale entries older than 5 minutes to bound memory.
		for k, b := range s.buckets {
			if now.Sub(b.lastTime) > 5*time.Minute {
				delete(s.buckets, k)
			}
		}
	}
	b, ok := s.buckets[key]
	if !ok {
		s.buckets[key] = &tokenBucket{tokens: float64(burst - 1), lastTime: now}
		return true
	}
	elapsed := now.Sub(b.lastTime).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * float64(rps)
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.lastTime = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func matchSourceCIDRs(sourceIP string, cidrs []string) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(sourceIP))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, raw := range cidrs {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

// EvaluateZeroTrustAccess enforces zero-trust resource grants, expiry, source CIDRs, conditions, and Step-Up.
func (s *EdgeTunnelService) EvaluateZeroTrustAccess(ctx context.Context, svc netmodel.TunnelService, userID, sourceIP string) (ResourceAccessDecision, error) {
	if !svc.Enabled {
		return ResourceAccessDecision{Allowed: false, Reason: "穿透服务已停用"}, nil
	}
	if svc.AccessMode != netmodel.TunnelAccessZeroTrust || svc.ResourceID == "" {
		return ResourceAccessDecision{Allowed: false, Reason: "服务未绑定零信任受管资源"}, nil
	}
	if svc.ExpiresAt != nil && !svc.ExpiresAt.IsZero() && s.now().After(*svc.ExpiresAt) {
		return ResourceAccessDecision{Allowed: false, Reason: "穿透服务已超过有效截止时间"}, nil
	}
	if len(svc.AllowedSourceCIDRs) > 0 && !matchSourceCIDRs(sourceIP, svc.AllowedSourceCIDRs) {
		return ResourceAccessDecision{Allowed: false, Reason: "来源 IP 不在允许访问白名单内"}, nil
	}
	if s.access == nil {
		return ResourceAccessDecision{Allowed: false, Reason: "零信任授权引擎未就绪"}, nil
	}
	return s.access.CheckResourceAccess(ctx, userID, svc.ResourceID, sourceIP)
}

// ListPersonalTunnels returns sanitized L4/L7 reverse tunnel services accessible to userID.
func (s *EdgeTunnelService) ListPersonalTunnels(ctx context.Context, userID, sourceIP string) ([]netmodel.PersonalTunnelService, error) {
	services, err := s.tunnels.ListTunnelServices(ctx)
	if err != nil {
		return nil, err
	}
	var live map[string]ConnectorLiveStatus
	if s.hub != nil {
		live = s.hub.AllStatuses()
	}
	out := make([]netmodel.PersonalTunnelService, 0)
	for _, svc := range services {
		if !svc.Enabled || svc.AccessMode != netmodel.TunnelAccessZeroTrust {
			continue
		}
		dec, err := s.EvaluateZeroTrustAccess(ctx, svc, userID, sourceIP)
		if err != nil || (!dec.Allowed && !dec.StepUpRequired) {
			continue
		}
		item := netmodel.PersonalTunnelService{
			ID:              svc.ID,
			Name:            svc.Name,
			Protocol:        svc.Protocol,
			ResourceID:      svc.ResourceID,
			ResourceName:    dec.ResourceName,
			PublicHost:      svc.PublicHost,
			ConnectorOnline: live[svc.ConnectorID].Online,
			StepUpRequired:  dec.StepUpRequired,
			StepUpActive:    dec.StepUpActive,
			Description:     svc.Description,
		}
		if svc.IsL7() && svc.PublicHost != "" {
			item.LaunchURL = "https://" + svc.PublicHost
		} else if !svc.IsL7() {
			item.ForwardCommand = fmt.Sprintf("openvpn-sync forward -listen 127.0.0.1:18080 %s", svc.ID)
		}
		out = append(out, item)
	}
	return out, nil
}

// DialService opens a multiplexed stream to svc through its online edge connector.
func (s *EdgeTunnelService) DialService(ctx context.Context, svc netmodel.TunnelService) (net.Conn, error) {
	if s.hub == nil {
		return nil, neterr.ErrForbidden.WithMessage("反向穿透引擎未就绪")
	}
	return s.hub.Dial(ctx, svc.ConnectorID, svc.ID, svc.Protocol)
}

// RecordAccessLog appends an edge tunnel or managed proxy audit record.
func (s *EdgeTunnelService) RecordAccessLog(ctx context.Context, rec netmodel.EdgeAccessLog) {
	_ = s.tunnels.InsertEdgeAccessLog(ctx, rec)
}

// ListAccessLogs queries recent edge access logs.
func (s *EdgeTunnelService) ListAccessLogs(ctx context.Context, filter netmodel.EdgeAccessLogFilter) ([]netmodel.EdgeAccessLog, error) {
	return s.tunnels.ListEdgeAccessLogs(ctx, filter)
}
