package service

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// GatewayTransportFactory constructs mTLS transports and signs isolated management-plane certificates.
type GatewayTransportFactory interface {
	GenerateManagementPKI() (caCert, caKey, clientCert, clientKey []byte, err error)
	IssueGatewayServerCert(caCert, caKey []byte, gatewayID string, hosts []string) (certPEM, keyPEM []byte, fp string, expiresAt time.Time, err error)
	BuildMTLS(endpoint string, caCertPEM, clientCertPEM, clientKeyPEM []byte) (gwport.GatewayTransport, error)
	AllowedClientCN() string
}

// ClusterAlertEmitter emits webhook notifications when a registered gateway node goes offline.
type ClusterAlertEmitter interface {
	NotifyGatewayNodeOffline(ctx context.Context, gatewayID, name, detail string)
}

// ClusterAuditRecorder appends audit events for gateway cluster mutations.
type ClusterAuditRecorder interface {
	RecordAudit(ctx context.Context, actor, action string) error
}

// GatewayTarget binds one registered gateway node to its resolved transport client.
type GatewayTarget struct {
	Node      gwmodel.GatewayNode
	Transport gwport.GatewayTransport
	Err       error
}

// EdgeMuxGatewayEndpoint describes one online gateway started with --edge-listen for edge 443 SNI muxing.
type EdgeMuxGatewayEndpoint struct {
	GatewayID  string
	Name       string
	ListenAddr string
}

type cachedTransport struct {
	endpoint    string
	fingerprint string
	transport   gwport.GatewayTransport
}

// GatewayClusterService manages gateway groups, remote mTLS gateway enrollment, health probing, and transport caching.
type GatewayClusterService struct {
	repo             gwrepo.ClusterRepository
	uow              sharedport.PolicyUnitOfWork
	cipher           sharedport.SecretCipher
	factory          GatewayTransportFactory
	defaultTransport gwport.GatewayTransport
	localSocket      string
	audit            ClusterAuditRecorder
	alerts           ClusterAlertEmitter
	ids              sharedport.IDGenerator
	clock            sharedport.Clock

	mu         sync.Mutex
	seeded     bool
	transports map[string]cachedTransport
	offline    map[string]bool
}

// NewGatewayClusterService constructs a GatewayClusterService.
func NewGatewayClusterService(
	repo gwrepo.ClusterRepository,
	uow sharedport.PolicyUnitOfWork,
	cipher sharedport.SecretCipher,
	factory GatewayTransportFactory,
	defaultTransport gwport.GatewayTransport,
	localSocket string,
	audit ClusterAuditRecorder,
	alerts ClusterAlertEmitter,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *GatewayClusterService {
	return &GatewayClusterService{
		repo:             repo,
		uow:              uow,
		cipher:           cipher,
		factory:          factory,
		defaultTransport: defaultTransport,
		localSocket:      strings.TrimSpace(localSocket),
		audit:            audit,
		alerts:           alerts,
		ids:              ids,
		clock:            clock,
		transports:       make(map[string]cachedTransport),
		offline:          make(map[string]bool),
	}
}

func (s *GatewayClusterService) ensureSeeded(ctx context.Context) error {
	s.mu.Lock()
	if s.seeded {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	if err := s.repo.EnsureDefaultCluster(ctx, s.localSocket, s.clock.Now().UTC()); err != nil {
		return err
	}
	s.mu.Lock()
	s.seeded = true
	s.mu.Unlock()
	return nil
}

// Overview returns all gateway groups, nodes, publish receipts, and management PKI readiness.
func (s *GatewayClusterService) Overview(ctx context.Context) (gwmodel.ClusterOverview, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return gwmodel.ClusterOverview{}, err
	}
	groups, err := s.repo.ListGroups(ctx)
	if err != nil {
		return gwmodel.ClusterOverview{}, err
	}
	gateways, err := s.repo.ListGateways(ctx)
	if err != nil {
		return gwmodel.ClusterOverview{}, err
	}
	states, err := s.repo.ListPublishStates(ctx)
	if err != nil {
		return gwmodel.ClusterOverview{}, err
	}
	pki, _ := s.repo.ReadManagementPKI(ctx)
	return gwmodel.ClusterOverview{
		Groups:               groups,
		Gateways:             gateways,
		PublishStates:        states,
		EncryptionConfigured: s.cipher != nil && s.cipher.Configured(),
		HasManagementCA:      pki != nil && pki.CACertPEM != "",
	}, nil
}

// SaveGroup creates or updates a gateway group.
func (s *GatewayClusterService) SaveGroup(ctx context.Context, actorID string, g gwmodel.GatewayGroup) (gwmodel.GatewayGroup, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return gwmodel.GatewayGroup{}, err
	}
	if err := g.NormalizeAndValidate(); err != nil {
		return gwmodel.GatewayGroup{}, err
	}
	now := s.clock.Now().UTC()
	if g.ID == "" {
		raw, err := s.ids.NewHex(8)
		if err != nil {
			return gwmodel.GatewayGroup{}, err
		}
		g.ID = "gwg-" + raw[:8]
		g.CreatedAt = now
	} else if existing, ok, err := s.repo.GetGroup(ctx, g.ID); err != nil {
		return gwmodel.GatewayGroup{}, err
	} else if ok {
		g.CreatedAt = existing.CreatedAt
	} else {
		g.CreatedAt = now
	}
	g.UpdatedAt = now
	if err := s.repo.UpsertGroup(ctx, g); err != nil {
		return gwmodel.GatewayGroup{}, err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("gateway_group.save %s name=%q mode=%s", g.ID, g.Name, g.Mode))
	}
	return g, nil
}

// DeleteGroup deletes a non-default gateway group if no gateways or resources reference it.
func (s *GatewayClusterService) DeleteGroup(ctx context.Context, actorID, id string) error {
	if err := s.ensureSeeded(ctx); err != nil {
		return err
	}
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" || id == gwmodel.DefaultGatewayGroupID {
		return sharederr.ErrConflict.WithMessage("内置默认网关组不允许删除")
	}
	hasRef, err := s.repo.GroupHasReferences(ctx, id)
	if err != nil {
		return err
	}
	if hasRef {
		return sharederr.ErrConflict.WithMessage("仍有网关节点或资源/资源组归属于该网关组，请先解绑后再删除")
	}
	if err := s.repo.DeleteGroup(ctx, id); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, "gateway_group.delete "+id)
	}
	return nil
}

// SaveGateway registers or updates a gateway node.
func (s *GatewayClusterService) SaveGateway(ctx context.Context, actorID string, gw gwmodel.GatewayNode) (gwmodel.GatewayNode, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return gwmodel.GatewayNode{}, err
	}
	if err := gw.NormalizeAndValidate(); err != nil {
		return gwmodel.GatewayNode{}, err
	}
	if _, ok, err := s.repo.GetGroup(ctx, gw.GroupID); err != nil {
		return gwmodel.GatewayNode{}, err
	} else if !ok {
		return gwmodel.GatewayNode{}, sharederr.ErrNotFound.WithMessage("指定的网关组不存在")
	}
	now := s.clock.Now().UTC()
	if gw.ID == "" {
		raw, err := s.ids.NewHex(8)
		if err != nil {
			return gwmodel.GatewayNode{}, err
		}
		gw.ID = "gw-" + raw[:8]
		gw.CreatedAt = now
		gw.Status = gwmodel.GatewayStatusUnknown
	} else if existing, ok, err := s.repo.GetGateway(ctx, gw.ID); err != nil {
		return gwmodel.GatewayNode{}, err
	} else if ok {
		gw.CreatedAt = existing.CreatedAt
		gw.CertFingerprint = existing.CertFingerprint
		gw.CertExpiresAt = existing.CertExpiresAt
		gw.Status = existing.Status
		gw.LastSeenAt = existing.LastSeenAt
		gw.LastError = existing.LastError
	} else {
		gw.CreatedAt = now
	}
	if gw.ID == gwmodel.DefaultGatewayID && !gw.Enabled {
		return gwmodel.GatewayNode{}, sharederr.ErrConflict.WithMessage("内置本机主网关不能停用")
	}
	gw.UpdatedAt = now
	if err := s.repo.UpsertGateway(ctx, gw); err != nil {
		return gwmodel.GatewayNode{}, err
	}
	s.mu.Lock()
	delete(s.transports, gw.ID)
	s.mu.Unlock()
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("gateway.save %s name=%q group=%s transport=%s", gw.ID, gw.Name, gw.GroupID, gw.Transport))
	}
	return gw, nil
}

// DeleteGateway removes a non-default remote gateway node.
func (s *GatewayClusterService) DeleteGateway(ctx context.Context, actorID, id string) error {
	if err := s.ensureSeeded(ctx); err != nil {
		return err
	}
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" || id == gwmodel.DefaultGatewayID {
		return sharederr.ErrConflict.WithMessage("内置本机主网关不允许删除")
	}
	if err := s.repo.DeleteGateway(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.transports, id)
	delete(s.offline, id)
	s.mu.Unlock()
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, "gateway.delete "+id)
	}
	return nil
}

// IssueGatewayBundle ensures the isolated management-plane CA exists and signs a one-time server cert bundle
// for the target remote mTLS gateway. The server private key is NEVER persisted or written to audit logs.
func (s *GatewayClusterService) IssueGatewayBundle(ctx context.Context, actorID, gatewayID string, extraHosts []string) (gwmodel.GatewayBundle, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return gwmodel.GatewayBundle{}, err
	}
	if s.cipher == nil || !s.cipher.Configured() {
		return gwmodel.GatewayBundle{}, sharederr.ErrConflict.WithMessage("签发远程网关 mTLS 证书需要先配置静态加密主密钥（-encryption-key-file）")
	}
	if s.factory == nil {
		return gwmodel.GatewayBundle{}, sharederr.ErrUnavailable.WithMessage("mTLS 证书工厂未配置")
	}
	gw, ok, err := s.repo.GetGateway(ctx, strings.ToLower(strings.TrimSpace(gatewayID)))
	if err != nil {
		return gwmodel.GatewayBundle{}, err
	}
	if !ok {
		return gwmodel.GatewayBundle{}, sharederr.ErrNotFound.WithMessage("未找到指定的网关节点")
	}
	if gw.Transport != gwmodel.GatewayTransportMTLS {
		return gwmodel.GatewayBundle{}, sharederr.ErrValidation.WithMessage("仅远程 mTLS 网关支持签发证书包")
	}

	caCert, caKey, err := s.ensureManagementCA(ctx, actorID)
	if err != nil {
		return gwmodel.GatewayBundle{}, err
	}
	hosts := make([]string, 0, 2+len(extraHosts))
	if u, parseErr := url.Parse(gw.Endpoint); parseErr == nil && u.Host != "" {
		hosts = append(hosts, u.Host)
	}
	if gw.PublicHost != "" {
		hosts = append(hosts, gw.PublicHost)
	}
	hosts = append(hosts, extraHosts...)

	srvCert, srvKey, fp, exp, err := s.factory.IssueGatewayServerCert(caCert, caKey, gw.ID, hosts)
	if err != nil {
		return gwmodel.GatewayBundle{}, sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
	}
	gw.CertFingerprint = fp
	gw.CertExpiresAt = &exp
	gw.UpdatedAt = s.clock.Now().UTC()
	if err := s.repo.UpsertGateway(ctx, gw); err != nil {
		return gwmodel.GatewayBundle{}, err
	}
	s.mu.Lock()
	delete(s.transports, gw.ID)
	s.mu.Unlock()
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("gateway.bundle.issue %s fingerprint=%s", gw.ID, fp[:16]))
	}
	return gwmodel.GatewayBundle{
		GatewayID:       gw.ID,
		CACertPEM:       string(caCert),
		ServerCertPEM:   string(srvCert),
		ServerKeyPEM:    string(srvKey),
		CertFingerprint: fp,
		CertExpiresAt:   exp,
		AllowedClientCN: s.factory.AllowedClientCN(),
	}, nil
}

func (s *GatewayClusterService) ensureManagementCA(ctx context.Context, actorID string) (caCert, caKey []byte, err error) {
	pki, err := s.repo.ReadManagementPKI(ctx)
	if err != nil {
		return nil, nil, err
	}
	if pki != nil && pki.CACertPEM != "" && pki.EncryptedCAKey != "" {
		plainKey, decErr := s.cipher.Decrypt(pki.EncryptedCAKey)
		if decErr != nil {
			return nil, nil, fmt.Errorf("decrypt management CA key: %w", decErr)
		}
		return []byte(pki.CACertPEM), []byte(plainKey), nil
	}
	caCert, caKey, clientCert, clientKey, err := s.factory.GenerateManagementPKI()
	if err != nil {
		return nil, nil, err
	}
	encCAKey, err := s.cipher.Encrypt(string(caKey))
	if err != nil {
		return nil, nil, err
	}
	encCliKey, err := s.cipher.Encrypt(string(clientKey))
	if err != nil {
		return nil, nil, err
	}
	rec := gwmodel.ManagementPKIRecord{
		CACertPEM:          string(caCert),
		EncryptedCAKey:     encCAKey,
		ClientCertPEM:      string(clientCert),
		EncryptedClientKey: encCliKey,
	}
	if err := s.uow.WithinPolicyTx(ctx, actorID, "gateway.ca.init", func(txCtx context.Context) error {
		return s.repo.SaveManagementPKI(txCtx, rec)
	}); err != nil {
		return nil, nil, err
	}
	return caCert, caKey, nil
}

// TransportFor returns the cached GatewayTransport for gw.
func (s *GatewayClusterService) TransportFor(ctx context.Context, gw gwmodel.GatewayNode) (gwport.GatewayTransport, error) {
	if gw.Transport == gwmodel.GatewayTransportUnixSocket || gw.ID == gwmodel.DefaultGatewayID {
		if s.defaultTransport == nil {
			return nil, sharederr.ErrUnavailable.WithMessage("本机网关连接未配置")
		}
		return s.defaultTransport, nil
	}
	s.mu.Lock()
	if cached, ok := s.transports[gw.ID]; ok && cached.endpoint == gw.Endpoint && cached.fingerprint == gw.CertFingerprint {
		s.mu.Unlock()
		return cached.transport, nil
	}
	s.mu.Unlock()

	if s.factory == nil || s.cipher == nil || !s.cipher.Configured() {
		return nil, sharederr.ErrUnavailable.WithMessage("远程 mTLS 网关传输未初始化")
	}
	pki, err := s.repo.ReadManagementPKI(ctx)
	if err != nil {
		return nil, err
	}
	if pki == nil || pki.CACertPEM == "" || pki.ClientCertPEM == "" || pki.EncryptedClientKey == "" {
		return nil, sharederr.ErrConflict.WithMessage("尚未签发管理平面 mTLS 证书，请先为远程网关签发证书包")
	}
	cliKey, err := s.cipher.Decrypt(pki.EncryptedClientKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt management client key: %w", err)
	}
	tr, err := s.factory.BuildMTLS(gw.Endpoint, []byte(pki.CACertPEM), []byte(pki.ClientCertPEM), []byte(cliKey))
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.transports[gw.ID] = cachedTransport{endpoint: gw.Endpoint, fingerprint: gw.CertFingerprint, transport: tr}
	s.mu.Unlock()
	return tr, nil
}

// ActiveTargets returns every enabled gateway node paired with its resolved transport.
func (s *GatewayClusterService) ActiveTargets(ctx context.Context) ([]GatewayTarget, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return nil, err
	}
	nodes, err := s.repo.ListGateways(ctx)
	if err != nil {
		return nil, err
	}
	var out []GatewayTarget
	for _, gw := range nodes {
		if !gw.Enabled {
			continue
		}
		tr, trErr := s.TransportFor(ctx, gw)
		out = append(out, GatewayTarget{Node: gw, Transport: tr, Err: trErr})
	}
	return out, nil
}

// RecordPublishState persists one gateway's latest policy publication outcome and health status.
func (s *GatewayClusterService) RecordPublishState(ctx context.Context, st gwmodel.GatewayPublishState) error {
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = s.clock.Now().UTC()
	}
	if err := s.repo.UpsertPublishState(ctx, st); err != nil {
		return err
	}
	health := gwmodel.GatewayStatusOnline
	var seenAt time.Time
	switch st.State {
	case "applied":
		health = gwmodel.GatewayStatusOnline
		seenAt = st.UpdatedAt
	case "isolated", "pending":
		health = gwmodel.GatewayStatusDegraded
		seenAt = st.UpdatedAt
	default:
		health = gwmodel.GatewayStatusOffline
	}
	_ = s.repo.UpdateGatewayHealth(ctx, st.GatewayID, health, st.LastError, seenAt)
	return nil
}

// ListPublishStates returns all per-gateway publish receipts.
func (s *GatewayClusterService) ListPublishStates(ctx context.Context) ([]gwmodel.GatewayPublishState, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return nil, err
	}
	return s.repo.ListPublishStates(ctx)
}

// TestGateway probes a single gateway node via ReadPolicy and records its health status.
func (s *GatewayClusterService) TestGateway(ctx context.Context, gatewayID string) (gwmodel.GatewayProbeResult, error) {
	if err := s.ensureSeeded(ctx); err != nil {
		return gwmodel.GatewayProbeResult{}, err
	}
	gw, ok, err := s.repo.GetGateway(ctx, strings.ToLower(strings.TrimSpace(gatewayID)))
	if err != nil {
		return gwmodel.GatewayProbeResult{}, err
	}
	if !ok {
		return gwmodel.GatewayProbeResult{}, sharederr.ErrNotFound.WithMessage("未找到指定的网关节点")
	}
	start := time.Now()
	tr, err := s.TransportFor(ctx, gw)
	if err != nil {
		_ = s.repo.UpdateGatewayHealth(ctx, gw.ID, gwmodel.GatewayStatusOffline, err.Error(), time.Time{})
		return gwmodel.GatewayProbeResult{
			GatewayID: gw.ID,
			Reachable: false,
			LatencyMs: time.Since(start).Milliseconds(),
			Error:     err.Error(),
		}, nil
	}
	st, readErr := tr.ReadPolicy(ctx)
	lat := time.Since(start).Milliseconds()
	if readErr != nil {
		_ = s.repo.UpdateGatewayHealth(ctx, gw.ID, gwmodel.GatewayStatusOffline, readErr.Error(), time.Time{})
		return gwmodel.GatewayProbeResult{
			GatewayID: gw.ID,
			Reachable: false,
			LatencyMs: lat,
			Error:     readErr.Error(),
		}, nil
	}
	status := gwmodel.GatewayStatusOnline
	if st.Blocked || st.ConfigPaused || len(st.Isolated) > 0 {
		status = gwmodel.GatewayStatusDegraded
	}
	_ = s.repo.UpdateGatewayHealth(ctx, gw.ID, status, "", s.clock.Now().UTC())
	return gwmodel.GatewayProbeResult{
		GatewayID: gw.ID,
		Reachable: true,
		LatencyMs: lat,
		Version:   st.Version,
		Digest:    st.Digest,
		Isolated:  len(st.Isolated),
	}, nil
}

// ProbeRemoteGateways checks health of all enabled remote mTLS gateways and alerts on transitions to offline.
func (s *GatewayClusterService) ProbeRemoteGateways(ctx context.Context) {
	if s == nil || s.repo == nil {
		return
	}
	if err := s.ensureSeeded(ctx); err != nil {
		return
	}
	nodes, err := s.repo.ListGateways(ctx)
	if err != nil {
		return
	}
	for _, gw := range nodes {
		if !gw.Enabled || gw.Transport != gwmodel.GatewayTransportMTLS {
			continue
		}
		res, probeErr := s.TestGateway(ctx, gw.ID)
		if probeErr != nil {
			continue
		}
		s.mu.Lock()
		wasOffline := s.offline[gw.ID]
		s.offline[gw.ID] = !res.Reachable
		s.mu.Unlock()
		if !res.Reachable && !wasOffline && s.alerts != nil {
			s.alerts.NotifyGatewayNodeOffline(ctx, gw.ID, gw.Name, res.Error)
		}
	}
}

// EdgeMuxCapableGateways probes all enabled gateways with a bounded timeout and returns
// those running with a non-empty --edge-listen port-443 SNI multiplexer address.
func (s *GatewayClusterService) EdgeMuxCapableGateways(ctx context.Context) []EdgeMuxGatewayEndpoint {
	if s == nil || s.repo == nil {
		return nil
	}
	targets, err := s.ActiveTargets(ctx)
	if err != nil || len(targets) == 0 {
		return nil
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []EdgeMuxGatewayEndpoint
	)
	for _, t := range targets {
		if t.Err != nil || t.Transport == nil {
			continue
		}
		wg.Add(1)
		go func(target GatewayTarget) {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			st, readErr := target.Transport.ReadPolicy(probeCtx)
			if readErr != nil {
				return
			}
			addr := strings.TrimSpace(st.EdgeMuxListenAddr)
			if addr == "" {
				return
			}
			mu.Lock()
			out = append(out, EdgeMuxGatewayEndpoint{
				GatewayID:  target.Node.ID,
				Name:       target.Node.Name,
				ListenAddr: addr,
			})
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].GatewayID < out[j].GatewayID })
	return out
}
