package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	"github.com/goairix/openvpn/internal/application/observability/dto/response"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// AlertService manages webhook alert rules and dispatches platform alert events.
type AlertService struct {
	repo       obsrepo.AlertConfigRepository
	uow        sharedport.PolicyUnitOfWork
	dispatcher obsport.AlertDispatcher
	cipher     sharedport.SecretCipher
	ids        sharedport.IDGenerator
	clock      sharedport.Clock

	healthMu         sync.Mutex
	gatewayUnhealthy bool
	syslogHook       func(obsmodel.AlertMessage)
}

// SetSyslogHook registers an optional callback to mirror platform alerts and security anomalies to Syslog.
func (s *AlertService) SetSyslogHook(fn func(obsmodel.AlertMessage)) {
	s.healthMu.Lock()
	s.syslogHook = fn
	s.healthMu.Unlock()
}

// NewAlertService constructs an AlertService.
func NewAlertService(
	repo obsrepo.AlertConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	dispatcher obsport.AlertDispatcher,
	cipher sharedport.SecretCipher,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *AlertService {
	return &AlertService{
		repo:       repo,
		uow:        uow,
		dispatcher: dispatcher,
		cipher:     cipher,
		ids:        ids,
		clock:      clock,
	}
}

// List returns sanitized webhook configurations with secret presence flags.
func (s *AlertService) List(ctx context.Context) (response.AlertsResponse, error) {
	items, err := s.repo.List(ctx)
	if err != nil {
		return response.AlertsResponse{}, err
	}
	views := make([]response.AlertWebhookView, 0, len(items))
	for _, item := range items {
		views = append(views, response.AlertWebhookView{
			ID:        item.ID,
			Name:      item.Name,
			URL:       item.URL,
			Format:    item.Format,
			HasSecret: item.EncryptedSecret != "",
			Events:    item.Events,
			Enabled:   item.Enabled,
		})
	}
	return response.AlertsResponse{
		Alerts:               views,
		EncryptionConfigured: s.cipher != nil && s.cipher.Configured(),
	}, nil
}

// Save validates, seals signing secrets, and atomically persists the configured alert webhook list.
func (s *AlertService) Save(ctx context.Context, actorID string, cmd command.SaveAlertsCommand) (response.AlertsResponse, error) {
	if len(cmd.Alerts) > 16 {
		return response.AlertsResponse{}, obserr.ErrTooManyWebhooks
	}
	existing, err := s.repo.List(ctx)
	if err != nil {
		return response.AlertsResponse{}, err
	}
	existingByID := make(map[string]obsmodel.AlertWebhook, len(existing))
	for _, item := range existing {
		existingByID[item.ID] = item
	}

	seenIDs := make(map[string]bool, len(cmd.Alerts))
	next := make([]obsmodel.AlertWebhook, 0, len(cmd.Alerts))
	for _, raw := range cmd.Alerts {
		id := strings.TrimSpace(raw.ID)
		if id == "" {
			generated, genErr := s.ids.NewHex(16)
			if genErr != nil {
				return response.AlertsResponse{}, genErr
			}
			id = "wh-" + generated[:16]
		}
		if seenIDs[id] {
			return response.AlertsResponse{}, obserr.ErrDuplicateWebhookID
		}
		seenIDs[id] = true

		name := strings.TrimSpace(raw.Name)
		if name == "" || len(name) > 80 {
			return response.AlertsResponse{}, obserr.ErrInvalidWebhookName
		}
		targetURL := strings.TrimSpace(raw.URL)
		if err := s.dispatcher.ValidateURL(targetURL); err != nil {
			return response.AlertsResponse{}, obserr.ErrInvalidWebhookURL.WithMessageWrap(
				fmt.Sprintf("告警目标「%s」URL 无效：%v", name, err),
				err,
			)
		}
		format := strings.ToLower(strings.TrimSpace(raw.Format))
		if format == "" {
			format = "generic"
		}
		if !obsmodel.ValidWebhookFormat(format) {
			return response.AlertsResponse{}, obserr.ErrUnsupportedWebhookFormat.WithMessage(
				fmt.Sprintf("不支持的 Webhook 格式 %q", raw.Format),
			)
		}
		events := make([]obsmodel.AlertEvent, 0, len(raw.Events))
		for _, ev := range raw.Events {
			if !obsmodel.ValidAlertEvent(ev) {
				return response.AlertsResponse{}, obserr.ErrUnsupportedAlertEvent.WithMessage(
					fmt.Sprintf("不支持的告警事件 %q", ev),
				)
			}
			if !slices.Contains(events, ev) {
				events = append(events, ev)
			}
		}
		if len(events) == 0 {
			return response.AlertsResponse{}, obserr.ErrEmptyAlertEvents.WithMessage(
				fmt.Sprintf("告警目标「%s」至少需要订阅一个事件", name),
			)
		}

		encSecret := ""
		prev, hadPrev := existingByID[id]
		if raw.Secret != "" {
			if s.cipher == nil || !s.cipher.Configured() {
				return response.AlertsResponse{}, obserr.ErrEncryptionRequired
			}
			enc, encErr := s.cipher.Encrypt(raw.Secret)
			if encErr != nil {
				return response.AlertsResponse{}, encErr
			}
			encSecret = enc
		} else if !raw.ClearSecret && hadPrev && prev.EncryptedSecret != "" {
			if prev.URL != targetURL {
				return response.AlertsResponse{}, obserr.ErrWebhookSecretResetNeed.WithMessage(
					fmt.Sprintf("修改告警目标「%s」的 URL 时请重新填写或清空签名密钥", name),
				)
			}
			encSecret = prev.EncryptedSecret
		}

		next = append(next, obsmodel.AlertWebhook{
			ID:              id,
			Name:            name,
			URL:             targetURL,
			Format:          format,
			EncryptedSecret: encSecret,
			Events:          events,
			Enabled:         raw.Enabled,
		})
	}

	if err := s.uow.WithinPolicyTx(ctx, actorID, "alerts.configure", func(txCtx context.Context) error {
		return s.repo.SaveAll(txCtx, next)
	}); err != nil {
		return response.AlertsResponse{}, err
	}
	return s.List(ctx)
}

// Test sends a synchronous connectivity probe to one webhook destination.
func (s *AlertService) Test(ctx context.Context, cmd command.TestAlertCommand) (response.TestAlertResponse, error) {
	targetURL := strings.TrimSpace(cmd.URL)
	if err := s.dispatcher.ValidateURL(targetURL); err != nil {
		return response.TestAlertResponse{}, obserr.ErrInvalidWebhookURL.WithMessageWrap(err.Error(), err)
	}
	format := strings.ToLower(strings.TrimSpace(cmd.Format))
	if format == "" {
		format = "generic"
	}
	if !obsmodel.ValidWebhookFormat(format) {
		return response.TestAlertResponse{}, obserr.ErrUnsupportedWebhookFormat.WithMessage(
			fmt.Sprintf("不支持的 Webhook 格式 %q", cmd.Format),
		)
	}
	secret := cmd.Secret
	if secret == "" && cmd.ID != "" && !cmd.ClearSecret {
		if items, err := s.repo.List(ctx); err == nil {
			for _, item := range items {
				if item.ID == cmd.ID && item.URL == targetURL && item.EncryptedSecret != "" &&
					s.cipher != nil && s.cipher.Configured() && s.cipher.IsEncrypted(item.EncryptedSecret) {
					if dec, decErr := s.cipher.Decrypt(item.EncryptedSecret); decErr == nil {
						secret = dec
					}
					break
				}
			}
		}
	}
	statusCode, latency, err := s.dispatcher.SendSync(ctx, obsmodel.AlertTarget{
		ID:     cmd.ID,
		Name:   strings.TrimSpace(cmd.Name),
		URL:    targetURL,
		Format: format,
		Secret: secret,
	}, obsmodel.AlertMessage{
		Event:       obsmodel.AlertPolicyPublishFailed,
		Title:       "GoAirix OpenVPN 告警测试消息",
		Body:        "这是一条来自管理端的 Webhook 连通性测试消息。",
		Fingerprint: "test",
		At:          s.clock.Now().UTC(),
	})
	if err != nil {
		return response.TestAlertResponse{}, obserr.ErrAlertDeliveryFailed.WithMessageWrap(
			fmt.Sprintf("测试告警发送失败：%v", err),
			err,
		)
	}
	return response.TestAlertResponse{
		StatusCode: statusCode,
		LatencyMs:  latency.Milliseconds(),
	}, nil
}

// Emit resolves matching enabled webhooks and enqueues msg for asynchronous delivery.
func (s *AlertService) Emit(ctx context.Context, msg obsmodel.AlertMessage) {
	if msg.At.IsZero() && s.clock != nil {
		msg.At = s.clock.Now().UTC()
	}
	s.healthMu.Lock()
	hook := s.syslogHook
	s.healthMu.Unlock()
	if hook != nil {
		hook(msg)
	}
	if s.dispatcher == nil {
		return
	}
	items, err := s.repo.List(ctx)
	if err != nil || len(items) == 0 {
		return
	}
	targets := make([]obsmodel.AlertTarget, 0, len(items))
	for _, item := range items {
		if !item.Enabled || !slices.Contains(item.Events, msg.Event) {
			continue
		}
		secret := ""
		if item.EncryptedSecret != "" {
			if s.cipher == nil || !s.cipher.Configured() || !s.cipher.IsEncrypted(item.EncryptedSecret) {
				continue
			}
			dec, decErr := s.cipher.Decrypt(item.EncryptedSecret)
			if decErr != nil {
				continue
			}
			secret = dec
		}
		targets = append(targets, obsmodel.AlertTarget{
			ID:     item.ID,
			Name:   item.Name,
			URL:    item.URL,
			Format: item.Format,
			Secret: secret,
		})
	}
	if len(targets) > 0 {
		s.dispatcher.Enqueue(targets, msg)
	}
}

// ObserveGatewayHealth tracks healthy/unhealthy transitions and emits an alert only on edges into unhealthy state.
func (s *AlertService) ObserveGatewayHealth(ctx context.Context, healthy bool, errDetail string) {
	s.healthMu.Lock()
	wasUnhealthy := s.gatewayUnhealthy
	s.gatewayUnhealthy = !healthy
	s.healthMu.Unlock()
	if !healthy && !wasUnhealthy {
		s.Emit(ctx, obsmodel.AlertMessage{
			Event:       obsmodel.AlertGatewayUnhealthy,
			Title:       "VPN 网关异常",
			Body:        errDetail,
			Fingerprint: "gateway-health",
		})
	}
}

// NotifyDevicesIsolated implements gateway/service.PublishAlertEmitter.
func (s *AlertService) NotifyDevicesIsolated(ctx context.Context, desiredVersion uint64, isolatedCount int) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertDeviceIsolated,
		Title:       "存在 VPN 设备被隔离",
		Body:        fmt.Sprintf("策略版本 %d 发布期间共有 %d 个隧道地址处于隔离状态", desiredVersion, isolatedCount),
		Fingerprint: fmt.Sprintf("isolated-%d", isolatedCount),
	})
}

// NotifyPolicyPublishFailed implements gateway/service.PublishAlertEmitter.
func (s *AlertService) NotifyPolicyPublishFailed(ctx context.Context, desiredVersion uint64, state string, err error) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertPolicyPublishFailed,
		Title:       "网关策略发布失败",
		Body:        fmt.Sprintf("策略版本 %d 状态=%s：%v", desiredVersion, state, err),
		Fingerprint: fmt.Sprintf("publish-%d", desiredVersion),
	})
}

// NotifyGatewayUnhealthy implements gateway/service.ReconcileAlertEmitter.
func (s *AlertService) NotifyGatewayUnhealthy(ctx context.Context, detail string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertGatewayUnhealthy,
		Title:       "VPN 网关异常",
		Body:        detail,
		Fingerprint: "gateway-health",
	})
}

// NotifyServerCertExpiring implements gateway/service.ReconcileAlertEmitter.
func (s *AlertService) NotifyServerCertExpiring(ctx context.Context, days int, expiry string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertCertExpiring,
		Title:       "OpenVPN 服务端证书即将到期",
		Body:        fmt.Sprintf("剩余有效期约 %d 天（到期时间：%s）", days, expiry),
		Fingerprint: "server-cert-" + expiry,
	})
}

// NotifyAdminRoleChanged implements identity/service.RoleAlertEmitter.
func (s *AlertService) NotifyAdminRoleChanged(ctx context.Context, title, body, fingerprint, _ string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertAdminRoleChanged,
		Title:       title,
		Body:        body,
		Fingerprint: fingerprint,
	})
}

// NotifyDirectorySyncFailed implements identity/service.DirectoryAlertEmitter.
func (s *AlertService) NotifyDirectorySyncFailed(ctx context.Context, trigger string, err error) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertLDAPSyncFailed,
		Title:       "LDAP 目录同步失败",
		Body:        fmt.Sprintf("触发方式：%s；错误：%v", trigger, err),
		Fingerprint: "ldap-sync",
	})
}

// NotifyAccessRequestCreated emits a JIT approval notification.
func (s *AlertService) NotifyAccessRequestCreated(ctx context.Context, reqID, requester, targetName string, durationMin int, reason string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertAccessRequestNew,
		Title:       "新的临时权限申请待审批",
		Body:        fmt.Sprintf("申请人：%s；目标：%s；申请时长：%d 分钟；理由：%s", requester, targetName, durationMin, reason),
		Fingerprint: "req-new-" + reqID,
	})
}

// NotifyAccessRequestDecided emits a JIT approval outcome notification.
func (s *AlertService) NotifyAccessRequestDecided(ctx context.Context, reqID, requester, targetName, decision, reviewer, comment string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertAccessRequestDecide,
		Title:       "临时权限申请审批结果：" + decision,
		Body:        fmt.Sprintf("申请人：%s；目标：%s；审批人：%s；意见：%s", requester, targetName, reviewer, comment),
		Fingerprint: "req-dec-" + reqID,
	})
}

// NotifyReviewCampaign emits a periodic access review lifecycle notification.
func (s *AlertService) NotifyReviewCampaign(ctx context.Context, event obsmodel.AlertEvent, campaignID, title, body string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       event,
		Title:       title,
		Body:        body,
		Fingerprint: string(event) + "-" + campaignID,
	})
}

// NotifySecurityAnomaly emits a behavioral security anomaly alert (15-minute cooldown per rule/device).
func (s *AlertService) NotifySecurityAnomaly(ctx context.Context, ruleKind, userID, deviceID, title, body string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertSecurityAnomaly,
		Title:       title,
		Body:        body,
		Fingerprint: "anomaly-" + ruleKind + "-" + userID + "-" + deviceID,
	})
}

// NotifyGatewayNodeOffline alerts administrators when a registered gateway node becomes unreachable.
func (s *AlertService) NotifyGatewayNodeOffline(ctx context.Context, gatewayID, name, detail string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertGatewayNodeOffline,
		Title:       "VPN 网关节点失联：" + name,
		Body:        fmt.Sprintf("网关 %s (%s) 健康检查失败：%s", name, gatewayID, detail),
		Fingerprint: "gw-offline-" + gatewayID,
	})
}

// NotifySiteHAFailover notifies administrators when an access node HA group switches active members.
func (s *AlertService) NotifySiteHAFailover(ctx context.Context, groupID, fromSite, toSite, reason string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertSiteHAFailover,
		Title:       "接入节点高可用切换：" + groupID,
		Body:        fmt.Sprintf("HA 组 %s 活跃节点由 %s 切换至 %s（原因：%s）", groupID, fromSite, toSite, reason),
		Fingerprint: "site-ha-" + groupID + "-" + toSite,
	})
}

// NotifyBackupFailed alerts administrators when a scheduled or manual encrypted backup fails.
func (s *AlertService) NotifyBackupFailed(ctx context.Context, target, detail string) {
	s.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertBackupFailed,
		Title:       "加密备份失败（" + target + "）",
		Body:        detail,
		Fingerprint: "backup-failed-" + target,
	})
}
