package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/auth"
	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/notify"
	"github.com/goairix/openvpn/internal/secretbox"
)

type alertWebhookView struct {
	ID        string              `json:"ID"`
	Name      string              `json:"Name"`
	URL       string              `json:"URL"`
	Format    string              `json:"Format"`
	HasSecret bool                `json:"HasSecret"`
	Events    []domain.AlertEvent `json:"Events"`
	Enabled   bool                `json:"Enabled"`
}

func (a *app) readAlerts(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	views := make([]alertWebhookView, 0, len(state.Alerts))
	for _, item := range state.Alerts {
		views = append(views, alertWebhookView{
			ID:        item.ID,
			Name:      item.Name,
			URL:       item.URL,
			Format:    item.Format,
			HasSecret: item.EncryptedSecret != "",
			Events:    item.Events,
			Enabled:   item.Enabled,
		})
	}
	write(w, 200, map[string]any{
		"Alerts":               views,
		"EncryptionConfigured": a.options.SecretBox != nil,
	})
}

type alertWebhookInput struct {
	ID          string              `json:"ID"`
	Name        string              `json:"Name"`
	URL         string              `json:"URL"`
	Format      string              `json:"Format"`
	Secret      string              `json:"Secret"`
	ClearSecret bool                `json:"ClearSecret"`
	Events      []domain.AlertEvent `json:"Events"`
	Enabled     bool                `json:"Enabled"`
}

func (a *app) saveAlerts(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Alerts []alertWebhookInput `json:"Alerts"`
	}
	if !decode(w, r, &input) {
		return
	}
	if len(input.Alerts) > 16 {
		fail(w, 400, errors.New("最多支持配置 16 个 Webhook 告警目标"))
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	existingByID := make(map[string]domain.AlertWebhook, len(state.Alerts))
	for _, item := range state.Alerts {
		existingByID[item.ID] = item
	}

	seenIDs := make(map[string]bool, len(input.Alerts))
	next := make([]domain.AlertWebhook, 0, len(input.Alerts))
	for _, raw := range input.Alerts {
		id := strings.TrimSpace(raw.ID)
		if id == "" {
			generated, genErr := identifier()
			if genErr != nil {
				fail(w, 500, genErr)
				return
			}
			id = "wh-" + generated[:16]
		}
		if seenIDs[id] {
			fail(w, 400, errors.New("告警目标 ID 重复"))
			return
		}
		seenIDs[id] = true

		name := strings.TrimSpace(raw.Name)
		if name == "" || len(name) > 80 {
			fail(w, 400, errors.New("请填写 1–80 字符的告警目标名称"))
			return
		}
		targetURL := strings.TrimSpace(raw.URL)
		if _, err := auth.ValidateOutboundURLWithOptions(targetURL, a.notifier.NetOpts); err != nil {
			fail(w, 400, fmt.Errorf("告警目标「%s」URL 无效：%w", name, err))
			return
		}
		format := strings.ToLower(strings.TrimSpace(raw.Format))
		if format == "" {
			format = "generic"
		}
		if !notify.ValidFormat(format) {
			fail(w, 400, fmt.Errorf("不支持的 Webhook 格式 %q", raw.Format))
			return
		}
		events := make([]domain.AlertEvent, 0, len(raw.Events))
		for _, ev := range raw.Events {
			if !notify.ValidEvent(ev) {
				fail(w, 400, fmt.Errorf("不支持的告警事件 %q", ev))
				return
			}
			if !slices.Contains(events, ev) {
				events = append(events, ev)
			}
		}
		if len(events) == 0 {
			fail(w, 400, fmt.Errorf("告警目标「%s」至少需要订阅一个事件", name))
			return
		}

		encSecret := ""
		prev, hadPrev := existingByID[id]
		if raw.Secret != "" {
			if a.options.SecretBox == nil {
				fail(w, http.StatusConflict, errors.New("保存 Webhook 签名密钥前必须先配置静态加密主密钥（-encryption-key-file）"))
				return
			}
			enc, encErr := a.options.SecretBox.Encrypt(raw.Secret)
			if encErr != nil {
				fail(w, 500, encErr)
				return
			}
			encSecret = enc
		} else if !raw.ClearSecret && hadPrev && prev.EncryptedSecret != "" {
			if prev.URL != targetURL {
				fail(w, 400, fmt.Errorf("修改告警目标「%s」的 URL 时请重新填写或清空签名密钥", name))
				return
			}
			encSecret = prev.EncryptedSecret
		}

		next = append(next, domain.AlertWebhook{
			ID:              id,
			Name:            name,
			URL:             targetURL,
			Format:          format,
			EncryptedSecret: encSecret,
			Events:          events,
			Enabled:         raw.Enabled,
		})
	}

	if err := a.options.DB.Update(r.Context(), principal(r).ID, "alerts.configure", func(s *domain.State) error {
		s.Alerts = next
		return nil
	}); err != nil {
		fail(w, 500, err)
		return
	}
	a.readAlerts(w, r)
}

func (a *app) testAlert(w http.ResponseWriter, r *http.Request) {
	var input alertWebhookInput
	if !decode(w, r, &input) {
		return
	}
	targetURL := strings.TrimSpace(input.URL)
	if _, err := auth.ValidateOutboundURLWithOptions(targetURL, a.notifier.NetOpts); err != nil {
		fail(w, 400, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(input.Format))
	if format == "" {
		format = "generic"
	}
	if !notify.ValidFormat(format) {
		fail(w, 400, fmt.Errorf("不支持的 Webhook 格式 %q", input.Format))
		return
	}
	secret := input.Secret
	if secret == "" && input.ID != "" && !input.ClearSecret {
		if state, err := a.options.DB.State(r.Context()); err == nil {
			for _, item := range state.Alerts {
				if item.ID == input.ID && item.URL == targetURL && item.EncryptedSecret != "" && a.options.SecretBox != nil && secretbox.IsEncrypted(item.EncryptedSecret) {
					if dec, decErr := a.options.SecretBox.Decrypt(item.EncryptedSecret); decErr == nil {
						secret = dec
					}
					break
				}
			}
		}
	}
	statusCode, latency, err := a.notifier.SendSync(r.Context(), notify.Target{
		ID:     input.ID,
		Name:   strings.TrimSpace(input.Name),
		URL:    targetURL,
		Format: format,
		Secret: secret,
	}, notify.Message{
		Event:       domain.AlertPolicyPublishFailed,
		Title:       "GoAirix OpenVPN 告警测试消息",
		Body:        "这是一条来自管理端的 Webhook 连通性测试消息。",
		Fingerprint: "test",
		At:          time.Now().UTC(),
	})
	if err != nil {
		fail(w, 502, fmt.Errorf("测试告警发送失败：%w", err))
		return
	}
	write(w, 200, map[string]any{
		"StatusCode": statusCode,
		"LatencyMs":  latency.Milliseconds(),
	})
}

func (a *app) emitAlert(ctx context.Context, msg notify.Message) {
	if a.notifier == nil {
		return
	}
	state, err := a.options.DB.State(ctx)
	if err != nil || len(state.Alerts) == 0 {
		return
	}
	targets := make([]notify.Target, 0, len(state.Alerts))
	for _, item := range state.Alerts {
		if !item.Enabled || !slices.Contains(item.Events, msg.Event) {
			continue
		}
		secret := ""
		if item.EncryptedSecret != "" {
			if a.options.SecretBox == nil || !secretbox.IsEncrypted(item.EncryptedSecret) {
				continue
			}
			dec, decErr := a.options.SecretBox.Decrypt(item.EncryptedSecret)
			if decErr != nil {
				continue
			}
			secret = dec
		}
		targets = append(targets, notify.Target{
			ID:     item.ID,
			Name:   item.Name,
			URL:    item.URL,
			Format: item.Format,
			Secret: secret,
		})
	}
	if len(targets) > 0 {
		a.notifier.Enqueue(targets, msg)
	}
}

func (a *app) observeGatewayHealth(ctx context.Context, healthy bool, errDetail string) {
	a.mu.Lock()
	wasUnhealthy := a.gatewayUnhealthy
	a.gatewayUnhealthy = !healthy
	a.mu.Unlock()
	if !healthy && !wasUnhealthy {
		a.emitAlert(ctx, notify.Message{
			Event:       domain.AlertGatewayUnhealthy,
			Title:       "VPN 网关异常",
			Body:        errDetail,
			Fingerprint: "gateway-health",
		})
	}
}
