package admin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/instance"
)

func configRevision(config *domain.Config) string {
	data, _ := json.Marshal(config)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (a *app) previewConfig(w http.ResponseWriter, r *http.Request) {
	var config domain.Config
	if !decode(w, r, &config) {
		return
	}
	next, err := instance.Normalize(config)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if err := instance.ValidateSplitDNS(next); err != nil {
		fail(w, 400, err)
		return
	}
	current, err := a.options.ReadConfig(r.Context())
	if err != nil {
		fail(w, 502, err)
		return
	}
	redownload := current != nil && (current.PublicHost != next.PublicHost || current.Port != next.Port || protocol(*current) != next.Protocol || current.MTU != next.MTU)
	write(w, 200, map[string]any{"Current": current, "Candidate": next, "Revision": configRevision(current), "Redownload": redownload})
}

func protocol(config domain.Config) string {
	if config.Protocol == "" {
		return "udp"
	}
	return config.Protocol
}

func (a *app) config(w http.ResponseWriter, r *http.Request) {
	var config domain.Config
	if !decode(w, r, &config) {
		return
	}
	next, err := instance.Normalize(config)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if err := instance.ValidateSplitDNS(next); err != nil {
		fail(w, 400, err)
		return
	}
	current, err := a.options.ReadConfig(r.Context())
	if err != nil {
		fail(w, 502, err)
		return
	}
	if r.Header.Get("X-Config-Revision") != configRevision(current) {
		fail(w, 409, errors.New("生效配置已变化或缺少预览，请重新预览"))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 50*time.Second)
	defer cancel()
	if err := a.publishConfig(ctx, current, next, principal(r).ID); err != nil {
		fail(w, 409, err)
		return
	}
	write(w, 200, struct{}{})
}

func (a *app) publishConfig(ctx context.Context, previous *domain.Config, next domain.Config, actor string) error {
	if err := a.options.ConfigBarrier(ctx, true); err != nil {
		return fmt.Errorf("暂停 VPN 转发失败: %w", err)
	}
	apply := func(config *domain.Config, action string) error {
		state, err := a.options.DB.State(ctx)
		if err != nil {
			return err
		}
		if reflect.DeepEqual(state.Instance, config) {
			err = a.options.DB.Record(ctx, actor, action)
		} else {
			err = a.options.DB.Update(ctx, actor, action, func(state *domain.State) error { state.Instance = config; return nil })
		}
		if err != nil {
			return err
		}
		result := a.options.Publisher.PublishLatest(ctx)
		a.mu.Lock()
		a.last = result
		a.mu.Unlock()
		if result.State != "applied" {
			return fmt.Errorf("策略发布失败: %v", result.Err)
		}
		return a.options.ConfigBarrier(ctx, false)
	}
	err := a.options.PublishConfig(ctx, next)
	if err == nil {
		if err = apply(&next, "openvpn.configure"); err == nil {
			return nil
		}
		// A lost response from barrier removal can leave forwarding open.
		if pauseErr := a.options.ConfigBarrier(ctx, true); pauseErr != nil {
			return fmt.Errorf("发布状态未确认，无法确认 VPN 转发已暂停: %w", errors.Join(err, pauseErr))
		}
	} else if previous != nil {
		// The gateway normally restores the previous file itself. Check the actual listener before releasing traffic.
		active, readErr := a.options.ReadConfig(ctx)
		if readErr == nil && configRevision(active) == configRevision(previous) && a.options.ConfigReady(ctx) == nil {
			if recoveryErr := apply(previous, "openvpn.rollback"); recoveryErr == nil {
				return fmt.Errorf("发布失败，已恢复上一版: %w", err)
			}
		}
	}
	if previous != nil {
		if rollbackErr := a.options.PublishConfig(ctx, *previous); rollbackErr == nil {
			if recoveryErr := apply(previous, "openvpn.rollback"); recoveryErr == nil {
				return fmt.Errorf("发布失败，已恢复上一版: %w", err)
			}
		}
	}
	return fmt.Errorf("发布失败，VPN 转发保持暂停，请检查配置后重新发布: %w", err)
}
