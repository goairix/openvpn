package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/runtime/vpn"
)

func (a *app) disconnectSession(w http.ResponseWriter, r *http.Request) {
	var target vpn.SessionTarget
	if !decode(w, r, &target) {
		return
	}
	if err := target.Validate(); err != nil {
		fail(w, 400, err)
		return
	}
	if a.options.Disconnect == nil {
		fail(w, 503, errors.New("网关不支持主动断开会话"))
		return
	}
	actor := principal(r).ID
	detail := fmt.Sprintf(" client=%s certificate=%q remote=%q connected=%s", target.ClientID, target.CommonName, target.RemoteAddress, target.ConnectedAt.Format(time.RFC3339Nano))
	// Persist intent before affecting a live connection; never disconnect without an audit trail.
	if err := a.options.DB.Record(r.Context(), actor, "session.disconnect.requested"+detail); err != nil {
		fail(w, 500, err)
		return
	}
	// After intent is durable, finish the bounded operation even if the browser closes.
	operation, stop := context.WithTimeout(context.WithoutCancel(r.Context()), 7*time.Second)
	err := a.options.Disconnect(operation, target)
	stop()
	outcome := "session.disconnect.succeeded"
	if err != nil {
		// A transport error can arrive after the daemon acted; do not claim it stayed connected.
		outcome = "session.disconnect.unconfirmed"
	}
	// Closing the browser must not discard the result of an operation already performed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if auditErr := a.options.DB.Record(ctx, actor, outcome+detail); auditErr != nil {
		fail(w, 500, fmt.Errorf("断开请求已处理，但结果审计写入失败，请刷新会话状态: %w", auditErr))
		return
	}
	if err != nil {
		fail(w, 409, err)
		return
	}
	write(w, 200, struct{}{})
}

func (a *app) sessionsStatus(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	if a.options.Sessions == nil {
		write(w, 200, map[string]any{"Available": false, "ObservedAt": now})
		return
	}
	live, err := a.options.Sessions(r.Context())
	if err != nil {
		write(w, 200, map[string]any{"Available": false, "ObservedAt": now})
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	users := make(map[string]domain.User)
	for _, user := range state.Users {
		users[user.ID] = user
	}
	owners := make(map[string]domain.User)
	for _, item := range state.Devices {
		if user, ok := users[item.UserID]; ok {
			owners[item.ID] = user
		}
	}
	type row struct {
		vpn.Session
		UserID      string
		Username    string
		DisplayName string
		DeviceName  string
		SiteID      string
	}
	rows := make([]row, 0, len(live))
	online := make(map[string]bool)
	for _, session := range live {
		user, known := owners[session.CommonName]
		if known {
			online[user.ID] = true
		}
		item := row{Session: session, UserID: user.ID, Username: user.Username, DisplayName: user.DisplayName}
		for _, d := range state.Devices {
			if d.ID == session.CommonName {
				if d.SiteID != "" {
					item.SiteID = d.SiteID
					item.DisplayName = "节点：" + state.Sites[d.SiteID].Name
				} else {
					item.DeviceName = deviceDisplayName(d)
				}
				break
			}
		}
		rows = append(rows, item)
	}
	write(w, 200, map[string]any{"Available": true, "ObservedAt": now, "Sessions": rows, "OnlineUsers": len(online)})
}
