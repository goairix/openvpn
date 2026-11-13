package admin

import (
	"net/http"
	"time"

	"openvpn-management/internal/domain"
	"openvpn-management/internal/runtimevpn"
)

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
		runtimevpn.Session
		UserID      string
		Username    string
		DisplayName string
	}
	rows := make([]row, 0, len(live))
	online := make(map[string]bool)
	for _, session := range live {
		user, known := owners[session.CommonName]
		if known {
			online[user.ID] = true
		}
		rows = append(rows, row{Session: session, UserID: user.ID, Username: user.Username, DisplayName: user.DisplayName})
	}
	write(w, 200, map[string]any{"Available": true, "ObservedAt": now, "Sessions": rows, "OnlineUsers": len(online)})
}
