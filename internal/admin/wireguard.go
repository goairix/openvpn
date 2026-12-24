package admin

import (
	"net/http"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
)

func (a *app) readWireGuard(w http.ResponseWriter, r *http.Request) {
	a.wireGuardHandler.Read(w, r)
}
func (a *app) saveWireGuard(w http.ResponseWriter, r *http.Request) {
	if a.wireGuardHandler.Save(w, r, principal(r).ID) {
		a.publish(w, r)
	}
}
func wireGuardCredentialState(state domain.State, userID string) string {
	rank := 0
	status := "待签发"
	set := func(r int, label string) {
		if r > rank {
			rank = r
			status = label
		}
	}
	for _, d := range state.Devices {
		if d.UserID != userID || d.SiteID != "" || d.Protocol != domain.ProtocolWireGuard {
			continue
		}
		switch {
		case d.Revoked:
			set(1, "已吊销")
		case !d.Enabled && !d.Pending:
			set(2, "待吊销")
		case d.Pending:
			set(3, "待发布")
		default:
			set(4, "有效")
		}
	}
	return status
}
func (a *app) downloadWireGuard(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.DownloadWireGuardProfile(w, r, principal(r).ID)
}
func (a *app) revokeWireGuard(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.RevokeMyWireGuard(w, r, principal(r).ID)
}

// WireGuard reports observations, not connection sessions; a quiet peer is not proven offline.
func (a *app) wireGuardPeers(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	type row struct {
		wireguard.PeerStatus
		Name, Username, SiteID, TunnelIP, DeviceName string
	}
	rows := []row{}
	available := false
	if a.options.WireGuardPeers != nil {
		peers, e := a.options.WireGuardPeers(r.Context())
		available = e == nil
		if available {
			for _, p := range peers {
				for _, d := range state.Devices {
					if d.ID != p.DeviceID || d.Protocol != domain.ProtocolWireGuard || d.Revoked {
						continue
					}
					u := state.User(d.UserID)
					name := u.DisplayName
					if name == "" {
						name = u.Username
					}
					devName := deviceDisplayName(d)
					if d.SiteID != "" {
						name = state.Sites[d.SiteID].Name
						devName = ""
					}
					rows = append(rows, row{PeerStatus: p, Name: name, Username: u.Username, SiteID: d.SiteID, TunnelIP: d.TunnelIP.String(), DeviceName: devName})
				}
			}
		}
	}
	write(w, 200, map[string]any{"Available": available, "Peers": rows})
}
