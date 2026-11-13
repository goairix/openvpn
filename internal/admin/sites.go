package admin

import (
	"io"
	"net/http"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/runtime/wireguard"
	"sort"
	"time"
)

// sitesStatus exposes only site bindings; private profiles use a separate audited POST.
func (a *app) sitesStatus(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	type row struct {
		domain.Site
		TunnelIP, CredentialState   string
		Online                      bool
		Available                   bool
		LastHandshake               time.Time
		ReceiveBytes, TransmitBytes uint64
	}
	online := map[string]bool{}
	available := false
	if a.options.Sessions != nil {
		live, e := a.options.Sessions(r.Context())
		available = e == nil
		for _, s := range live {
			online[s.CommonName] = true
		}
	}
	wgAvailable := false
	wgPeers := map[string]wireguard.PeerStatus{}
	if a.options.WireGuardPeers != nil {
		peers, e := a.options.WireGuardPeers(r.Context())
		wgAvailable = e == nil
		if wgAvailable {
			for _, p := range peers {
				wgPeers[p.DeviceID] = p
			}
		}
	}
	rows := []row{}
	for _, site := range state.Sites {
		if site.Deleted {
			continue
		}
		item := row{Site: site, CredentialState: "待签发", Available: available}
		if site.Protocol == domain.ProtocolWireGuard {
			item.Available = wgAvailable
		}
		for _, d := range state.Devices {
			if d.SiteID == site.ID && d.Revoked {
				item.CredentialState = "已吊销"
			}
		}
		for _, d := range state.Devices {
			if d.SiteID != site.ID || d.Revoked {
				continue
			}
			item.TunnelIP = d.TunnelIP.String()
			if d.Protocol == domain.ProtocolWireGuard {
				p := wgPeers[d.ID]
				item.LastHandshake = p.LastHandshake
				item.ReceiveBytes = p.ReceiveBytes
				item.TransmitBytes = p.TransmitBytes
			} else {
				item.Online = online[d.ID]
			}
			item.CredentialState = "有效"
			if d.Pending {
				item.CredentialState = "待发布"
			} else if !d.Enabled {
				item.CredentialState = "待吊销"
			}
		}
		rows = append(rows, item)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	write(w, 200, map[string]any{"Sites": rows, "Available": available})
}
func (a *app) saveSite(w http.ResponseWriter, r *http.Request) {
	var input domain.Site
	if !decode(w, r, &input) {
		return
	}
	input.ID = r.PathValue("id")
	if _, err := a.options.DB.SaveSite(r.Context(), principal(r).ID, input); err != nil {
		fail(w, 400, err)
		return
	}
	a.publish(w, r)
}
func (a *app) deleteSite(w http.ResponseWriter, r *http.Request) {
	if err := a.options.DB.DeleteSite(r.Context(), principal(r).ID, r.PathValue("id")); err != nil {
		fail(w, 400, err)
		return
	}
	a.publish(w, r)
}
func (a *app) siteProfile(w http.ResponseWriter, r *http.Request) {
	delivery, err := a.options.Devices.DownloadForSite(r.Context(), principal(r).ID, r.PathValue("id"))
	if err != nil {
		fail(w, 409, err)
		return
	}
	if err = a.options.DB.Record(r.Context(), principal(r).ID, "site.profile.download "+r.PathValue("id")); err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", `attachment; filename="site.ovpn"`)
	if delivery.Protocol == domain.ProtocolWireGuard {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="home-site.conf"`)
	}
	_, _ = io.WriteString(w, delivery.Profile)
}
func (a *app) revokeSiteProfile(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	site, ok := state.Sites[r.PathValue("id")]
	if !ok || site.Deleted {
		http.NotFound(w, r)
		return
	}
	if err = a.options.DB.Record(r.Context(), principal(r).ID, "site.profile.revoke "+site.ID); err != nil {
		fail(w, 500, err)
		return
	}
	for _, d := range state.Devices {
		if d.SiteID == site.ID && !d.Revoked {
			if err = a.options.Devices.Revoke(r.Context(), d.ID, principal(r).ID); err != nil {
				fail(w, 409, err)
				return
			}
		}
	}
	a.publish(w, r)
}
