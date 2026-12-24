package admin

import (
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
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
		// A failed deletion remains visible until both the reservation and all keys are cleared.
		if site.Deleted && site.MappingPort == 0 && !site.TunnelAddress.IsValid() && !slices.ContainsFunc(state.Devices, func(d domain.Device) bool { return d.SiteID == site.ID && !d.Revoked }) {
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
	ports := (domain.WireGuardConfig{}).EffectiveMappingPorts()
	if state.WireGuard != nil {
		ports = state.WireGuard.EffectiveMappingPorts()
	}
	write(w, 200, map[string]any{"Sites": rows, "Available": available, "MappingPorts": ports})
}
func (a *app) saveSite(w http.ResponseWriter, r *http.Request) {
	if a.siteHandler.Save(w, r, principal(r).ID) {
		a.publish(w, r)
	}
}
func (a *app) deleteSite(w http.ResponseWriter, r *http.Request) {
	if !a.siteHandler.Delete(w, r, principal(r).ID) {
		return
	}
	if !a.siteCredentialHandler.CleanupDeletedSite(w, r, principal(r).ID, r.PathValue("id")) {
		return
	}
	a.publish(w, r)
}
func (a *app) siteProfile(w http.ResponseWriter, r *http.Request) {
	a.siteCredentialHandler.DownloadProfile(w, r, principal(r).ID, r.PathValue("id"))
}
func (a *app) revokeSiteProfile(w http.ResponseWriter, r *http.Request) {
	if a.siteCredentialHandler.RevokeProfile(w, r, principal(r).ID, r.PathValue("id")) {
		a.publish(w, r)
	}
}
