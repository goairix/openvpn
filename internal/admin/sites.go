package admin

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/goairix/openvpn/deploy/windows"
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
	st, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	needsCleanup := st.Sites[r.PathValue("id")].TunnelAddress.IsValid()
	for _, d := range st.Devices {
		if d.SiteID == r.PathValue("id") && !d.Revoked {
			needsCleanup = true
		}
	}
	if !needsCleanup {
		a.publish(w, r)
		return
	}
	if a.options.Devices == nil {
		fail(w, 503, fmt.Errorf("节点凭证服务不可用，删除清理待重试"))
		return
	}
	for _, d := range st.Devices {
		if d.SiteID == r.PathValue("id") && !d.Revoked {
			if err = a.options.Devices.Revoke(r.Context(), d.ID, principal(r).ID); err != nil {
				fail(w, 409, err)
				return
			}
		}
	}
	if err = a.options.Devices.ReleaseDeletedSiteAddress(r.Context(), principal(r).ID, r.PathValue("id")); err != nil {
		fail(w, 409, err)
		return
	}
	a.publish(w, r)
}
func (a *app) siteProfile(w http.ResponseWriter, r *http.Request) {
	var config *windows.Config
	var requestedSite domain.Site
	if format := r.URL.Query().Get("format"); format != "" {
		if format != "windows" {
			fail(w, 400, fmt.Errorf("不支持的下载格式"))
			return
		}
		var input struct{ LanAddress string }
		if !decode(w, r, &input) {
			return
		}
		state, err := a.options.DB.State(r.Context())
		if err != nil {
			fail(w, 500, err)
			return
		}
		site := state.Sites[r.PathValue("id")]
		requestedSite = site
		ip, err := netip.ParseAddr(input.LanAddress)
		valid := err == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback()
		contained := false
		for _, prefix := range site.Prefixes {
			// Subnet network and broadcast addresses are not usable LAN host addresses.
			if valid && prefix.Contains(ip) {
				raw := ip.As4()
				n := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
				mask := uint32(0xffffffff) >> prefix.Bits()
				contained = prefix.Bits() >= 31 || (ip != prefix.Masked().Addr() && n&mask != mask)
				if contained {
					break
				}
			}
		}
		if site.AccessMode == domain.SiteAccessTunnel {
			contained = input.LanAddress == ""
		}
		if !contained || !site.Enabled || site.Deleted || site.Protocol != domain.ProtocolWireGuard || state.WireGuard == nil {
			fail(w, 400, fmt.Errorf("请选择已启用的 WireGuard 节点，并填写其承载网段内的 Windows 内网 IPv4 地址"))
			return
		}
		config = &windows.Config{SiteID: site.ID, DeploymentID: site.DeploymentID, AccessMode: string(site.AccessMode.Effective()), LanAddress: input.LanAddress}

	}
	delivery, err := a.options.Devices.DownloadForSite(r.Context(), principal(r).ID, r.PathValue("id"))
	if err != nil {
		fail(w, 409, err)
		return
	}
	if err = a.options.DB.Record(r.Context(), principal(r).ID, "site.profile.download "+r.PathValue("id")); err != nil {
		fail(w, 500, err)
		return
	}
	if config != nil {
		state, err := a.options.DB.State(r.Context())
		if err != nil {
			fail(w, 500, err)
			return
		}
		if !reflect.DeepEqual(state.Sites[config.SiteID], requestedSite) {
			fail(w, 409, fmt.Errorf("节点配置已变更，请重新下载"))
			return
		}
		for _, d := range state.Devices {
			if d.ID == delivery.DeviceID && d.SiteID == config.SiteID && d.Enabled && !d.Revoked && !d.Pending {
				config.TunnelAddress, config.PublicKey = d.TunnelIP.String(), d.PublicKey
			}
		}
		if config.TunnelAddress == "" {
			fail(w, 409, fmt.Errorf("节点凭证已变更，请重新下载"))
			return
		}
		bundle, err := windows.Bundle(delivery.Profile, *config)
		if err != nil {
			fail(w, 500, fmt.Errorf("无法生成 Windows 部署包"))
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-windows.zip"`, config.DeploymentID))
		_, _ = w.Write(bundle)
		return
	}
	state, e := a.options.DB.State(r.Context())
	if e != nil {
		fail(w, 500, e)
		return
	}
	node := state.Sites[r.PathValue("id")]
	if !domain.ValidDeploymentID(node.DeploymentID) {
		fail(w, 409, fmt.Errorf("节点部署标识未初始化，请重新保存节点"))
		return
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.ovpn"`, node.DeploymentID))
	if delivery.Protocol == domain.ProtocolWireGuard {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, node.DeploymentID))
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
