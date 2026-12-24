// Package wireguard manages one WireGuard interface behind the privileged gateway socket.
package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

// Node IDs are public metadata, not dev-* key-file names.
var nodeName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

const interfaceName = "wg-vpn"
const interfaceOwner = "openvpn-management-wireguard"
const routeProtocol = "186" // Only routes tagged by this manager may be removed/replaced.

type Runtime struct {
	mu  sync.Mutex
	dir string
	run func(context.Context, string, ...string) ([]byte, error)
}

func Open(root string) (*Runtime, error) {
	dir := filepath.Join(root, "wireguard")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("unsafe WireGuard directory")
	}
	if err = os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	r := &Runtime{dir: dir, run: runCommand}
	_, appliedErr := os.Stat(filepath.Join(dir, "applied.json"))
	if appliedErr != nil && !errors.Is(appliedErr, os.ErrNotExist) {
		return nil, appliedErr
	}
	if _, _, err = r.key("server", errors.Is(appliedErr, os.ErrNotExist)); err != nil {
		return nil, fmt.Errorf("load WireGuard server identity: %w", err)
	}
	return r, nil
}
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	data, err := cmd.Output()
	// Tools may echo invalid configuration (including keys) on stderr. Never return that output.
	if err != nil {
		return nil, fmt.Errorf("WireGuard %s operation failed: %w", name, err)
	}
	return data, nil
}

type linkState struct {
	Name  string   `json:"ifname"`
	Alias string   `json:"ifalias"`
	MTU   int      `json:"mtu"`
	Flags []string `json:"flags"`
	Info  struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
}

func (r *Runtime) link(ctx context.Context) (*linkState, error) {
	data, err := r.run(ctx, "ip", "-j", "-d", "link", "show")
	if err != nil {
		return nil, err
	}
	var links []linkState
	if err = json.Unmarshal(data, &links); err != nil {
		return nil, err
	}
	for _, link := range links {
		if link.Name == interfaceName {
			if link.Alias != interfaceOwner || link.Info.Kind != "wireguard" {
				return nil, fmt.Errorf("refusing to manage foreign wg-vpn interface")
			}
			return &link, nil
		}
	}
	return nil, nil
}
func validateDesired(d *domain.WireGuardPolicy) error {
	if d == nil {
		return nil
	}
	if err := d.Config.Validate(); err != nil {
		return err
	}
	if !d.Config.Enabled && len(d.Peers) > 0 {
		return fmt.Errorf("disabled WireGuard has peers")
	}
	mappingState := domain.State{WireGuard: &d.Config, Sites: map[string]domain.Site{}}
	for _, p := range d.Peers {
		if p.SiteID != "" {
			mappingState.Sites[p.SiteID] = domain.Site{ID: p.SiteID, Protocol: domain.ProtocolWireGuard, AccessMode: p.AccessMode, TunnelAddress: p.TunnelIP, Prefixes: p.SitePrefixes, Mappings: p.Mappings, MappingPort: p.MappingPort}
		}
	}
	if err := mappingState.ValidateSites(); err != nil {
		return err
	}
	used := map[string]bool{}
	keys := map[string]bool{}
	var owned []netip.Prefix
	for _, p := range d.Peers {
		if !identityName.MatchString(p.DeviceID) || used[p.DeviceID] || !domain.ValidWireGuardKey(p.PublicKey) || keys[p.PublicKey] || !d.Config.TunnelNetwork.Contains(p.TunnelIP) || p.TunnelIP == d.Config.TunnelNetwork.Addr() || p.TunnelIP == d.Config.TunnelNetwork.Addr().Next() || !d.Config.TunnelNetwork.Contains(p.TunnelIP.Next()) {
			return fmt.Errorf("invalid WireGuard peer")
		}
		if !p.AccessMode.Valid() || p.SiteID == "" && (p.AccessMode != "" || len(p.SitePrefixes) > 0) || p.SiteID != "" && (!nodeName.MatchString(p.SiteID) || len(p.Destinations) > 0 || p.AccessMode == domain.SiteAccessTunnel && len(p.SitePrefixes) > 0 || p.AccessMode.Effective() == domain.SiteAccessLAN && len(p.SitePrefixes) == 0) {
			return fmt.Errorf("invalid WireGuard node role")
		}
		used[p.DeviceID] = true
		keys[p.PublicKey] = true
		node := domain.Site{Protocol: domain.ProtocolWireGuard, AccessMode: p.AccessMode, Prefixes: p.SitePrefixes, Mappings: p.Mappings, MappingPort: p.MappingPort}
		if (len(p.Mappings) > 0 || p.MappingPort != 0) && p.SiteID == "" {
			return fmt.Errorf("mapped peer must be a dedicated node")
		}
		if err := node.ValidateMappings(); err != nil {
			return err
		}
		prefixes := append([]netip.Prefix{netip.PrefixFrom(p.TunnelIP, 32)}, node.AccessPrefixes()...)
		for i, prefix := range prefixes {
			if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() || i > 0 && prefix.Overlaps(d.Config.TunnelNetwork) {
				return fmt.Errorf("invalid WireGuard route")
			}
			for _, old := range owned {
				if prefix.Overlaps(old) {
					return fmt.Errorf("overlapping WireGuard ownership")
				}
			}
			owned = append(owned, prefix)
		}
	}
	return nil
}

type kernelRoute struct {
	Destination string `json:"dst"`
	Gateway     string `json:"gateway"`
	Device      string `json:"dev"`
	Protocol    any    `json:"protocol"`
}

func (r *Runtime) routes(ctx context.Context) ([]kernelRoute, error) {
	data, err := r.run(ctx, "ip", "-N", "-j", "-4", "route", "show", "table", "main")
	if err != nil {
		return nil, err
	}
	var routes []kernelRoute
	err = json.Unmarshal(data, &routes)
	return routes, err
}
func desiredRoutes(d *domain.WireGuardPolicy) []string {
	if d == nil || !d.Config.Enabled {
		return nil
	}
	out := []string{d.Config.TunnelNetwork.String()}
	for _, peer := range d.Peers {
		for _, p := range peer.SitePrefixes {
			out = append(out, p.String())
		}
	}
	slices.Sort(out)
	return out
}
func (r *Runtime) checkLocalPool(ctx context.Context, pool netip.Prefix) error {
	data, err := r.run(ctx, "ip", "-j", "-4", "address", "show")
	if err != nil {
		return err
	}
	var links []struct {
		Name      string `json:"ifname"`
		Addresses []struct {
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err = json.Unmarshal(data, &links); err != nil {
		return err
	}
	for _, l := range links {
		if l.Name == interfaceName {
			continue
		}
		for _, a := range l.Addresses {
			ip, err := netip.ParseAddr(a.Local)
			if err != nil {
				return err
			}
			if pool.Overlaps(netip.PrefixFrom(ip, a.Prefix)) {
				return fmt.Errorf("WireGuard 地址池与网关本地网络冲突")
			}
		}
	}
	return nil
}

// Apply must run behind the shared forwarding barrier. It never enables traffic by itself.
func (r *Runtime) Apply(ctx context.Context, d *domain.WireGuardPolicy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := validateDesired(d); err != nil {
		return err
	}
	if err := r.applyMapped(ctx, d); err != nil {
		return err
	}
	if err := r.applyDirect(ctx, directPolicy(d)); err != nil {
		return err
	}
	return r.saveApplied(d)
}
func (r *Runtime) applyDirect(ctx context.Context, d *domain.WireGuardPolicy) error {
	if err := validateDesired(d); err != nil {
		return err
	}
	link, err := r.link(ctx)
	if err != nil {
		return err
	}
	if d == nil || !d.Config.Enabled {
		if link != nil {
			if _, err = r.run(ctx, "ip", "link", "delete", "dev", interfaceName); err != nil {
				return err
			}
		}
		return nil
	}
	if err = r.checkLocalPool(ctx, d.Config.TunnelNetwork); err != nil {
		return err
	}
	if link == nil {
		if _, err = r.run(ctx, "ip", "link", "add", "dev", interfaceName, "type", "wireguard"); err != nil {
			return err
		}
		// Older iproute2 silently ignores alias during link creation; set it explicitly.
		if _, err = r.run(ctx, "ip", "link", "set", "dev", interfaceName, "alias", interfaceOwner); err != nil {
			_, cleanup := r.run(context.WithoutCancel(ctx), "ip", "link", "del", "dev", interfaceName)
			return errors.Join(err, cleanup)
		}
	}
	private, _, err := r.key("server", false)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", private, d.Config.Port)
	for _, p := range d.Peers {
		_, public, e := r.key(p.DeviceID, false)
		if e != nil {
			return e
		}
		if public != p.PublicKey {
			return fmt.Errorf("WireGuard public identity does not match stored key")
		}
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\n", p.PublicKey)
		if d.Config.EnablePSK {
			psk, e := r.psk(p.DeviceID, true)
			if e != nil {
				return e
			}
			fmt.Fprintf(&b, "PresharedKey = %s\n", psk)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s/32", p.TunnelIP)
		if p.TunnelIPv6.IsValid() && p.TunnelIPv6.Is6() {
			fmt.Fprintf(&b, ", %s/128", p.TunnelIPv6)
		}
		for _, prefix := range p.SitePrefixes {
			fmt.Fprintf(&b, ", %s", prefix)
		}
		b.WriteByte('\n')
	}
	f, err := os.CreateTemp(r.dir, ".sync-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(b.String()); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if _, err = r.run(ctx, "wg", "syncconf", interfaceName, f.Name()); err != nil {
		return err
	}
	if _, err = r.run(ctx, "ip", "-4", "address", "flush", "dev", interfaceName); err != nil {
		return err
	}
	if _, err = r.run(ctx, "ip", "-4", "address", "add", d.Config.TunnelNetwork.Addr().Next().String()+"/32", "dev", interfaceName); err != nil {
		return err
	}
	if d.Config.TunnelNetworkV6.IsValid() {
		gw6, ok := valueobject.TunnelGatewayIPv6(d.Config.TunnelNetworkV6)
		if !ok {
			return fmt.Errorf("invalid WireGuard IPv6 tunnel network")
		}
		_, _ = r.run(ctx, "ip", "-6", "address", "flush", "dev", interfaceName, "scope", "global")
		if _, err = r.run(ctx, "ip", "-6", "address", "add", gw6.String()+"/128", "dev", interfaceName); err != nil {
			return err
		}
	}
	if _, err = r.run(ctx, "ip", "link", "set", "dev", interfaceName, "mtu", strconv.Itoa(d.Config.MTU), "up"); err != nil {
		return err
	}
	routes, err := r.routes(ctx)
	if err != nil {
		return err
	}
	wanted := desiredRoutes(d)
	for _, route := range routes {
		if route.Device == interfaceName && fmt.Sprint(route.Protocol) == routeProtocol && !slices.Contains(wanted, route.Destination) {
			if _, err = r.run(ctx, "ip", "-4", "route", "del", route.Destination, "dev", interfaceName, "proto", routeProtocol); err != nil {
				return err
			}
		}
	}
	for _, prefix := range wanted {
		for _, route := range routes {
			if route.Destination == prefix && (route.Device != interfaceName || fmt.Sprint(route.Protocol) != routeProtocol) {
				return fmt.Errorf("refusing to overwrite unmanaged route %s", prefix)
			}
		}
		if _, err = r.run(ctx, "ip", "-4", "route", "replace", prefix, "dev", interfaceName, "proto", routeProtocol); err != nil {
			return err
		}
	}
	if d.Config.TunnelNetworkV6.IsValid() {
		if _, err = r.run(ctx, "ip", "-6", "route", "replace", d.Config.TunnelNetworkV6.Masked().String(), "dev", interfaceName, "proto", routeProtocol); err != nil {
			return err
		}
	}
	if err = r.verifyDirect(ctx, d); err != nil {
		return err
	}
	return nil
}
func (r *Runtime) saveApplied(d *domain.WireGuardPolicy) error {
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return instance.WriteFile(filepath.Join(r.dir, "applied.json"), data, 0600)
}
func (r *Runtime) Verify(ctx context.Context, d *domain.WireGuardPolicy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.verify(ctx, d); err != nil {
		return err
	}
	// Profile exports depend on public metadata that the kernel cannot verify.
	applied, err := r.readApplied()
	if errors.Is(err, os.ErrNotExist) && d == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if applied == nil && d == nil {
		return nil
	}
	if applied == nil || d == nil || !reflect.DeepEqual(applied.Config, d.Config) || !slices.EqualFunc(applied.Peers, d.Peers, func(a, b domain.WireGuardPeer) bool {
		return a.MappingPort == b.MappingPort && slices.Equal(a.Mappings, b.Mappings) && a.SiteID == b.SiteID && a.AccessMode == b.AccessMode && slices.Equal(a.Destinations, b.Destinations) && a.DeviceID == b.DeviceID && a.PublicKey == b.PublicKey && a.TunnelIP == b.TunnelIP && a.TunnelIPv6 == b.TunnelIPv6 && slices.Equal(a.SitePrefixes, b.SitePrefixes)
	}) {
		return fmt.Errorf("WireGuard public metadata mismatch")
	}
	return nil
}
func (r *Runtime) verify(ctx context.Context, d *domain.WireGuardPolicy) error {
	if err := validateDesired(d); err != nil {
		return err
	}
	if err := r.verifyDirect(ctx, directPolicy(d)); err != nil {
		return err
	}
	return r.verifyMapped(ctx, d)
}
func (r *Runtime) verifyDirect(ctx context.Context, d *domain.WireGuardPolicy) error {
	if err := validateDesired(d); err != nil {
		return err
	}
	link, err := r.link(ctx)
	if err != nil {
		return err
	}
	if d == nil || !d.Config.Enabled {
		if link != nil {
			return fmt.Errorf("disabled WireGuard interface still exists")
		}
		return nil
	}
	if link == nil || link.MTU != d.Config.MTU || !slices.Contains(link.Flags, "UP") {
		return fmt.Errorf("WireGuard interface not ready")
	}
	data, err := r.run(ctx, "ip", "-j", "-4", "address", "show", "dev", interfaceName)
	if err != nil {
		return err
	}
	var addresses []struct {
		Info []struct {
			Local string `json:"local"`
			Bits  int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err = json.Unmarshal(data, &addresses); err != nil {
		return err
	}
	if len(addresses) != 1 || len(addresses[0].Info) != 1 || addresses[0].Info[0].Local != d.Config.TunnelNetwork.Addr().Next().String() || addresses[0].Info[0].Bits != 32 {
		return fmt.Errorf("WireGuard interface address mismatch")
	}
	_, public, err := r.key("server", false)
	if err != nil {
		return err
	}
	for field, want := range map[string]string{"public-key": public, "listen-port": strconv.Itoa(int(d.Config.Port))} {
		got, err := r.run(ctx, "wg", "show", interfaceName, field)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(got)) != want {
			return fmt.Errorf("WireGuard %s mismatch", field)
		}
	}
	got, err := r.run(ctx, "wg", "show", interfaceName, "allowed-ips")
	if err != nil {
		return err
	}
	actual := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(got)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			return fmt.Errorf("invalid WireGuard allowed-ips response")
		}
		actual[parts[0]] = strings.Join(parts[1:], ",")
	}
	if len(actual) != len(d.Peers) {
		return fmt.Errorf("WireGuard peer count mismatch")
	}
	for _, peer := range d.Peers {
		want := []string{peer.TunnelIP.String() + "/32"}
		if peer.TunnelIPv6.IsValid() && peer.TunnelIPv6.Is6() {
			want = append(want, peer.TunnelIPv6.String()+"/128")
		}
		for _, p := range peer.SitePrefixes {
			want = append(want, p.String())
		}
		slices.Sort(want)
		got := strings.Split(actual[peer.PublicKey], ",")
		slices.Sort(got)
		if !slices.Equal(got, want) {
			return fmt.Errorf("WireGuard allowed-ips mismatch")
		}
	}
	if d.Config.EnablePSK {
		pskOut, err := r.run(ctx, "wg", "show", interfaceName, "preshared-keys")
		if err != nil {
			return err
		}
		actualPSK := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(pskOut)), "\n") {
			if line == "" {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) < 2 {
				return fmt.Errorf("invalid WireGuard preshared-keys response")
			}
			actualPSK[parts[0]] = parts[1]
		}
		for _, peer := range d.Peers {
			wantPSK, err := r.psk(peer.DeviceID, false)
			if err != nil {
				return err
			}
			if actualPSK[peer.PublicKey] != wantPSK {
				return fmt.Errorf("WireGuard preshared-key mismatch")
			}
		}
	}
	routes, err := r.routes(ctx)
	if err != nil {
		return err
	}
	var installed []string
	for _, route := range routes {
		if route.Device == interfaceName && fmt.Sprint(route.Protocol) == routeProtocol {
			installed = append(installed, route.Destination)
		}
	}
	slices.Sort(installed)
	if !slices.Equal(installed, desiredRoutes(d)) {
		return fmt.Errorf("WireGuard routes mismatch")
	}
	return nil
}

// PeerStatus reports observations, not a stateful online session.
type PeerStatus struct {
	DeviceID                    string
	Endpoint                    string `json:",omitempty"`
	LastHandshake               time.Time
	ReceiveBytes, TransmitBytes uint64
}

func (r *Runtime) Peers(ctx context.Context) ([]PeerStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, err := r.readApplied()
	if errors.Is(err, os.ErrNotExist) {
		return []PeerStatus{}, nil
	}
	if err != nil {
		return nil, err
	}
	if d == nil || !d.Config.Enabled {
		return []PeerStatus{}, nil
	}
	if err = r.verify(ctx, d); err != nil {
		return nil, err
	}
	rows := make(map[string]*PeerStatus)
	for _, peer := range d.Peers {
		rows[peer.PublicKey] = &PeerStatus{DeviceID: peer.DeviceID}
	}
	sources := []uint16{0}
	for _, peer := range d.Peers {
		if len(peer.Mappings) > 0 {
			sources = append(sources, peer.MappingPort)
		}
	}
	for _, port := range sources {
		for _, field := range []string{"latest-handshakes", "transfer"} {
			var data []byte
			var err error
			if port == 0 {
				data, err = r.run(ctx, "wg", "show", interfaceName, field)
			} else {
				data, err = r.ns(ctx, port, "wg", "show", "wg-node", field)
			}
			if err != nil {
				return nil, err
			}
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if line == "" {
					continue
				}
				parts := strings.Fields(line)
				if len(parts) < 2 || rows[parts[0]] == nil {
					return nil, fmt.Errorf("invalid WireGuard observation")
				}
				first, e := strconv.ParseUint(parts[1], 10, 64)
				if e != nil {
					return nil, e
				}
				row := rows[parts[0]]
				if field == "latest-handshakes" {
					if first > 0 {
						row.LastHandshake = time.Unix(int64(first), 0).UTC()
					}
				} else {
					if len(parts) != 3 {
						return nil, fmt.Errorf("invalid transfer counters")
					}
					row.ReceiveBytes = first
					row.TransmitBytes, e = strconv.ParseUint(parts[2], 10, 64)
					if e != nil {
						return nil, e
					}
				}
			}
		}
		// Best-effort query of live public endpoints for conditional access source-IP/GeoIP checks.
		var epData []byte
		var epErr error
		if port == 0 {
			epData, epErr = r.run(ctx, "wg", "show", interfaceName, "endpoints")
		} else {
			epData, epErr = r.ns(ctx, port, "wg", "show", "wg-node", "endpoints")
		}
		if epErr == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(epData)), "\n") {
				parts := strings.Fields(line)
				if len(parts) >= 2 && rows[parts[0]] != nil && parts[1] != "(none)" {
					rows[parts[0]].Endpoint = parts[1]
				}
			}
		}
	}
	result := make([]PeerStatus, 0, len(rows))
	for _, row := range rows {
		result = append(result, *row)
	}
	slices.SortFunc(result, func(a, b PeerStatus) int { return strings.Compare(a.DeviceID, b.DeviceID) })
	return result, nil
}
