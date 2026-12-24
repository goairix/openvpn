package wireguard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

// Each isolated node owns a public socket, veth and NAT conntrack namespace.
// The inventory precedes changes; failures retain ownership and keep publication blocked.
type mappedRecord struct {
	Port          uint16
	Peer          domain.WireGuardPeer
	Config        domain.WireGuardConfig
	RulesHash     string
	NamespaceName string // Persisted random reservation before namespace creation.
	NamespaceID   string // Kernel identity prevents cleanup of a replaced, foreign namespace.
}

func directPolicy(d *domain.WireGuardPolicy) *domain.WireGuardPolicy {
	if d == nil {
		return nil
	}
	out := *d
	out.Peers = nil
	for _, p := range d.Peers {
		if len(p.Mappings) == 0 {
			out.Peers = append(out.Peers, p)
		}
	}
	return &out
}
func mappedNamespace(port uint16) string { return fmt.Sprintf("openvpn-map-%d", port) }
func (r *Runtime) mappedInventory() ([]mappedRecord, error) {
	b, err := os.ReadFile(filepath.Join(r.dir, "mapped.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []mappedRecord
	err = json.Unmarshal(b, &out)
	return out, err
}
func (r *Runtime) saveMapped(rows []mappedRecord) error {
	b, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	if e = instance.WriteFile(filepath.Join(r.dir, "mapped.json"), b, 0600); e != nil {
		return e
	}
	// Make the random ownership reservation durable before creating kernel objects.
	directory, e := os.Open(r.dir)
	if e != nil {
		return e
	}
	defer directory.Close()
	return directory.Sync()
}

var reservedNamespace = regexp.MustCompile(`^openvpn-map-[0-9]+-[a-f0-9]{16}$`)

func namespaceName(row mappedRecord) string {
	if row.NamespaceName != "" {
		return row.NamespaceName
	}
	return mappedNamespace(row.Port)
}
func (r *Runtime) mappedName(port uint16) (string, error) {
	rows, err := r.mappedInventory()
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		if row.Port == port {
			return namespaceName(row), nil
		}
	}
	return "", fmt.Errorf("missing namespace reservation")
}
func (r *Runtime) ns(ctx context.Context, port uint16, name string, args ...string) ([]byte, error) {
	namespace, err := r.mappedName(port)
	if err != nil {
		return nil, err
	}
	command := []string{"netns", "exec", namespace, name}
	command = append(command, args...)
	return r.run(ctx, "ip", command...)
}
func (r *Runtime) mappedNamespaces(ctx context.Context) (map[string]bool, error) {
	b, e := r.run(ctx, "ip", "-j", "netns", "list")
	if e != nil {
		return nil, e
	}
	// iproute2 emits no JSON when /run/netns does not exist on a fresh host.
	if strings.TrimSpace(string(b)) == "" {
		return map[string]bool{}, nil
	}
	var rows []struct{ Name string }
	if e = json.Unmarshal(b, &rows); e != nil {
		return nil, e
	}
	out := map[string]bool{}
	for _, row := range rows {
		out[row.Name] = true
	}
	return out, nil
}
func (r *Runtime) mappedLinks(ctx context.Context, port uint16) ([]linkState, error) {
	b, e := r.ns(ctx, port, "ip", "-j", "-d", "link", "show")
	if e != nil {
		return nil, e
	}
	var rows []linkState
	e = json.Unmarshal(b, &rows)
	return rows, e
}
func (r *Runtime) removeMapped(ctx context.Context, row mappedRecord) error {
	namespaces, e := r.mappedNamespaces(ctx)
	if e != nil {
		return e
	}
	ns := namespaceName(row)
	dev := domain.MappingInterface(row.Port)
	if namespaces[ns] {
		id, err := r.ns(ctx, row.Port, "readlink", "/proc/self/ns/net")
		if err != nil {
			return err
		}
		if row.NamespaceID != "" && strings.TrimSpace(string(id)) != row.NamespaceID {
			return fmt.Errorf("refusing replaced namespace %s", ns)
		}
		incomplete := row.NamespaceID == ""
		if incomplete && (!reservedNamespace.MatchString(row.NamespaceName) || !strings.HasPrefix(row.NamespaceName, mappedNamespace(row.Port)+"-")) {
			return fmt.Errorf("refusing unverified namespace %s", ns)
		}
		links, e := r.mappedLinks(ctx, row.Port)
		if e != nil {
			return e
		}
		for _, l := range links {
			if !kernelFallback(l) && (incomplete || l.Alias != interfaceOwner) {
				return fmt.Errorf("refusing foreign link in %s", ns)
			}
		}
		// Explicit deletion breaks the socket/namespace reference cycle before unmount.
		for _, l := range links {
			if !kernelFallback(l) {
				if _, e = r.ns(ctx, row.Port, "ip", "link", "del", l.Name); e != nil {
					return e
				}
			}
		}
		if _, e = r.run(ctx, "ip", "netns", "del", ns); e != nil {
			return e
		}
	}
	data, e := r.run(ctx, "ip", "-j", "-d", "link", "show")
	if e != nil {
		return e
	}
	var links []linkState
	if e = json.Unmarshal(data, &links); e != nil {
		return e
	}
	for _, l := range links {
		if l.Name == dev || l.Name == dev+"w" {
			if l.Alias != interfaceOwner {
				return fmt.Errorf("foreign mapped link %s", l.Name)
			}
			if _, e = r.run(ctx, "ip", "link", "del", l.Name); e != nil {
				return e
			}
		}
	}
	return nil
}
func (r *Runtime) checkMappedRoutes(ctx context.Context, p domain.WireGuardPeer) error {
	routes, e := r.routes(ctx)
	if e != nil {
		return e
	}
	targets := []netip.Prefix{domain.MappingTransit(p.MappingPort)}
	for _, m := range p.Mappings {
		targets = append(targets, m.Access)
	}
	for _, want := range targets {
		if e = r.checkLocalPool(ctx, want); e != nil {
			return e
		}
		for _, route := range routes {
			prefix, e := netip.ParsePrefix(route.Destination)
			if e != nil || prefix.Bits() == 0 {
				continue
			}
			if want.Overlaps(prefix) {
				return fmt.Errorf("映射路由 %s 与已有路由 %s 冲突", want, prefix)
			}
		}
	}
	return nil
}
func mappedRules(p domain.WireGuardPeer) string {
	var b strings.Builder
	b.WriteString("table ip node_mapping {\n chain input { type filter hook input priority filter; policy drop; }\n chain output { type filter hook output priority filter; policy drop; }\n chain forward { type filter hook forward priority filter; policy drop;\n iifname \"uplink\" oifname \"wg-node\" ct direction original accept\n iifname \"wg-node\" oifname \"uplink\" ct direction reply ct state established accept\n }\n chain prerouting { type nat hook prerouting priority dstnat; policy accept;\n")
	for _, m := range p.Mappings {
		fmt.Fprintf(&b, " iifname \"uplink\" dnat ip prefix to ip daddr map { %s : %s }\n", m.Access, m.Real)
	}
	b.WriteString(" }\n}\n")
	return b.String()
}
func (r *Runtime) mappedRuleHash(ctx context.Context, port uint16) (string, error) {
	b, e := r.ns(ctx, port, "nft", "-s", "list", "table", "ip", "node_mapping")
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
func (r *Runtime) createMapped(ctx context.Context, config domain.WireGuardConfig, p domain.WireGuardPeer) (string, error) {
	port := p.MappingPort
	ns, err := r.mappedName(port)
	if err != nil {
		return "", err
	}
	dev := domain.MappingInterface(port)
	transit := domain.MappingTransit(port)
	rootIP, insideIP := transit.Addr(), transit.Addr().Next()
	rules := filepath.Join(r.dir, ".mapped-nft")
	if e := instance.WriteFile(rules, []byte(mappedRules(p)), 0600); e != nil {
		return "", e
	}
	defer os.Remove(rules)
	if _, e := r.ns(ctx, port, "nft", "-f", rules); e != nil {
		return "", e
	}
	commands := [][]string{
		{"ip", "link", "add", dev, "type", "veth", "peer", "name", dev + "p"},
		{"ip", "link", "set", dev, "alias", interfaceOwner},
		{"ip", "link", "set", dev + "p", "alias", interfaceOwner},
		{"ip", "link", "set", dev + "p", "netns", ns},
		{"ip", "-n", ns, "link", "set", dev + "p", "name", "uplink"},
		{"ip", "addr", "add", rootIP.String() + "/31", "dev", dev},
		{"ip", "link", "set", dev, "mtu", strconv.Itoa(config.MTU), "up"},
		{"ip", "-n", ns, "addr", "add", insideIP.String() + "/31", "dev", "uplink"},
		{"ip", "-n", ns, "link", "set", "uplink", "mtu", strconv.Itoa(config.MTU), "up"},
		{"ip", "-n", ns, "link", "set", "lo", "up"},
		{"ip", "link", "add", dev + "w", "type", "wireguard"},
		{"ip", "link", "set", dev + "w", "alias", interfaceOwner},
	}
	for _, c := range commands {
		if _, e := r.run(ctx, c[0], c[1:]...); e != nil {
			return "", e
		}
	}
	private, _, e := r.key("server", false)
	if e != nil {
		return "", e
	}
	_, public, e := r.key(p.DeviceID, false)
	if e != nil {
		return "", e
	}
	if public != p.PublicKey {
		return "", fmt.Errorf("mapped peer key mismatch")
	}
	var conf strings.Builder
	fmt.Fprintf(&conf, "[Interface]\nPrivateKey = %s\nListenPort = %d\n\n[Peer]\nPublicKey = %s\n", private, port, p.PublicKey)
	if config.EnablePSK {
		psk, e := r.psk(p.DeviceID, true)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&conf, "PresharedKey = %s\n", psk)
	}
	fmt.Fprintf(&conf, "AllowedIPs = %s/32", p.TunnelIP)
	for _, prefix := range p.SitePrefixes {
		fmt.Fprintf(&conf, ", %s", prefix)
	}
	conf.WriteByte('\n')
	path := filepath.Join(r.dir, ".mapped-sync")
	if e = instance.WriteFile(path, []byte(conf.String()), 0600); e != nil {
		return "", e
	}
	defer os.Remove(path)
	if _, e = r.run(ctx, "wg", "syncconf", dev+"w", path); e != nil {
		return "", fmt.Errorf("节点 %s UDP 端口 %d 配置失败: %w", p.SiteID, port, e)
	}
	// Bring up in the public namespace first so the socket is bound there.
	if _, e = r.run(ctx, "ip", "link", "set", dev+"w", "up"); e != nil {
		return "", fmt.Errorf("节点 %s UDP 端口 %d 无法监听: %w", p.SiteID, port, e)
	}
	for _, c := range [][]string{
		{"ip", "link", "set", dev + "w", "netns", ns},
		{"ip", "-n", ns, "link", "set", dev + "w", "name", "wg-node"},
		{"ip", "-n", ns, "link", "set", "wg-node", "mtu", strconv.Itoa(config.MTU), "up"},
		{"ip", "-n", ns, "addr", "add", config.TunnelNetwork.Addr().Next().String() + "/32", "dev", "wg-node"},
		{"ip", "-n", ns, "route", "add", "default", "via", rootIP.String(), "dev", "uplink", "proto", routeProtocol},
	} {
		if _, e = r.run(ctx, c[0], c[1:]...); e != nil {
			return "", e
		}
	}
	if _, e = r.ns(ctx, port, "sysctl", "-qw", "net.ipv4.ip_forward=1"); e != nil {
		return "", e
	}
	for _, prefix := range p.SitePrefixes {
		if _, e = r.ns(ctx, port, "ip", "route", "add", prefix.String(), "dev", "wg-node", "proto", routeProtocol); e != nil {
			return "", e
		}
	}
	for _, m := range p.Mappings {
		if _, e = r.run(ctx, "ip", "route", "add", m.Access.String(), "via", insideIP.String(), "dev", dev, "proto", routeProtocol); e != nil {
			return "", e
		}
	}
	return r.mappedRuleHash(ctx, port)
}
func (r *Runtime) applyMapped(ctx context.Context, d *domain.WireGuardPolicy) error {
	rows, e := r.mappedInventory()
	if e != nil {
		return e
	}
	wanted := map[uint16]domain.WireGuardPeer{}
	if d != nil && d.Config.Enabled {
		for _, p := range d.Peers {
			if len(p.Mappings) > 0 {
				wanted[p.MappingPort] = p
			}
		}
	}
	if len(rows) == 0 && len(wanted) == 0 {
		return nil
	}
	// Rebuild only changed or drifted namespaces. Healthy nodes keep conntrack and handshakes.
	kept := []mappedRecord{}
	for _, row := range rows {
		p, ok := wanted[row.Port]
		if ok && reflect.DeepEqual(row.Peer, p) && row.Config.MTU == d.Config.MTU && row.Config.TunnelNetwork == d.Config.TunnelNetwork && row.Config.EnablePSK == d.Config.EnablePSK && row.Config.PSKGeneration == d.Config.PSKGeneration && r.verifyMappedRow(ctx, row) == nil {
			row.Config = d.Config
			kept = append(kept, row)
			delete(wanted, row.Port)
			continue
		}
		if e = r.removeMapped(ctx, row); e != nil {
			return e
		}
	}
	if e = r.saveMapped(kept); e != nil {
		return e
	}
	ports := make([]int, 0, len(wanted))
	for port := range wanted {
		ports = append(ports, int(port))
	}
	slices.Sort(ports)
	for _, number := range ports {
		p := wanted[uint16(number)]
		namespaces, e := r.mappedNamespaces(ctx)
		if e != nil {
			return e
		}
		var nonce [8]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return e
		}
		name := fmt.Sprintf("%s-%x", mappedNamespace(p.MappingPort), nonce)
		if namespaces[name] {
			return fmt.Errorf("refusing foreign mapped namespace")
		}
		if e = r.checkMappedRoutes(ctx, p); e != nil {
			return e
		}
		row := mappedRecord{Port: p.MappingPort, Peer: p, Config: d.Config, NamespaceName: name}
		kept = append(kept, row)
		if e = r.saveMapped(kept); e != nil {
			return e
		}
		if _, e = r.run(ctx, "ip", "netns", "add", name); e != nil {
			return e
		}
		identity, e := r.ns(ctx, p.MappingPort, "readlink", "/proc/self/ns/net")
		if e != nil {
			return e
		}
		kept[len(kept)-1].NamespaceID = strings.TrimSpace(string(identity))
		if e = r.saveMapped(kept); e != nil {
			return e
		}
		hash, e := r.createMapped(ctx, d.Config, p)
		if e != nil {
			return e
		}
		kept[len(kept)-1].RulesHash = hash
		if e = r.saveMapped(kept); e != nil {
			return e
		}
	}
	return r.verifyMapped(ctx, d)
}
func (r *Runtime) verifyMappedRow(ctx context.Context, row mappedRecord) error {
	port := row.Port
	p := row.Peer
	dev := domain.MappingInterface(port)
	identity, e := r.ns(ctx, port, "readlink", "/proc/self/ns/net")
	if e != nil || strings.TrimSpace(string(identity)) != row.NamespaceID || row.NamespaceID == "" {
		return fmt.Errorf("mapped namespace identity mismatch")
	}
	rootLinks, e := r.run(ctx, "ip", "-j", "-d", "link", "show", "dev", dev)
	if e != nil {
		return e
	}
	var roots []linkState
	if e = json.Unmarshal(rootLinks, &roots); e != nil {
		return e
	}
	if len(roots) != 1 || roots[0].Alias != interfaceOwner || roots[0].Info.Kind != "veth" || roots[0].MTU != row.Config.MTU || !slices.Contains(roots[0].Flags, "UP") {
		return fmt.Errorf("mapped root link mismatch")
	}
	forwarding, e := r.ns(ctx, port, "sysctl", "-n", "net.ipv4.ip_forward")
	if e != nil || strings.TrimSpace(string(forwarding)) != "1" {
		return fmt.Errorf("mapped forwarding disabled")
	}
	hash, e := r.mappedRuleHash(ctx, port)
	if e != nil {
		return e
	}
	if hash == "" || hash != row.RulesHash {
		return fmt.Errorf("mapped NAT/firewall mismatch")
	}
	links, e := r.mappedLinks(ctx, port)
	if e != nil {
		return e
	}
	for _, name := range []string{"wg-node", "uplink"} {
		i := slices.IndexFunc(links, func(l linkState) bool { return l.Name == name })
		if i < 0 || links[i].Alias != interfaceOwner || links[i].MTU != row.Config.MTU || !slices.Contains(links[i].Flags, "UP") {
			return fmt.Errorf("mapped link mismatch")
		}
	}
	transit := domain.MappingTransit(port)
	for _, expected := range []struct {
		dev     string
		address netip.Prefix
		local   bool
	}{
		{dev, transit, false},
		{"uplink", netip.PrefixFrom(transit.Addr().Next(), 31), true},
		{"wg-node", netip.PrefixFrom(row.Config.TunnelNetwork.Addr().Next(), 32), true},
	} {
		var data []byte
		if expected.local {
			data, e = r.ns(ctx, port, "ip", "-j", "-4", "addr", "show", "dev", expected.dev)
		} else {
			data, e = r.run(ctx, "ip", "-j", "-4", "addr", "show", "dev", expected.dev)
		}
		if e != nil {
			return e
		}
		var addresses []struct {
			Info []struct {
				Local string
				Bits  int `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if e = json.Unmarshal(data, &addresses); e != nil {
			return e
		}
		if len(addresses) != 1 || len(addresses[0].Info) != 1 || addresses[0].Info[0].Local != expected.address.Addr().String() || addresses[0].Info[0].Bits != expected.address.Bits() {
			return fmt.Errorf("mapped interface address mismatch")
		}
	}
	_, public, e := r.key("server", false)
	if e != nil {
		return e
	}
	for field, want := range map[string]string{"public-key": public, "listen-port": strconv.Itoa(int(port))} {
		b, e := r.ns(ctx, port, "wg", "show", "wg-node", field)
		if e != nil {
			return e
		}
		if strings.TrimSpace(string(b)) != want {
			return fmt.Errorf("mapped WireGuard %s mismatch", field)
		}
	}
	b, e := r.ns(ctx, port, "wg", "show", "wg-node", "allowed-ips")
	if e != nil {
		return e
	}
	fields := strings.Fields(string(b))
	want := []string{p.TunnelIP.String() + "/32"}
	for _, prefix := range p.SitePrefixes {
		want = append(want, prefix.String())
	}
	slices.Sort(want)
	if len(fields) < 2 || fields[0] != p.PublicKey {
		return fmt.Errorf("mapped peer identity mismatch")
	}
	got := fields[1:]
	slices.Sort(got)
	if !slices.Equal(got, want) {
		return fmt.Errorf("mapped allowed-ips mismatch")
	}
	routes, e := r.routes(ctx)
	if e != nil {
		return e
	}
	for _, route := range routes {
		prefix, err := netip.ParsePrefix(route.Destination)
		if err != nil || prefix.Bits() == 0 {
			continue
		}
		for _, mapping := range p.Mappings {
			if prefix.Overlaps(mapping.Access) && (prefix != mapping.Access || route.Device != dev || route.Gateway != domain.MappingTransit(port).Addr().Next().String()) {
				return fmt.Errorf("conflicting mapped access route")
			}
		}
	}
	for _, m := range p.Mappings {
		if !slices.ContainsFunc(routes, func(q kernelRoute) bool {
			return q.Destination == m.Access.String() && q.Device == dev && fmt.Sprint(q.Protocol) == routeProtocol && q.Gateway == domain.MappingTransit(port).Addr().Next().String()
		}) {
			return fmt.Errorf("mapped root route mismatch")
		}
	}
	b, e = r.ns(ctx, port, "ip", "-N", "-j", "-4", "route", "show")
	if e != nil {
		return e
	}
	var local []kernelRoute
	if e = json.Unmarshal(b, &local); e != nil {
		return e
	}
	for _, prefix := range p.SitePrefixes {
		if !slices.ContainsFunc(local, func(q kernelRoute) bool {
			return q.Destination == prefix.String() && q.Device == "wg-node" && fmt.Sprint(q.Protocol) == routeProtocol
		}) {
			return fmt.Errorf("mapped internal route mismatch")
		}
	}
	if !slices.ContainsFunc(local, func(q kernelRoute) bool {
		return q.Destination == "default" && q.Device == "uplink" && q.Gateway == domain.MappingTransit(port).Addr().String()
	}) {
		return fmt.Errorf("mapped return route mismatch")
	}
	return nil
}
func (r *Runtime) verifyMapped(ctx context.Context, d *domain.WireGuardPolicy) error {
	rows, e := r.mappedInventory()
	if e != nil {
		return e
	}
	wanted := map[uint16]domain.WireGuardPeer{}
	if d != nil && d.Config.Enabled {
		for _, p := range d.Peers {
			if len(p.Mappings) > 0 {
				wanted[p.MappingPort] = p
			}
		}
	}
	if len(rows) != len(wanted) {
		return fmt.Errorf("mapped node inventory mismatch")
	}
	for _, row := range rows {
		p, ok := wanted[row.Port]
		if !ok || !reflect.DeepEqual(p, row.Peer) || !reflect.DeepEqual(row.Config, d.Config) {
			return fmt.Errorf("mapped node metadata mismatch")
		}
		if e = r.verifyMappedRow(ctx, row); e != nil {
			return e
		}
	}
	return nil
}

// Linux creates these inert fallback links automatically when tunnel modules are loaded.
func kernelFallback(l linkState) bool {
	if l.Name == "lo" {
		return true
	}
	kinds := map[string]string{"tunl0": "ipip", "gre0": "gre", "gretap0": "gretap", "erspan0": "erspan", "ip_vti0": "vti", "ip6_vti0": "vti6", "sit0": "sit", "ip6tnl0": "ip6tnl", "ip6gre0": "ip6gre"}
	return kinds[l.Name] != "" && kinds[l.Name] == l.Info.Kind && l.Alias == "" && !slices.Contains(l.Flags, "UP")
}
