package firewall

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

const (
	tunnelA   = "10.81.0.2"
	tunnelB   = "10.81.0.3"
	resourceA = "10.82.0.2"
	resourceB = "10.82.0.3"
)

func TestOpenVPNOnlineRevocation(t *testing.T) {
	if os.Getenv("OPENVPN_INTEGRATION") != "1" {
		t.Skip("requires OpenVPN, nftables, TUN, and an isolated Linux namespace")
	}
	t.Run("route", func(t *testing.T) { testOpenVPNRevocation(t, false, false, false, false, false) })
	t.Run("nat", func(t *testing.T) { testOpenVPNRevocation(t, true, false, false, false, false) })
}

func TestSiteOpenVPNRevocation(t *testing.T) {
	if os.Getenv("OPENVPN_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux OpenVPN")
	}
	t.Run("route", func(t *testing.T) { testOpenVPNRevocation(t, false, true, false, false, false) })
	t.Run("nat", func(t *testing.T) { testOpenVPNRevocation(t, true, true, false, false, false) })
}
func TestWireGuardOnlineRevocation(t *testing.T) {
	if os.Getenv("WIREGUARD_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux WireGuard")
	}
	testOpenVPNRevocation(t, false, true, true, true, false)
}
func TestWireGuardMixedProtocols(t *testing.T) {
	if os.Getenv("WIREGUARD_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux WireGuard and OpenVPN")
	}
	t.Run("OpenVPN-to-WireGuard", func(t *testing.T) { testOpenVPNRevocation(t, false, true, false, true, false) })
	t.Run("WireGuard-to-OpenVPN", func(t *testing.T) { testOpenVPNRevocation(t, false, true, true, false, false) })
}

// The same real TCP/UDP probes exercise each protocol combination and identical authorization rules.
func TestWireGuardTunnelNodeRevocation(t *testing.T) {
	if os.Getenv("WIREGUARD_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux WireGuard namespace")
	}
	t.Run("WireGuard", func(t *testing.T) { testOpenVPNRevocation(t, false, true, true, true, true) })
	t.Run("OpenVPN", func(t *testing.T) { testOpenVPNRevocation(t, false, true, false, true, true) })
}

func testOpenVPNRevocation(t *testing.T, nat, site, wgUsers, wgSites, tunnelNode bool) {
	tunnelA, tunnelB, tunnelC, tunnelD := tunnelA, tunnelB, "10.81.0.4", "10.81.0.5"
	if wgUsers {
		tunnelA, tunnelC = "10.80.0.2", "10.80.0.4"
	}
	if wgSites {
		tunnelB, tunnelD = "10.80.0.3", "10.80.0.5"
	}
	isWG := func(name string) bool {
		return wgUsers && (name == "device-a" || name == "device-c") || wgSites && (name == "device-b" || name == "device-d")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	run := func(name string, args ...string) {
		t.Helper()
		output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, output)
		}
	}
	dir := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	start := func(logName, name string, args ...string) *exec.Cmd {
		t.Helper()
		log, err := os.Create(filepath.Join(dir, logName))
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, name, args...)
		command.Stdout, command.Stderr = log, log
		err = command.Start()
		_ = log.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = command.Process.Kill()
			_ = command.Wait()
			if t.Failed() {
				data, _ := os.ReadFile(filepath.Join(dir, logName))
				t.Logf("%s:\n%s", logName, data)
			}
		})
		return command
	}

	networks := []struct{ name, host, peer string }{
		{"vpna", "10.91.0.1", "10.91.0.2"},
		{"vpnb", "10.92.0.1", "10.92.0.2"},
		{"vpnapp", "10.82.0.1", resourceA},
	}
	if site {
		networks = append(networks, struct{ name, host, peer string }{"vpnc", "10.93.0.1", "10.93.0.2"}, struct{ name, host, peer string }{"vpnd", "10.94.0.1", "10.94.0.2"})
	}
	for _, network := range networks {
		run("ip", "netns", "add", network.name)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", network.name).Run() })
		run("ip", "link", "add", network.name+"0", "type", "veth", "peer", "name", "uplink", "netns", network.name)
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", network.name+"0").Run() })
		run("ip", "addr", "add", network.host+"/24", "dev", network.name+"0")
		run("ip", "link", "set", network.name+"0", "up")
		run("ip", "-n", network.name, "addr", "add", network.peer+"/24", "dev", "uplink")
		run("ip", "-n", network.name, "link", "set", "uplink", "up")
		run("ip", "-n", network.name, "link", "set", "lo", "up")
	}
	run("ip", "-n", "vpnapp", "addr", "add", resourceB+"/24", "dev", "uplink")
	if !nat || site {
		run("ip", "-n", "vpnapp", "route", "add", "10.81.0.0/24", "via", "10.82.0.1")
		if wgUsers {
			run("ip", "-n", "vpnapp", "route", "add", "10.80.0.0/24", "via", "10.82.0.1")
		}
	}

	if site {
		run("ip", "link", "set", "vpnapp0", "netns", "vpnb")
		run("ip", "-n", "vpnb", "addr", "add", "10.82.0.1/24", "dev", "vpnapp0")
		run("ip", "-n", "vpnb", "link", "set", "vpnapp0", "up")
		run("ip", "netns", "exec", "vpnb", "sysctl", "-w", "net.ipv4.ip_forward=1")
	}
	if forwarding, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err != nil || strings.TrimSpace(string(forwarding)) != "1" {
		t.Fatal("integration namespace must enable IPv4 forwarding")
	}
	run("nft", "add", "table", "inet", "legacy")
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "legacy").Run() })
	run("nft", "add", "chain", "inet", "legacy", "forward", "{ type filter hook forward priority -10; policy accept; }")
	run("nft", "add", "rule", "inet", "legacy", "forward", "ct", "state", "established,related", "accept")

	if binary := os.Getenv("GATEWAY_TEST_BINARY"); binary != "" {
		run("cp", binary, filepath.Join(dir, "gateway"))
	} else {
		run("go", "build", "-o", filepath.Join(dir, "gateway"), "github.com/goairix/openvpn/cmd/openvpn-gateway")
	}
	run("mkdir", filepath.Join(dir, "ccd"))
	run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=test-ca", "-days", "1", "-keyout", filepath.Join(dir, "ca.key"), "-out", filepath.Join(dir, "ca.crt"))
	names := []string{"server", "device-a", "device-b"}
	if site {
		names = append(names, "device-c", "device-d")
	}
	for i, name := range names {
		key, req, cert := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".csr"), filepath.Join(dir, name+".crt")
		run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN="+name, "-keyout", key, "-out", req)
		usage := "clientAuth"
		if i == 0 {
			usage = "serverAuth"
		}
		write("usage", "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage="+usage+"\n")
		run("openssl", "x509", "-req", "-in", req, "-CA", filepath.Join(dir, "ca.crt"), "-CAkey", filepath.Join(dir, "ca.key"), "-set_serial", fmt.Sprint(i+2), "-days", "1", "-extfile", filepath.Join(dir, "usage"), "-out", cert)
	}
	write("ccd/device-a", "ifconfig-push "+tunnelA+" 255.255.255.0\n")
	write("ccd/device-b", "ifconfig-push "+tunnelB+" 255.255.255.0\n")
	write("server.conf", fmt.Sprintf(`port 11941
proto udp4
dev tun-gateway
disable-dco
topology subnet
server 10.81.0.0 255.255.255.0 nopool
push "route 10.82.0.0 255.255.255.0"
ca ca.crt
cert server.crt
key server.key
dh none
remote-cert-tls client
client-config-dir ccd
ccd-exclusive
script-security 2
learn-address "%s learn-address %s"
`, filepath.Join(dir, "gateway"), filepath.Join(dir, "ccd")))

	if site {
		write("ccd/device-c", "ifconfig-push "+tunnelC+" 255.255.255.0\n")
		write("ccd/device-d", "ifconfig-push "+tunnelD+" 255.255.255.0\niroute 10.83.0.0 255.255.255.0\n")
		run("ip", "-n", "vpnd", "addr", "add", "10.83.0.2/24", "dev", "lo")
		write("ccd/device-b", "ifconfig-push "+tunnelB+" 255.255.255.0\niroute 10.82.0.0 255.255.255.0\n")
		f, err := os.OpenFile(filepath.Join(dir, "server.conf"), os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		routes := "push \"route 10.83.0.0 255.255.255.0\"\n"
		if tunnelNode {
			routes += "push \"route 10.80.0.0 255.255.255.0\"\n"
		}
		if !wgSites {
			routes = "route 10.82.0.0 255.255.255.0\nroute 10.83.0.0 255.255.255.0\n" + routes
		}
		_, err = f.WriteString(routes)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	firewall, err := NewFirewall(Interfaces{OpenVPN: "tun-gateway", WireGuard: "wg-vpn"})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists, err := readPolicy(ctx); err != nil || exists {
		t.Fatalf("expected isolated gateway: exists=%t err=%v", exists, err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", managedTable).Run() })
	if err := firewall.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	start("server.log", "openvpn", "--cd", dir, "--config", "server.conf")
	clients := []struct{ ns, remote, name string }{
		{"vpna", "10.91.0.1", "device-a"},
		{"vpnb", "10.92.0.1", "device-b"},
	}
	if site {
		clients = append(clients, struct{ ns, remote, name string }{"vpnc", "10.93.0.1", "device-c"}, struct{ ns, remote, name string }{"vpnd", "10.94.0.1", "device-d"})
	}
	var siteProcess *exec.Cmd
	var wgPolicy *domain.WireGuardPolicy
	serverPublic := ""
	if wgUsers || wgSites {
		key, e := exec.Command("wg", "genkey").Output()
		if e != nil {
			t.Fatal(e)
		}
		write("wg-server.key", string(key))
		run("ip", "link", "add", "wg-vpn", "type", "wireguard")
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "wg-vpn").Run() })
		run("wg", "set", "wg-vpn", "private-key", filepath.Join(dir, "wg-server.key"), "listen-port", "51821")
		out, e := exec.Command("wg", "show", "wg-vpn", "public-key").Output()
		if e != nil {
			t.Fatal(e)
		}
		serverPublic = strings.TrimSpace(string(out))
		run("ip", "addr", "add", "10.80.0.1/24", "dev", "wg-vpn")
		run("ip", "link", "set", "wg-vpn", "up")
		wgPolicy = &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51821, PublicHost: "203.0.113.9", TunnelNetwork: netip.MustParsePrefix("10.80.0.0/24"), MTU: 1420}}
		if wgSites {
			for _, prefix := range []string{"10.82.0.0/24", "10.83.0.0/24"} {
				run("ip", "route", "add", prefix, "dev", "wg-vpn")
			}
		}
	}
	for _, client := range clients {
		if isWG(client.name) {
			key, e := exec.Command("wg", "genkey").Output()
			if e != nil {
				t.Fatal(e)
			}
			write(client.name+".wgkey", string(key))
			run("ip", "-n", client.ns, "link", "add", "tun-client", "type", "wireguard")
			run("ip", "netns", "exec", client.ns, "wg", "set", "tun-client", "private-key", filepath.Join(dir, client.name+".wgkey"), "peer", serverPublic, "endpoint", client.remote+":51821", "allowed-ips", "10.80.0.0/24,10.81.0.0/24,10.82.0.0/24,10.83.0.0/24", "persistent-keepalive", "1")
			ip := map[string]string{"device-a": tunnelA, "device-b": tunnelB, "device-c": tunnelC, "device-d": tunnelD}[client.name]
			run("ip", "-n", client.ns, "addr", "add", ip+"/32", "dev", "tun-client")
			run("ip", "-n", client.ns, "link", "set", "tun-client", "up")
			for _, prefix := range []string{"10.80.0.0/24", "10.81.0.0/24", "10.82.0.0/24", "10.83.0.0/24"} {
				if client.name == "device-b" && prefix == "10.82.0.0/24" || client.name == "device-d" && prefix == "10.83.0.0/24" {
					continue
				}
				run("ip", "-n", client.ns, "route", "add", prefix, "dev", "tun-client")
			}
			out, e := exec.Command("ip", "netns", "exec", client.ns, "wg", "show", "tun-client", "public-key").Output()
			if e != nil {
				t.Fatal(e)
			}
			peer := domain.WireGuardPeer{DeviceID: client.name, PublicKey: strings.TrimSpace(string(out)), TunnelIP: netip.MustParseAddr(ip)}
			allowed := ip + "/32"
			if client.name == "device-b" || client.name == "device-d" {
				prefix := "10.82.0.0/24"
				if client.name == "device-d" {
					prefix = "10.83.0.0/24"
				}
				allowed += "," + prefix
				peer.SitePrefixes = []netip.Prefix{netip.MustParsePrefix(prefix)}
				peer.SiteID, peer.AccessMode = "home", domain.SiteAccessLAN
				if client.name == "device-d" {
					peer.SiteID = "branch"
				}
				if tunnelNode && client.name == "device-d" {
					peer.AccessMode = domain.SiteAccessTunnel
					peer.SitePrefixes = nil
					allowed = ip + "/32"
				}
			}
			wgPolicy.Peers = append(wgPolicy.Peers, peer)
			run("wg", "set", "wg-vpn", "peer", peer.PublicKey, "allowed-ips", allowed)
			continue
		}
		write(client.name+".conf", fmt.Sprintf(`client
dev tun-client
proto udp4
remote %s 11941
disable-dco
ca ca.crt
cert %s.crt
key %s.key
remote-cert-tls server
`, client.remote, client.name, client.name))

		if site && (client.name == "device-b" || client.name == "device-d") {
			f, err := os.OpenFile(filepath.Join(dir, client.name+".conf"), os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.WriteString("route-nopull\n")
			f.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		process := start(client.name+".log", "ip", "netns", "exec", client.ns, "openvpn", "--cd", dir, "--config", client.name+".conf")
		if site && client.name == "device-b" {
			siteProcess = process
		}
	}
	for _, name := range names[1:] {
		if isWG(name) {
			continue
		}
		for {
			data, _ := os.ReadFile(filepath.Join(dir, name+".log"))
			if strings.Contains(string(data), "Initialization Sequence Completed") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("%s did not connect: %v", name, ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		}
	}

	if wgPolicy != nil {
		for {
			out, e := exec.Command("wg", "show", "wg-vpn", "latest-handshakes").Output()
			ready := e == nil
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				parts := strings.Fields(line)
				if len(parts) != 2 || parts[1] == "0" {
					ready = false
				}
			}
			if ready {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("WireGuard handshake timeout")
			case <-time.After(100 * time.Millisecond):
			}
		}
		if wgUsers && !wgSites {
			for _, ns := range []string{"vpnb", "vpnd"} {
				run("ip", "-n", ns, "route", "add", "10.80.0.0/24", "dev", "tun-client")
			}
		}
	}
	write("echo.py", `import socket, socketserver
import threading

class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(1024):
            self.request.sendall(data)

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, server, packet_info = self.request
        print(data.decode().strip(), flush=True)
        server.sendmsg([data], packet_info, 0, self.client_address)

class UDPServer(socketserver.ThreadingUDPServer):
    def server_bind(self):
        super().server_bind()
        self.socket.setsockopt(socket.IPPROTO_IP, 8, 1) # Linux IP_PKTINFO preserves the addressed resource IP.
    def get_request(self):
        data, info, flags, address = self.socket.recvmsg(1024, 1024)
        return (data, self.socket, info), address

with socketserver.ThreadingTCPServer(('0.0.0.0', 19321), TCP) as tcp:
    with UDPServer(('0.0.0.0', 19321), UDP) as udp:
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        print('ready', flush=True)
        udp.serve_forever()
`)
	start("echo.log", "ip", "netns", "exec", "vpnapp", "python3", filepath.Join(dir, "echo.py"))
	for {
		data, _ := os.ReadFile(filepath.Join(dir, "echo.log"))
		if strings.Contains(string(data), "ready") {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("echo server did not start")
		case <-time.After(50 * time.Millisecond):
		}
	}
	resourceA := resourceA
	branchTarget := "10.83.0.2"
	if tunnelNode {
		resourceA, branchTarget = tunnelD, tunnelD
		start("branch-echo.log", "ip", "netns", "exec", "vpnd", "python3", filepath.Join(dir, "echo.py"))
		for {
			data, _ := os.ReadFile(filepath.Join(dir, "branch-echo.log"))
			if strings.Contains(string(data), "ready") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("tunnel echo timeout")
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	write("probe.py", `import socket, sys
kind, host, source = sys.argv[1:]
s = socket.socket(type=socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM)
s.settimeout(0.4)
if source:
    s.bind((source, 0))
try:
    s.connect((host, 19321))
    print('connected', flush=True)
except OSError:
    print('blocked', flush=True)
    sys.exit(0)
for line in sys.stdin:
    try:
        data = line.encode()
        s.sendall(data)
        print('allowed' if s.recv(1024) == data else 'unexpected', flush=True)
    except OSError:
        print('blocked', flush=True)
`)
	probe := func(ns, kind, address, source string) (string, func(string) string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns, "python3", filepath.Join(dir, "probe.py"), kind, address, source)
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = input.Close()
			_ = cmd.Wait()
		})
		scanner := bufio.NewScanner(output)
		read := func() string {
			if !scanner.Scan() {
				t.Fatalf("probe %s %s %s quit: %v", ns, kind, address, scanner.Err())
			}
			return scanner.Text()
		}
		return read(), func(value string) string {
			if _, err := fmt.Fprintln(input, value); err != nil {
				t.Fatal(err)
			}
			return read()
		}
	}
	if status, _ := probe("vpna", "tcp", resourceA, ""); status != "blocked" {
		t.Fatalf("boot policy unexpectedly allowed traffic: %s", status)
	}
	prefixA, prefixB := netip.MustParsePrefix(resourceA+"/32"), netip.MustParsePrefix(resourceB+"/32")
	deviceA := DevicePolicy{TunnelIP: netip.MustParseAddr(tunnelA), Destinations: []netip.Prefix{prefixA, prefixB}}
	deviceB := DevicePolicy{TunnelIP: netip.MustParseAddr(tunnelB), Destinations: []netip.Prefix{prefixA}}

	makeSnapshot := func(version uint64) Snapshot {
		snapshot := Snapshot{Version: version, Devices: []DevicePolicy{deviceA, deviceB}, NAT: nat}
		if site {
			snapshot.Devices = []DevicePolicy{deviceA, {TunnelIP: netip.MustParseAddr(tunnelC), Destinations: []netip.Prefix{netip.MustParsePrefix(branchTarget + "/32")}}}
			snapshot.Sites = []domain.SitePolicy{{ID: "home", DeviceID: "device-b", TunnelIP: netip.MustParseAddr(tunnelB), Prefixes: []netip.Prefix{netip.MustParsePrefix("10.82.0.0/24")}}}
			snapshot.Sites = append(snapshot.Sites, domain.SitePolicy{ID: "branch", DeviceID: "device-d", TunnelIP: netip.MustParseAddr(tunnelD), Prefixes: []netip.Prefix{netip.MustParsePrefix("10.83.0.0/24")}})
		}
		if tunnelNode {
			snapshot.Sites[1].AccessMode = domain.SiteAccessTunnel
			snapshot.Sites[1].Prefixes = nil
		}
		snapshot.WireGuard = wgPolicy
		if wgUsers {
			for i := range snapshot.Devices {
				snapshot.Devices[i].Protocol = domain.ProtocolWireGuard
			}
		}
		if wgSites {
			for i := range snapshot.Sites {
				snapshot.Sites[i].Protocol = domain.ProtocolWireGuard
			}
		}
		return snapshot
	}
	rules, err := exec.Command("nft", "list", "ruleset").Output()
	if err != nil || strings.Contains(string(rules), "flowtable") {
		t.Fatal("test path must not use offload", err)
	}
	if err := firewall.setConfigBarrier(ctx, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", configBarrierTable).Run() })
	if active, err := firewall.ApplyPolicy(ctx, makeSnapshot(1)); err != nil || !active.ConfigPaused {
		t.Fatalf("policy did not preserve the configuration barrier: %+v %v", active, err)
	}
	if status, _ := probe("vpna", "tcp", resourceA, ""); status != "blocked" {
		t.Fatalf("configuration barrier unexpectedly allowed traffic: %s", status)
	}
	if err := firewall.setConfigBarrier(ctx, false); err != nil {
		t.Fatal(err)
	}
	if status, _ := probe("vpnb", "tcp", resourceB, ""); !site && status != "blocked" {
		t.Fatalf("ungranted resource unexpectedly reachable: %s", status)
	}

	if site {
		run("ip", "-n", "vpnapp", "addr", "add", "10.82.0.4/24", "dev", "uplink")
		if status, _ := probe("vpna", "tcp", "10.82.0.4", ""); status != "blocked" {
			t.Fatal("ungranted site resource allowed")
		}
	}
	var revoked []func(string) string
	for _, kind := range []string{"tcp", "udp"} {
		if status, echo := probe("vpna", kind, resourceA, ""); status != "connected" || echo("before") != "allowed" {
			for _, args := range [][]string{{"route"}, {"-n", "vpnb", "addr"}, {"-n", "vpnb", "route"}, {"-n", "vpnapp", "route"}} {
				out, _ := exec.Command("ip", args...).CombinedOutput()
				t.Logf("ip %v: %s", args, out)
			}
			for _, args := range [][]string{{"show", "wg-vpn", "latest-handshakes"}, {"show", "wg-vpn", "transfer"}, {"show", "wg-vpn", "allowed-ips"}} {
				out, _ := exec.Command("wg", args...).Output()
				t.Logf("wg %v: %s", args, out)
			}
			out, _ := exec.Command("nft", "list", "ruleset").Output()
			t.Logf("nft: %s", out)
			t.Fatalf("%s did not pass before revocation", kind)
		} else {
			revoked = append(revoked, echo)
		}
	}
	status, remaining := probe("vpna", "tcp", resourceB, "")
	if status != "connected" || remaining("before") != "allowed" {
		t.Fatal("second resource not reachable before revocation")
	}
	status, remainingUDP := probe("vpna", "udp", resourceB, "")
	if status != "connected" || remainingUDP("before-retained") != "allowed" {
		t.Fatal("second UDP resource unreachable")
	}
	deviceA.Destinations = []netip.Prefix{prefixB}
	statusAfter, err := firewall.ApplyPolicy(ctx, makeSnapshot(2))
	if err != nil || statusAfter.Version != 2 {
		t.Fatalf("revocation not confirmed: %+v, %v", statusAfter, err)
	}
	t.Logf("revocation confirmed version=%d at %s", statusAfter.Version, time.Now().UTC().Format(time.RFC3339Nano))
	for _, echo := range revoked {
		if result := echo("after"); result != "blocked" {
			t.Fatalf("old connection carried data after revocation: %s", result)
		}
	}
	if remaining("after") != "allowed" || remainingUDP("after-retained") != "allowed" {
		t.Fatal("unrelated resource lost access")
	}
	if status, echo := probe("vpnb", "tcp", resourceA, ""); !tunnelNode && (status != "connected" || echo("after") != "allowed") {
		t.Fatal("other device lost access")
	}
	if wgUsers {
		old := wgPolicy.Peers[0].PublicKey
		run("wg", "set", "wg-vpn", "peer", old, "remove")
		if remaining("revoked-peer") != "blocked" {
			t.Fatal("removed peer retained traffic")
		}
		key, e := exec.Command("wg", "genkey").Output()
		if e != nil {
			t.Fatal(e)
		}
		write("rotated.key", string(key))
		pub := exec.Command("wg", "pubkey")
		pub.Stdin = strings.NewReader(string(key))
		out, e := pub.Output()
		if e != nil {
			t.Fatal(e)
		}
		run("wg", "set", "wg-vpn", "peer", strings.TrimSpace(string(out)), "allowed-ips", tunnelA+"/32")
		if _, send := probe("vpna", "udp", resourceB, ""); send("old-key") != "blocked" {
			t.Fatal("old key used new identity")
		}
		run("ip", "netns", "exec", "vpna", "wg", "set", "tun-client", "private-key", filepath.Join(dir, "rotated.key"))
		// Retry fresh UDP traffic after key rotation; the old private key is never reinstalled.
		ready := false
		for n := 0; n < 20; n++ {
			_, send := probe("vpna", "udp", resourceB, "")
			if send("rotated-key") == "allowed" {
				ready = true
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if !ready {
			t.Fatal("rotated peer did not recover")
		}
		t.Log("removed peer and old key blocked; rotated key restored only current grants")
	}
	run("ip", "-n", "vpna", "addr", "add", tunnelB+"/32", "dev", "tun-client")
	if status, send := probe("vpna", "udp", resourceA, tunnelB); status != "connected" || send("wrong-source") != "blocked" {
		t.Fatal("unexpected response for traffic with another device's address")
	}

	if site {
		if !tunnelNode {
			start("branch-echo.log", "ip", "netns", "exec", "vpnd", "python3", filepath.Join(dir, "echo.py"))
		}
		for {
			data, _ := os.ReadFile(filepath.Join(dir, "branch-echo.log"))
			if strings.Contains(string(data), "ready") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("branch echo timeout")
			case <-time.After(50 * time.Millisecond):
			}
		}
		if status, send := probe("vpnc", "tcp", branchTarget, ""); status != "connected" || send("branch") != "allowed" {
			t.Fatal("second user/site unreachable")
		}
		if status, _ := probe("vpnc", "tcp", resourceB, ""); status != "blocked" {
			t.Fatal("user crossed site grants")
		}
		start("user-echo.log", "ip", "netns", "exec", "vpnc", "python3", filepath.Join(dir, "echo.py"))
		for {
			data, _ := os.ReadFile(filepath.Join(dir, "user-echo.log"))
			if strings.Contains(string(data), "ready") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("user echo timeout")
			case <-time.After(50 * time.Millisecond):
			}
		}
		if status, _ := probe("vpnb", "tcp", tunnelC, ""); status != "blocked" {
			t.Fatal("site initiated user access")
		}
		if status, _ := probe("vpna", "tcp", tunnelC, ""); status != "blocked" {
			t.Fatal("user initiated user access")
		}
		run("ip", "-n", "vpna", "addr", "add", "10.82.0.20/32", "dev", "tun-client")
		if status, send := probe("vpna", "udp", resourceB, "10.82.0.20"); status != "connected" || send("user-site-spoof") != "blocked" {
			t.Fatal("user forged site source")
		}
		// Give the site a route, then verify it cannot initiate a connection toward another site.
		if !wgSites {
			run("ip", "-n", "vpnb", "route", "add", "10.83.0.0/24", "dev", "tun-client")
		}
		if status, _ := probe("vpnb", "tcp", branchTarget, ""); status != "blocked" {
			t.Fatal("site initiated cross-site access")
		}
		run("ip", "-n", "vpnb", "addr", "add", tunnelC+"/32", "dev", "tun-client")
		if status, send := probe("vpnb", "udp", branchTarget, tunnelC); status != "connected" || send("site-spoof") != "blocked" {
			t.Fatal("site impersonated user")
		}
		branchLog, _ := os.ReadFile(filepath.Join(dir, "branch-echo.log"))
		if strings.Contains(string(branchLog), "site-spoof") {
			t.Fatal("spoof reached second site")
		}
		if wgSites {
			run("ip", "-n", "vpnb", "link", "del", "tun-client")
		} else if err := siteProcess.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if status, send := probe("vpna", "udp", resourceB, ""); status != "connected" || send("offline") != "blocked" {
			t.Fatal("offline site stayed reachable")
		}
		// Removing the kernel route must not leak authorized traffic to a non-VPN interface.
		run("ip", "route", "del", "10.82.0.0/24")
		run("ip", "route", "add", "10.82.0.0/24", "via", "10.92.0.2", "dev", "vpnb0")
		if status, send := probe("vpna", "udp", resourceB, ""); status != "connected" || send("route-leak") != "blocked" {
			t.Fatal("site route escaped tunnel")
		}
	}
	log, err := os.ReadFile(filepath.Join(dir, "echo.log"))
	if err != nil || (strings.Contains(string(log), "wrong-source") || strings.Contains(string(log), "route-leak") || strings.Contains(string(log), "user-site-spoof")) {
		t.Fatalf("traffic with another device's address reached the resource: %v", err)
	}
}
