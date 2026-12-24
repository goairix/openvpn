// Package instance renders and deploys the single managed OpenVPN instance.
package instance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// RemoteEndpoint aliases the managed OpenVPN fallback remote endpoint.
type RemoteEndpoint = domain.RemoteEndpoint

// Config aliases the managed instance settings.
type Config = domain.Config

// Controller replaces only the server configuration. Device files and CRL are independent.
type Controller struct {
	Dir     string
	Restart func(context.Context) error
	// SiteRoutes supplies managed remote routes independently of administrator-editable VPN settings.
	SiteRoutes func() ([]netip.Prefix, error)
	// RemoteSiteRoutes pushes routes carried by another protocol, without routing them to this TUN.
	RemoteSiteRoutes func() ([]netip.Prefix, error)
	mu               sync.Mutex
}

var hostname = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// OpenVPN 2.6 limits the length of each configuration line, including comments.
const optionLineLimit = 256

func validHost(value string) bool {
	if len(value) > 253 {
		return false
	}
	for part := range strings.SplitSeq(value, ".") {
		if !hostname.MatchString(part) {
			return false
		}
	}
	return true
}

// Normalize supplies compatible defaults and validates each supported setting.
func Normalize(config Config) (Config, error) {
	if config.Protocol == "" {
		config.Protocol = "udp"
	}
	if config.Forwarding == "" {
		config.Forwarding = "route"
	}
	if config.KeepaliveInterval == 0 && config.KeepaliveTimeout == 0 {
		config.KeepaliveInterval, config.KeepaliveTimeout = 10, 60
	}
	config.TunnelNetwork = config.TunnelNetwork.Masked()
	if config.TunnelNetworkV6.IsValid() {
		config.TunnelNetworkV6 = config.TunnelNetworkV6.Masked()
	}
	if err := valueobject.ValidateTunnelNetworkV6(config.TunnelNetworkV6); err != nil {
		return Config{}, fmt.Errorf("TunnelNetworkV6: %w", err)
	}
	switch {
	case !config.ListenIP.Is4():
		return Config{}, fmt.Errorf("ListenIP: 请输入 IPv4 监听地址")
	case config.Port == 0:
		return Config{}, fmt.Errorf("Port: 端口须为 1–65535")
	case !config.TunnelNetwork.Addr().Is4() || config.TunnelNetwork.Bits() < 8 || config.TunnelNetwork.Bits() > 29:
		return Config{}, fmt.Errorf("TunnelNetwork: 请输入 /8 到 /29 的 IPv4 网段")
	case config.Protocol != "udp" && config.Protocol != "tcp":
		return Config{}, fmt.Errorf("Protocol: 请选择 UDP 或 TCP")
	case config.Forwarding != "route" && config.Forwarding != "nat":
		return Config{}, fmt.Errorf("Forwarding: 请选择路由或 NAT")
	case config.PublicHost != "" && !validHost(config.PublicHost):
		return Config{}, fmt.Errorf("PublicHost: 请输入域名或 IPv4 地址")
	case config.TLSMinimum != "" && config.TLSMinimum != "1.2" && config.TLSMinimum != "1.3":
		return Config{}, fmt.Errorf("TLSMinimum: 请选择 TLS 1.2 或 1.3")
	case config.KeepaliveInterval < 1 || config.KeepaliveInterval > 3600 || config.KeepaliveTimeout <= config.KeepaliveInterval || config.KeepaliveTimeout > 86400:
		return Config{}, fmt.Errorf("KeepaliveTimeout: 超时须大于保活间隔且不超过 86400 秒")
	case config.SessionTimeout < 0 || config.SessionTimeout > 604800:
		return Config{}, fmt.Errorf("SessionTimeout: 会话超时须为 0–604800 秒")
	case config.MaxClients < 0 || config.MaxClients > 65535:
		return Config{}, fmt.Errorf("MaxClients: 连接上限须为 0–65535")
	case config.MTU != 0 && (config.MTU < 576 || config.MTU > 9000):
		return Config{}, fmt.Errorf("MTU: 隧道 MTU 须为 576–9000")
	}
	for _, cipher := range config.DataCiphers {
		if !slices.Contains([]string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}, cipher) {
			return Config{}, fmt.Errorf("DataCiphers: 不支持的加密算法 %q", cipher)
		}
	}
	config.Routes = slices.Clone(config.Routes)
	for i, route := range config.Routes {
		if !route.IsValid() || route.Bits() == 0 {
			return Config{}, fmt.Errorf("Routes: 无效网段 %s", route)
		}
		if route.Addr().Is4() {
			if route.Overlaps(config.TunnelNetwork) {
				return Config{}, fmt.Errorf("Routes: 无效或重叠网段 %s", route)
			}
		} else if route.Addr().Is6() {
			if !config.TunnelNetworkV6.IsValid() {
				return Config{}, fmt.Errorf("Routes: 配置 IPv6 业务路由 %s 前需先配置 IPv6 隧道地址池", route)
			}
			if route.Overlaps(config.TunnelNetworkV6) || route.Addr().IsUnspecified() || route.Addr().IsMulticast() || route.Addr().IsLinkLocalUnicast() {
				return Config{}, fmt.Errorf("Routes: 无效或重叠 IPv6 网段 %s", route)
			}
		} else {
			return Config{}, fmt.Errorf("Routes: 无效网段 %s", route)
		}
		config.Routes[i] = route.Masked()
	}
	for _, ip := range config.DNS {
		if (!ip.Is4() && !ip.Is6()) || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return Config{}, fmt.Errorf("DNS: 无效的 DNS 地址 %s", ip)
		}
	}
	for _, suffix := range config.DNSSearch {
		if !validHost(suffix) || len(suffix)+len("push \"dhcp-option ADAPTER_DOMAIN_SUFFIX \"") >= optionLineLimit {
			return Config{}, fmt.Errorf("DNSSearch: 无效的 DNS 搜索域 %q", suffix)
		}
	}
	if len(config.ExtraRemotes) > 5 {
		return Config{}, fmt.Errorf("ExtraRemotes: 备用接入点最多配置 5 个")
	}
	if len(config.ExtraRemotes) > 0 {
		extras := make([]domain.RemoteEndpoint, len(config.ExtraRemotes))
		for i, r := range config.ExtraRemotes {
			host := strings.TrimSpace(r.Host)
			proto := strings.ToLower(strings.TrimSpace(r.Protocol))
			if proto == "" {
				proto = "udp"
			}
			if host == "" || !validHost(host) {
				return Config{}, fmt.Errorf("ExtraRemotes: 备用接入点域名或 IP 无效 %q", r.Host)
			}
			if r.Port == 0 {
				return Config{}, fmt.Errorf("ExtraRemotes: 备用接入点端口须为 1–65535")
			}
			if proto != "udp" && proto != "tcp" {
				return Config{}, fmt.Errorf("ExtraRemotes: 备用接入点协议须为 udp 或 tcp")
			}
			extras[i] = domain.RemoteEndpoint{Host: host, Port: r.Port, Protocol: proto}
		}
		config.ExtraRemotes = extras
	} else {
		config.ExtraRemotes = nil
	}
	return config, nil
}

// ValidateSplitDNS ensures administrator-submitted OpenVPN configs pair DNS servers with
// explicit private domain suffixes so clients do not hijack global default DNS.
// Kept separate from Normalize() so upgrades with legacy on-disk configs never lock the forwarding barrier.
func ValidateSplitDNS(config Config) error {
	if len(config.DNS) > 0 && len(config.DNSSearch) == 0 {
		return fmt.Errorf("DNSSearch: 配置内网 DNS 时必须同时填写至少一个私有域名后缀，避免接管客户端全局默认 DNS")
	}
	return nil
}

// Render validates settings and produces a fixed set of OpenVPN directives.
func Render(dir string, config Config) (string, error) {
	config, err := Normalize(config)
	if err != nil {
		return "", err
	}
	tunnel := config.TunnelNetwork
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\"'\\\r\n\x00") {
		return "", fmt.Errorf("invalid instance directory")
	}
	var text strings.Builder
	metadata, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	// OpenVPN 2.6 limits even comment lines to 256 bytes. Keep metadata in the same atomic file.
	const metadataChunkSize = optionLineLimit - len("# management-config ") - 2
	for offset := 0; offset < len(metadata); offset += metadataChunkSize {
		fmt.Fprintf(&text, "# management-config %s\n", metadata[offset:min(offset+metadataChunkSize, len(metadata))])
	}
	proto := "udp4"
	if config.Protocol == "tcp" {
		proto = "tcp4-server"
	}
	fmt.Fprintf(&text, "local %s\nport %d\nproto %s\ndev tun-vpn\ntopology subnet\nserver %s %s nopool\n",
		config.ListenIP, config.Port, proto, tunnel.Addr(), mask(tunnel.Bits()))
	if config.TunnelNetworkV6.IsValid() {
		// OpenVPN 2.6 rejects --server-ipv6 when combined with --server ... nopool;
		// configure the IPv6 tunnel gateway explicitly and assign per-client IPv6 via CCD ifconfig-ipv6-push.
		gw6, ok := valueobject.TunnelGatewayIPv6(config.TunnelNetworkV6)
		if !ok {
			return "", fmt.Errorf("invalid IPv6 tunnel network %s", config.TunnelNetworkV6)
		}
		fmt.Fprintf(&text, "ifconfig-ipv6 %s/%d %s\npush \"tun-ipv6\"\n", gw6, config.TunnelNetworkV6.Bits(), gw6)
	}
	text.WriteString("disable-dco\ndh none\nremote-cert-tls client\npersist-key\npersist-tun\n")
	fmt.Fprintf(&text, "keepalive %d %d\n", config.KeepaliveInterval, config.KeepaliveTimeout)
	if config.TLSMinimum != "" {
		fmt.Fprintf(&text, "tls-version-min %s\n", config.TLSMinimum)
	}
	if len(config.DataCiphers) > 0 {
		fmt.Fprintf(&text, "data-ciphers %s\n", strings.Join(config.DataCiphers, ":"))
	}
	for _, field := range []struct {
		name  string
		value int
	}{
		{"session-timeout", config.SessionTimeout}, {"max-clients", config.MaxClients}, {"tun-mtu", config.MTU},
	} {
		if field.value > 0 {
			fmt.Fprintf(&text, "%s %d\n", field.name, field.value)
		}
	}
	for _, item := range []struct{ key, file string }{
		{"ca", "ca.crt"}, {"cert", "server.crt"}, {"key", "server.key"},
		{"crl-verify", "crl.pem"}, {"client-config-dir", "ccd"},
		{"management", "management.sock"},
	} {
		fmt.Fprintf(&text, "%s \"%s\"", item.key, filepath.Join(dir, item.file))
		if item.key == "management" {
			text.WriteString(" unix")
		}
		text.WriteByte('\n')
	}
	if config.TLSCryptV2 {
		fmt.Fprintf(&text, "tls-crypt-v2 \"%s\"\n", filepath.Join(dir, "tls-crypt-v2.key"))
	}
	text.WriteString("ccd-exclusive\nscript-security 2\n")
	fmt.Fprintf(&text, "learn-address \"/usr/local/bin/openvpn-gateway learn-address '%s'\"\n", filepath.Join(dir, "ccd"))
	for _, route := range config.Routes {
		route = route.Masked()
		if route.Addr().Is6() {
			if !config.TunnelNetworkV6.IsValid() || route.Bits() == 0 || route.Overlaps(config.TunnelNetworkV6) {
				return "", fmt.Errorf("invalid IPv6 business route %s", route)
			}
			fmt.Fprintf(&text, "push \"route-ipv6 %s\"\n", route)
			continue
		}
		if !route.Addr().Is4() || route.Bits() == 0 || route.Overlaps(tunnel) {
			return "", fmt.Errorf("invalid business route %s", route)
		}
		fmt.Fprintf(&text, "push \"route %s %s\"\n", route.Addr(), mask(route.Bits()))
	}
	for _, dns := range config.DNS {
		if (!dns.Is4() && !dns.Is6()) || dns.IsUnspecified() || dns.IsMulticast() || dns.IsLinkLocalUnicast() {
			return "", fmt.Errorf("invalid DNS address %s", dns)
		}
		if dns.Is6() {
			fmt.Fprintf(&text, "push \"dhcp-option DNS6 %s\"\n", dns)
		} else {
			fmt.Fprintf(&text, "push \"dhcp-option DNS %s\"\n", dns)
		}
	}
	for _, suffix := range config.DNSSearch {
		// Connect 3.4.1 ignores DOMAIN-SEARCH and uses DOMAIN for split DNS.
		fmt.Fprintf(&text, "push \"dhcp-option DOMAIN %s\"\n", suffix)
		fmt.Fprintf(&text, "push \"dhcp-option DOMAIN-SEARCH %s\"\n", suffix)
	}
	if len(config.DNSSearch) > 0 {
		// Clients supporting adapter search suffixes use the first domain for short names.
		fmt.Fprintf(&text, "push \"dhcp-option ADAPTER_DOMAIN_SUFFIX %s\"\n", config.DNSSearch[0])
	}
	return text.String(), nil
}

func mask(bits int) netip.Addr {
	n := ^uint32(0) << (32 - bits)
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// PublishConfig activates a candidate and restores the previous file if startup fails.
func (c *Controller) PublishConfig(ctx context.Context, config Config) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	body, err := c.render(config)
	if err != nil {
		return err
	}
	path := filepath.Join(c.Dir, "server.conf")
	previous, err := os.ReadFile(path)
	hadPrevious := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := WriteFile(path, []byte(body), 0600); err != nil {
		return err
	}
	if err := c.Restart(ctx); err != nil {
		if !hadPrevious {
			return errors.Join(err, os.Remove(path))
		}
		if restoreErr := WriteFile(path, previous, 0600); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, c.Restart(recoveryCtx))
	}
	return nil
}

// WriteFile replaces a managed file atomically in the same directory.
func WriteFile(path string, content []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".openvpn-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(content); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// ReadConfig reads the structured settings committed in the managed server configuration.
func ReadConfig(dir string) (Config, error) {
	var config Config
	data, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil {
		return config, err
	}
	var metadata strings.Builder
	for line := range strings.SplitSeq(string(data), "\n") {
		chunk, ok := strings.CutPrefix(line, "# management-config ")
		if !ok {
			break
		}
		metadata.WriteString(chunk)
	}
	if metadata.Len() == 0 {
		// Read preexisting deployments created before metadata lived in server.conf.
		data, err = os.ReadFile(filepath.Join(dir, "config.json"))
		if err != nil {
			return config, err
		}
		metadata.Write(data)
	}
	err = json.Unmarshal([]byte(metadata.String()), &config)
	return config, err
}

func (c *Controller) render(config Config) (string, error) {
	body, err := Render(c.Dir, config)
	if err != nil {
		return "", err
	}
	if c.SiteRoutes != nil {
		routes, err := c.SiteRoutes()
		if err != nil {
			return "", err
		}
		for _, p := range routes {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p.Overlaps(config.TunnelNetwork) {
				return "", fmt.Errorf("invalid site route")
			}
			body += fmt.Sprintf(`route %s %s
push "route %s %s"
`, p.Addr(), mask(p.Bits()), p.Addr(), mask(p.Bits()))
		}
	}
	if c.RemoteSiteRoutes != nil {
		routes, err := c.RemoteSiteRoutes()
		if err != nil {
			return "", err
		}
		for _, p := range routes {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p.Overlaps(config.TunnelNetwork) {
				return "", fmt.Errorf("invalid remote site route")
			}
			body += fmt.Sprintf("push \"route %s %s\"\n", p.Addr(), mask(p.Bits()))
		}
	}
	return body, nil
}

// VerifyConfig detects a rolled-back or externally changed file before publication is confirmed.
func (c *Controller) VerifyConfig() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	config, err := ReadConfig(c.Dir)
	if err != nil {
		return err
	}
	want, err := c.render(config)
	if err != nil {
		return err
	}
	got, err := os.ReadFile(filepath.Join(c.Dir, "server.conf"))
	if err != nil {
		return err
	}
	if string(got) != want {
		return fmt.Errorf("OpenVPN configuration does not match site routing")
	}
	return nil
}
