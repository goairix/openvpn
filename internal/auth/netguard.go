// Package auth implements pure-Go TOTP 2FA, OIDC SSO, and SSRF-safe outbound HTTP controls.
package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NetGuardOptions configures outbound SSRF and transport limits for OIDC and Webhook requests.
type NetGuardOptions struct {
	Timeout       time.Duration
	AllowHTTP     bool
	AllowPrivate  bool
	AllowLoopback bool // Reserved for unit tests binding httptest servers on 127.0.0.1.
	TLSConfig     *tls.Config
}

// ValidateOutboundURL checks scheme, host presence, and forbids embedded credentials or blocked literal IPs.
func ValidateOutboundURL(raw string, allowHTTP bool) (*url.URL, error) {
	return ValidateOutboundURLWithOptions(raw, NetGuardOptions{AllowHTTP: allowHTTP, AllowPrivate: true})
}

// ValidateOutboundURLWithOptions validates a URL using the caller's NetGuardOptions.
func ValidateOutboundURLWithOptions(raw string, opts NetGuardOptions) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("URL 不能为空")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("URL 格式无效: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(opts.AllowHTTP && scheme == "http") {
		return nil, errors.New("仅允许 https:// 协议地址")
	}
	if parsed.User != nil {
		return nil, errors.New("URL 不允许包含嵌入凭据")
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return nil, errors.New("URL 缺少主机名")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip, opts.AllowPrivate, opts.AllowLoopback) {
			return nil, errors.New("目标地址位于禁止访问的环回、链路本地或元数据网段")
		}
	}
	return parsed, nil
}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	awsIPv6IMDS          = netip.MustParseAddr("fd00:ec2::254")
)

// IsBlockedIP reports whether addr must be blocked by SSRF protections.
// Loopback, link-local (including cloud metadata 169.254.169.254), unspecified, multicast,
// IPv6 zone-scoped, NAT64, AWS/Alibaba IMDS, and IPv4 broadcast addresses are always blocked
// unless allowLoopback is explicitly set for tests.
func IsBlockedIP(addr netip.Addr, allowPrivate, allowLoopback bool) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() {
		return !allowLoopback
	}
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b == [4]byte{255, 255, 255, 255} || b[0] == 0 {
			return true
		}
		// Always block Alibaba Cloud metadata endpoint (100.100.100.200).
		if b == [4]byte{100, 100, 100, 200} {
			return true
		}
		// Block RFC 6598 CGNAT (100.64.0.0/10) when private networks are disallowed.
		if !allowPrivate && b[0] == 100 && b[1]&0xc0 == 64 {
			return true
		}
	}
	// Always block AWS IPv6 IMDS (fd00:ec2::254) and NAT64 translation prefixes.
	if addr == awsIPv6IMDS || nat64WellKnownPrefix.Contains(addr) || nat64LocalPrefix.Contains(addr) {
		return true
	}
	if !allowPrivate && addr.IsPrivate() {
		return true
	}
	return false
}

// SafeHTTPClient returns an HTTP client that disables redirects, enforces IP filtering at dial time
// (mitigating DNS rebinding), and applies bounded timeouts.
func SafeHTTPClient(opts NetGuardOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tlsCfg := opts.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   min(timeout, 5*time.Second),
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if _, err := strconv.Atoi(port); err != nil {
				return nil, fmt.Errorf("invalid port %q", port)
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if IsBlockedIP(ip, opts.AllowPrivate, opts.AllowLoopback) {
					return nil, fmt.Errorf("blocked outbound address %s", ip)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("host %q resolved to no addresses", host)
			}
			for _, ip := range ips {
				if IsBlockedIP(ip, opts.AllowPrivate, opts.AllowLoopback) {
					return nil, fmt.Errorf("blocked resolved outbound address %s", ip)
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ReadBounded reads up to limit bytes from r, failing if the stream exceeds limit.
func ReadBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeded %d bytes", limit)
	}
	return data, nil
}
