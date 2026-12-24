package admin

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	authservice "github.com/goairix/openvpn/internal/domain/auth/service"
)

const (
	loginIPWindow           = authservice.LoginIPWindow
	loginIPMaxFailures      = authservice.LoginIPMaxFailures
	loginAccountMaxFailures = authservice.LoginAccountMaxFailures
	loginAccountLockout     = authservice.LoginAccountLockout
)

type loginLimiter = authservice.LoginGuard

func newLoginLimiter() *loginLimiter {
	return authservice.NewLoginGuard()
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDRs
// authorized to supply client IP headers such as X-Forwarded-For.
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, token := range strings.Split(raw, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(token); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(token); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		return nil, fmt.Errorf("invalid trusted proxy %q", token)
	}
	return prefixes, nil
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP resolves the caller IP, honoring X-Forwarded-For only when RemoteAddr
// belongs to a configured trusted proxy. Right-to-left traversal prevents clients
// from spoofing left-most header entries.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	host := r.RemoteAddr
	if parsedHost, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = parsedHost
	}
	remote, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return strings.TrimSpace(host)
	}
	remote = remote.Unmap()
	if len(trusted) == 0 || !isTrustedProxy(remote, trusted) {
		return remote.String()
	}
	headers := r.Header.Values("X-Forwarded-For")
	if len(headers) == 0 {
		return remote.String()
	}
	var lastValid netip.Addr
	for h := len(headers) - 1; h >= 0; h-- {
		parts := strings.Split(headers[h], ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate, parseErr := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if parseErr != nil {
				// Stop walking on unparseable entries rather than skipping into untrusted left-side values.
				if lastValid.IsValid() {
					return lastValid.String()
				}
				return remote.String()
			}
			candidate = candidate.Unmap()
			lastValid = candidate
			if !isTrustedProxy(candidate, trusted) {
				return candidate.String()
			}
		}
	}
	if lastValid.IsValid() {
		return lastValid.String()
	}
	return remote.String()
}
