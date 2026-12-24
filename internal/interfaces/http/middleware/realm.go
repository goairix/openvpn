// Package middleware provides HTTP portal realm, CSRF, authentication, lock, and module RBAC guards.
package middleware

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// RequestRealm extracts the session portal realm from X-Session-Realm (defaulting to admin).
func RequestRealm(r *http.Request) authmodel.SessionRealm {
	realm := authmodel.SessionRealm(r.Header.Get("X-Session-Realm"))
	if realm == "" {
		return authmodel.RealmAdmin
	}
	return realm
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDRs
// authorized to supply X-Forwarded-For client IP headers.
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

// ClientIP resolves the caller IP, honoring X-Forwarded-For right-to-left only when
// RemoteAddr belongs to a configured trusted proxy.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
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
