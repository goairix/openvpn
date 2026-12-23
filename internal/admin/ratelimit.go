package admin

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// loginIPWindow bounds the sliding window for per-IP login failure tracking.
	loginIPWindow = 5 * time.Minute
	// loginIPMaxFailures is the maximum failed logins allowed per IP within loginIPWindow.
	loginIPMaxFailures = 30
	// loginAccountMaxFailures is the consecutive failed attempts per (IP, username) before lockout.
	loginAccountMaxFailures = 5
	// loginAccountLockout is the lockout duration after loginAccountMaxFailures consecutive failures.
	loginAccountLockout = time.Minute
	// loginLimiterMaxBuckets caps in-memory limiter entries against spoofed/random source floods.
	loginLimiterMaxBuckets = 4096
)

type accountBucket struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

type ipBucket struct {
	failures []time.Time
	lastSeen time.Time
}

type loginLimiter struct {
	mu       sync.Mutex
	accounts map[string]*accountBucket
	ips      map[string]*ipBucket
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		accounts: make(map[string]*accountBucket),
		ips:      make(map[string]*ipBucket),
	}
}

func accountKey(ip, username string) string {
	return ip + "\x00" + strings.ToLower(strings.TrimSpace(username))
}

func (l *loginLimiter) Allow(ip, username string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if bucket, ok := l.accounts[accountKey(ip, username)]; ok {
		if now.Before(bucket.lockedUntil) {
			return false
		}
		if !bucket.lockedUntil.IsZero() && !now.Before(bucket.lockedUntil) {
			delete(l.accounts, accountKey(ip, username))
		}
	}
	if bucket, ok := l.ips[ip]; ok {
		bucket.failures = pruneOlderThan(bucket.failures, now.Add(-loginIPWindow))
		if len(bucket.failures) == 0 {
			delete(l.ips, ip)
			return true
		}
		if len(bucket.failures) >= loginIPMaxFailures {
			return false
		}
	}
	return true
}

func (l *loginLimiter) RecordFailure(ip, username string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := accountKey(ip, username)
	acct := l.accounts[key]
	if acct == nil {
		if len(l.accounts) >= loginLimiterMaxBuckets {
			l.evictAccounts(now)
		}
		acct = &accountBucket{}
		l.accounts[key] = acct
	}
	if !acct.lockedUntil.IsZero() && !now.Before(acct.lockedUntil) {
		acct.failures = 0
		acct.lockedUntil = time.Time{}
	}
	acct.failures++
	acct.lastSeen = now
	if acct.failures >= loginAccountMaxFailures {
		acct.lockedUntil = now.Add(loginAccountLockout)
		acct.failures = 0
	}

	ib := l.ips[ip]
	if ib == nil {
		if len(l.ips) >= loginLimiterMaxBuckets {
			l.evictIPs(now)
		}
		ib = &ipBucket{}
		l.ips[ip] = ib
	}
	ib.failures = pruneOlderThan(ib.failures, now.Add(-loginIPWindow))
	ib.failures = append(ib.failures, now)
	ib.lastSeen = now
}

func (l *loginLimiter) RecordSuccess(ip, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.accounts, accountKey(ip, username))
}

func (l *loginLimiter) evictAccounts(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for key, bucket := range l.accounts {
		if now.Sub(bucket.lastSeen) > loginIPWindow && !now.Before(bucket.lockedUntil) {
			delete(l.accounts, key)
			continue
		}
		if oldestKey == "" || bucket.lastSeen.Before(oldestTime) {
			oldestKey, oldestTime = key, bucket.lastSeen
		}
	}
	if len(l.accounts) >= loginLimiterMaxBuckets && oldestKey != "" {
		delete(l.accounts, oldestKey)
	}
}

func (l *loginLimiter) evictIPs(now time.Time) {
	cutoff := now.Add(-loginIPWindow)
	var oldestKey string
	var oldestTime time.Time
	for key, bucket := range l.ips {
		bucket.failures = pruneOlderThan(bucket.failures, cutoff)
		if len(bucket.failures) == 0 {
			delete(l.ips, key)
			continue
		}
		if oldestKey == "" || bucket.lastSeen.Before(oldestTime) {
			oldestKey, oldestTime = key, bucket.lastSeen
		}
	}
	if len(l.ips) >= loginLimiterMaxBuckets && oldestKey != "" {
		delete(l.ips, oldestKey)
	}
}

func pruneOlderThan(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, ts := range times {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	return kept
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
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remote.String()
	}
	parts := strings.Split(xff, ",")
	var lastValid netip.Addr
	for i := len(parts) - 1; i >= 0; i-- {
		candidate, parseErr := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if parseErr != nil {
			continue
		}
		candidate = candidate.Unmap()
		lastValid = candidate
		if !isTrustedProxy(candidate, trusted) {
			return candidate.String()
		}
	}
	if lastValid.IsValid() {
		return lastValid.String()
	}
	return remote.String()
}
