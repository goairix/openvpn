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
	inFlight    int
	lockedUntil time.Time
	lastSeen    time.Time
}

type ipBucket struct {
	failures []time.Time
	inFlight int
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
	return l.allowLocked(ip, username, now)
}

func (l *loginLimiter) allowLocked(ip, username string, now time.Time) bool {
	key := accountKey(ip, username)
	if bucket, ok := l.accounts[key]; ok {
		if now.Before(bucket.lockedUntil) {
			return false
		}
		if !bucket.lockedUntil.IsZero() && !now.Before(bucket.lockedUntil) {
			bucket.failures = 0
			bucket.lockedUntil = time.Time{}
			if bucket.inFlight == 0 {
				delete(l.accounts, key)
			}
		} else if bucket.failures+bucket.inFlight >= loginAccountMaxFailures {
			return false
		}
	}
	if bucket, ok := l.ips[ip]; ok {
		bucket.failures = pruneOlderThan(bucket.failures, now.Add(-loginIPWindow))
		if len(bucket.failures) == 0 && bucket.inFlight == 0 {
			delete(l.ips, ip)
			return true
		}
		if len(bucket.failures)+bucket.inFlight >= loginIPMaxFailures {
			return false
		}
	}
	return true
}

// Acquire reserves an in-flight login slot for (ip, username) so concurrent bursts
// cannot exceed the failure budget before bcrypt/LDAP finishes.
func (l *loginLimiter) Acquire(ip, username string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.allowLocked(ip, username, now) {
		return false
	}
	key := accountKey(ip, username)
	acct := l.accounts[key]
	if acct == nil {
		if len(l.accounts) >= loginLimiterMaxBuckets {
			l.evictAccounts(now)
		}
		acct = &accountBucket{}
		l.accounts[key] = acct
	}
	acct.inFlight++
	acct.lastSeen = now

	ib := l.ips[ip]
	if ib == nil {
		if len(l.ips) >= loginLimiterMaxBuckets {
			l.evictIPs(now)
		}
		ib = &ipBucket{}
		l.ips[ip] = ib
	}
	ib.inFlight++
	ib.lastSeen = now
	return true
}

// Release releases a slot acquired with Acquire and updates failure/success state.
func (l *loginLimiter) Release(ip, username string, failed bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := accountKey(ip, username)
	if acct := l.accounts[key]; acct != nil && acct.inFlight > 0 {
		acct.inFlight--
	}
	if ib := l.ips[ip]; ib != nil && ib.inFlight > 0 {
		ib.inFlight--
	}
	if failed {
		l.recordFailureLocked(ip, username, now)
	} else {
		l.recordSuccessLocked(ip, username)
	}
}

// ReleaseNeutral releases an in-flight slot without recording a failure or resetting prior failures.
func (l *loginLimiter) ReleaseNeutral(ip, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := accountKey(ip, username)
	if acct := l.accounts[key]; acct != nil && acct.inFlight > 0 {
		acct.inFlight--
	}
	if ib := l.ips[ip]; ib != nil && ib.inFlight > 0 {
		ib.inFlight--
	}
}

func (l *loginLimiter) RecordFailure(ip, username string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recordFailureLocked(ip, username, now)
}

func (l *loginLimiter) recordFailureLocked(ip, username string, now time.Time) {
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
	l.recordSuccessLocked(ip, username)
}

func (l *loginLimiter) recordSuccessLocked(ip, username string) {
	key := accountKey(ip, username)
	if acct := l.accounts[key]; acct != nil {
		acct.failures = 0
		acct.lockedUntil = time.Time{}
		if acct.inFlight == 0 {
			delete(l.accounts, key)
		}
	}
	if ib := l.ips[ip]; ib != nil && len(ib.failures) == 0 && ib.inFlight == 0 {
		delete(l.ips, ip)
	}
}

func (l *loginLimiter) evictAccounts(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for key, bucket := range l.accounts {
		if bucket.inFlight > 0 {
			continue
		}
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
		if bucket.inFlight > 0 {
			continue
		}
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
