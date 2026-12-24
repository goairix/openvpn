// Package service implements pure domain services for authentication rate limiting and MFA/OIDC policies.
package service

import (
	"strings"
	"sync"
	"time"
)

const (
	// loginIPWindow bounds the sliding window for per-IP login failure tracking.
	loginIPWindow = 5 * time.Minute
	// loginIPMaxFailures is the maximum failed attempts allowed per IP within loginIPWindow.
	loginIPMaxFailures = 30
	// loginAccountMaxFailures is the consecutive failed attempts per (IP, key) before lockout.
	loginAccountMaxFailures = 5
	// loginAccountLockout is the lockout duration after loginAccountMaxFailures consecutive failures.
	loginAccountLockout = time.Minute
	// loginLimiterMaxBuckets caps in-memory buckets against spoofed source floods.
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

// LoginGuard enforces sliding-window IP limits and per-account consecutive failure lockouts
// with in-flight slot reservation against concurrent burst bypasses.
type LoginGuard struct {
	mu       sync.Mutex
	accounts map[string]*accountBucket
	ips      map[string]*ipBucket
}

// NewLoginGuard constructs a thread-safe LoginGuard.
func NewLoginGuard() *LoginGuard {
	return &LoginGuard{
		accounts: make(map[string]*accountBucket),
		ips:      make(map[string]*ipBucket),
	}
}

func accountKey(ip, key string) string {
	return ip + "\x00" + strings.ToLower(strings.TrimSpace(key))
}

// Allow reports whether (ip, key) currently has budget for an authentication attempt.
func (l *LoginGuard) Allow(ip, key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowLocked(ip, key, now)
}

func (l *LoginGuard) allowLocked(ip, key string, now time.Time) bool {
	acctKey := accountKey(ip, key)
	if bucket, ok := l.accounts[acctKey]; ok {
		if now.Before(bucket.lockedUntil) {
			return false
		}
		if !bucket.lockedUntil.IsZero() && !now.Before(bucket.lockedUntil) {
			bucket.failures = 0
			bucket.lockedUntil = time.Time{}
			if bucket.inFlight == 0 {
				delete(l.accounts, acctKey)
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

// Acquire reserves an in-flight slot for (ip, key) so concurrent bursts cannot bypass failure caps.
func (l *LoginGuard) Acquire(ip, key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.allowLocked(ip, key, now) {
		return false
	}
	acctKey := accountKey(ip, key)
	acct := l.accounts[acctKey]
	if acct == nil {
		if len(l.accounts) >= loginLimiterMaxBuckets {
			l.evictAccounts(now)
		}
		acct = &accountBucket{}
		l.accounts[acctKey] = acct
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

// Release releases a slot acquired via Acquire and records failure or success.
func (l *LoginGuard) Release(ip, key string, failed bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	acctKey := accountKey(ip, key)
	if acct := l.accounts[acctKey]; acct != nil && acct.inFlight > 0 {
		acct.inFlight--
	}
	if ib := l.ips[ip]; ib != nil && ib.inFlight > 0 {
		ib.inFlight--
	}
	if failed {
		l.recordFailureLocked(ip, key, now)
	} else {
		l.recordSuccessLocked(ip, key)
	}
}

// ReleaseNeutral releases an in-flight slot without altering failure counters.
func (l *LoginGuard) ReleaseNeutral(ip, key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	acctKey := accountKey(ip, key)
	if acct := l.accounts[acctKey]; acct != nil && acct.inFlight > 0 {
		acct.inFlight--
	}
	if ib := l.ips[ip]; ib != nil && ib.inFlight > 0 {
		ib.inFlight--
	}
}

// RecordFailure records a failed authentication attempt outside an Acquire/Release pair.
func (l *LoginGuard) RecordFailure(ip, key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recordFailureLocked(ip, key, now)
}

func (l *LoginGuard) recordFailureLocked(ip, key string, now time.Time) {
	acctKey := accountKey(ip, key)
	acct := l.accounts[acctKey]
	if acct == nil {
		if len(l.accounts) >= loginLimiterMaxBuckets {
			l.evictAccounts(now)
		}
		acct = &accountBucket{}
		l.accounts[acctKey] = acct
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

// RecordSuccess clears account failure state after a successful authentication.
func (l *LoginGuard) RecordSuccess(ip, key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recordSuccessLocked(ip, key)
}

func (l *LoginGuard) recordSuccessLocked(ip, key string) {
	acctKey := accountKey(ip, key)
	if acct := l.accounts[acctKey]; acct != nil {
		acct.failures = 0
		acct.lockedUntil = time.Time{}
		if acct.inFlight == 0 {
			delete(l.accounts, acctKey)
		}
	}
	if ib := l.ips[ip]; ib != nil && len(ib.failures) == 0 && ib.inFlight == 0 {
		delete(l.ips, ip)
	}
}

func (l *LoginGuard) evictAccounts(now time.Time) {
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

func (l *LoginGuard) evictIPs(now time.Time) {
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
