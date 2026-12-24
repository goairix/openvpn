package router_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestClientIPTrustedProxies(t *testing.T) {
	trusted, err := ParseTrustedProxies("127.0.0.1/32, 172.16.0.0/12")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	// Untrusted direct client must not spoof X-Forwarded-For.
	req := httptest.NewRequest(http.MethodPost, "/api/session", nil)
	req.RemoteAddr = "203.0.113.9:54321"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := clientIP(req, trusted); got != "203.0.113.9" {
		t.Fatalf("untrusted RemoteAddr got %q, want 203.0.113.9", got)
	}

	// No trusted proxies configured ignores X-Forwarded-For even from loopback.
	reqLoop := httptest.NewRequest(http.MethodPost, "/api/session", nil)
	reqLoop.RemoteAddr = "127.0.0.1:4444"
	reqLoop.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := clientIP(reqLoop, nil); got != "127.0.0.1" {
		t.Fatalf("empty trusted list got %q, want 127.0.0.1", got)
	}

	// Trusted proxy chain: ignore spoofed left entry and return rightmost untrusted client IP.
	reqProxy := httptest.NewRequest(http.MethodPost, "/api/session", nil)
	reqProxy.RemoteAddr = "127.0.0.1:4444"
	reqProxy.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.42, 172.20.0.1")
	if got := clientIP(reqProxy, trusted); got != "198.51.100.42" {
		t.Fatalf("trusted proxy chain got %q, want 198.51.100.42", got)
	}

	// Separate appended X-Forwarded-For header line from proxy must beat spoofed first header line.
	reqMulti := httptest.NewRequest(http.MethodPost, "/api/session", nil)
	reqMulti.RemoteAddr = "127.0.0.1:4444"
	reqMulti.Header.Add("X-Forwarded-For", "1.2.3.4")
	reqMulti.Header.Add("X-Forwarded-For", "198.51.100.88")
	if got := clientIP(reqMulti, trusted); got != "198.51.100.88" {
		t.Fatalf("multi-header XFF got %q, want 198.51.100.88", got)
	}

	// Unparseable token must stop walking instead of trusting spoofed left-side entry.
	reqBad := httptest.NewRequest(http.MethodPost, "/api/session", nil)
	reqBad.RemoteAddr = "127.0.0.1:4444"
	reqBad.Header.Set("X-Forwarded-For", "1.2.3.4, unknown")
	if got := clientIP(reqBad, trusted); got != "127.0.0.1" {
		t.Fatalf("unparseable XFF token got %q, want 127.0.0.1", got)
	}

	if _, err := ParseTrustedProxies("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid trusted proxy entry")
	}
}

func TestLoginLimiterIsolation(t *testing.T) {
	limiter := newLoginLimiter()
	now := time.Unix(1_700_000_000, 0)

	// 5 failures for (ip1, alice) lock only (ip1, alice).
	for range loginAccountMaxFailures {
		if !limiter.Allow("198.51.100.1", "Alice", now) {
			t.Fatal("should allow before lockout threshold")
		}
		limiter.RecordFailure("198.51.100.1", "alice", now)
	}
	if limiter.Allow("198.51.100.1", "alice", now.Add(10*time.Second)) {
		t.Fatal("expected (ip1, alice) to be locked")
	}
	if !limiter.Allow("198.51.100.2", "alice", now.Add(10*time.Second)) {
		t.Fatal("another IP for alice must not be blocked")
	}
	if !limiter.Allow("198.51.100.1", "bob", now.Add(10*time.Second)) {
		t.Fatal("another user from same IP must not be locked after 5 failures")
	}
	// After lockout expires, (ip1, alice) is allowed again.
	if !limiter.Allow("198.51.100.1", "alice", now.Add(loginAccountLockout+time.Second)) {
		t.Fatal("expected lockout to expire")
	}

	// Success resets per-account failures.
	limiter.RecordFailure("198.51.100.9", "carol", now)
	limiter.RecordSuccess("198.51.100.9", "CAROL")
	for range loginAccountMaxFailures - 1 {
		limiter.RecordFailure("198.51.100.9", "carol", now)
	}
	if !limiter.Allow("198.51.100.9", "carol", now) {
		t.Fatal("RecordSuccess should have cleared prior failures")
	}

	// 30 failures from ip3 across distinct users locks ip3 without blocking ip4.
	for i := range loginIPMaxFailures {
		limiter.RecordFailure("198.51.100.3", "u"+string(rune('a'+i%26))+string(rune('0'+i/26)), now)
	}
	if limiter.Allow("198.51.100.3", "freshuser", now.Add(time.Second)) {
		t.Fatal("expected IP-level rate limit after 30 failures")
	}
	if !limiter.Allow("198.51.100.4", "freshuser", now.Add(time.Second)) {
		t.Fatal("unrelated IP must not be affected by ip3 rate limit")
	}

	// Concurrent in-flight Acquire must cap burst at loginAccountMaxFailures.
	for range loginAccountMaxFailures {
		if !limiter.Acquire("198.51.100.20", "burst", now) {
			t.Fatal("expected Acquire to succeed within burst budget")
		}
	}
	if limiter.Acquire("198.51.100.20", "burst", now) {
		t.Fatal("expected 6th concurrent in-flight Acquire to be rejected")
	}
	for range loginAccountMaxFailures {
		limiter.Release("198.51.100.20", "burst", false, now)
	}
}

func TestLoginIsolationOverHTTP(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc := application.New(db)
	if err := svc.BootstrapAdmin(ctx, "admin", "admin-secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(ctx, "local:admin", "bob", "Bob", "bob-secret"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{
		DB:             svc,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})

	postLogin := func(xff, username, password string) int {
		body := `{"Username":"` + username + `","Password":"` + password + `","Source":"local"}`
		req := httptest.NewRequest(http.MethodPost, "/api/session", bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Session-Realm", "admin")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Attacker exhausts admin failures from 198.51.100.55.
	for range loginAccountMaxFailures {
		if code := postLogin("198.51.100.55", "admin", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", code)
		}
	}
	if code := postLogin("198.51.100.55", "admin", "admin-secret"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for locked IP+account, got %d", code)
	}

	// Concurrent legitimate logins from different IPs must succeed without global throttling.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	wg.Go(func() { codes[0] = postLogin("198.51.100.66", "admin", "admin-secret") })
	wg.Go(func() { codes[1] = postLogin("198.51.100.77", "bob", "bob-secret") })
	wg.Wait()
	for idx, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("legitimate login %d got %d, want 200", idx, code)
		}
	}
}
