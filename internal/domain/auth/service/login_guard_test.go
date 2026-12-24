package service

import (
	"testing"
	"time"
)

func TestLoginGuardLockoutAndReset(t *testing.T) {
	guard := NewLoginGuard()
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 5; i++ {
		if !guard.Acquire("198.51.100.1", "alice", base.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("attempt %d should be allowed", i)
		}
		guard.Release("198.51.100.1", "alice", true, base.Add(time.Duration(i)*time.Second))
	}

	if guard.Acquire("198.51.100.1", "alice", base.Add(10*time.Second)) {
		t.Fatal("expected 6th attempt to be locked out")
	}

	// After 1 minute lockout expires, caller is allowed again.
	after := base.Add(2 * time.Minute)
	if !guard.Acquire("198.51.100.1", "alice", after) {
		t.Fatal("expected attempt after lockout expiry to be allowed")
	}
	guard.Release("198.51.100.1", "alice", false, after)

	if !guard.Allow("198.51.100.1", "alice", after.Add(time.Second)) {
		t.Fatal("expected success to reset failure count")
	}
}

func TestMFAPolicyAdminEnforcement(t *testing.T) {
	policy := NewMFAPolicyService()
	if !policy.SetupRequired(true, true, false) {
		t.Fatal("expected admin with RequireAdminMFA and no MFA to require setup")
	}
	if policy.SetupRequired(true, true, true) {
		t.Fatal("expected admin with MFA already enabled not to require setup")
	}
	if policy.SetupRequired(false, true, false) {
		t.Fatal("expected non-admin not to require MFA setup")
	}
	if policy.SetupRequired(true, false, false) {
		t.Fatal("expected admin when policy disabled not to require setup")
	}
}
