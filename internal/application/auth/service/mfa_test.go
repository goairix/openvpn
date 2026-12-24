package service

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/application/auth/dto/command"
	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authservice "github.com/goairix/openvpn/internal/domain/auth/service"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	legacyauth "github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

func setupMFATestEnv(t *testing.T) (*MFAService, *SessionService, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "mfa.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Admin: true, SuperAdmin: true, Enabled: true},
			{ID: "local:bob", Username: "bob", DisplayName: "Bob", Admin: false, Enabled: true},
		}
		state.PasswordHashes = map[string]string{
			"local:alice": "hash-alice",
			"local:bob":   "hash-bob",
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}

	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secretbox: %v", err)
	}
	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	cipher := sharedadapter.NewSecretCipher(box)
	clock := sharedadapter.NewSystemClock()
	ids := sharedadapter.NewCryptoIDGenerator()
	guard := authservice.NewLoginGuard()
	sessSvc := NewSessionService(authrepo.NewSessionRepository(db), ids, clock)
	mfaSvc := NewMFAService(
		authrepo.NewMFARepository(db),
		authrepo.NewAuthSettingsRepository(committer, db, directory.LDAP{}),
		committer,
		authadapter.NewTOTPAdapter(),
		authservice.NewMFAPolicyService(),
		guard,
		sessSvc,
		cipher,
		ids,
		clock,
	)

	// Enroll alice with TOTP.
	setupResp, err := mfaSvc.BeginSetup(ctx, "local:alice", "alice")
	if err != nil {
		t.Fatalf("begin setup: %v", err)
	}
	code, err := legacyauth.GenerateTOTPCode(setupResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("gen code: %v", err)
	}
	if _, err := mfaSvc.ConfirmSetup(ctx, "local:alice", code); err != nil {
		t.Fatalf("confirm setup: %v", err)
	}
	return mfaSvc, sessSvc, db, setupResp.Secret
}

func TestMFAConcurrentTOTPReplayRejected(t *testing.T) {
	mfaSvc, _, _, secret := setupMFATestEnv(t)
	ctx := context.Background()

	// Wait/step to a future TOTP step so it differs from the confirm step.
	future := time.Now().UTC().Add(35 * time.Second)
	mfaSvc.clock = fixedClock{t: future}
	code, err := legacyauth.GenerateTOTPCode(secret, future)
	if err != nil {
		t.Fatalf("gen code: %v", err)
	}

	const workers = 16
	tokens := make([]string, workers)
	for i := 0; i < workers; i++ {
		tok, err := mfaSvc.IssueChallenge(ctx, authmodel.RealmAdmin, "local:alice", "198.51.100.20")
		if err != nil {
			t.Fatalf("issue challenge %d: %v", i, err)
		}
		tokens[i] = tok
	}

	var succeeded int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			_, err := mfaSvc.VerifyChallenge(ctx, command.VerifyMFAChallengeCommand{
				ChallengeToken: tokens[i],
				Realm:          authmodel.RealmAdmin,
				ClientIP:       "198.51.100.20",
				Code:           code,
			})
			if err == nil {
				atomic.AddInt32(&succeeded, 1)
			}
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt32(&succeeded); got != 1 {
		t.Fatalf("expected exactly 1 concurrent TOTP verification to succeed, got %d", got)
	}
}

func TestMFAChallengeLockoutAfterMaxAttempts(t *testing.T) {
	mfaSvc, _, _, secret := setupMFATestEnv(t)
	ctx := context.Background()

	future := time.Now().UTC().Add(40 * time.Second)
	mfaSvc.clock = fixedClock{t: future}

	token, err := mfaSvc.IssueChallenge(ctx, authmodel.RealmPersonal, "local:alice", "198.51.100.30")
	if err != nil {
		t.Fatalf("issue challenge: %v", err)
	}

	for attempt := 0; attempt < 5; attempt++ {
		// Use distinct IPs? No, challenge is IP-bound, and LoginGuard allows 5 attempts before 6th.
		res, err := mfaSvc.VerifyChallenge(ctx, command.VerifyMFAChallengeCommand{
			ChallengeToken: token,
			Realm:          authmodel.RealmPersonal,
			ClientIP:       "198.51.100.30",
			Code:           "000000",
		})
		if err == nil {
			t.Fatalf("attempt %d unexpectedly succeeded: %+v", attempt, res)
		}
		if attempt == 4 && !res.ClearChallengeCookie {
			t.Fatalf("expected 5th failed attempt to clear challenge cookie")
		}
	}

	// Even with the real valid TOTP code on a fresh guard window, the challenge must already be destroyed.
	mfaSvc.clock = fixedClock{t: future.Add(2 * time.Minute)}
	validCode, _ := legacyauth.GenerateTOTPCode(secret, future.Add(2*time.Minute))
	_, err = mfaSvc.VerifyChallenge(ctx, command.VerifyMFAChallengeCommand{
		ChallengeToken: token,
		Realm:          authmodel.RealmPersonal,
		ClientIP:       "198.51.100.30",
		Code:           validCode,
	})
	if !errors.Is(err, autherr.ErrMFAChallengeExpired) {
		t.Fatalf("expected destroyed challenge to return ErrMFAChallengeExpired, got %v", err)
	}
}

func TestMFADisableBlockedWhenAdminPolicyActive(t *testing.T) {
	mfaSvc, _, _, secret := setupMFATestEnv(t)
	ctx := context.Background()

	reqAdmin := true
	if _, err := mfaSvc.SaveSecurityPolicy(ctx, "local:alice", command.SaveSecurityPolicyCommand{
		RequireAdminMFA: &reqAdmin,
	}); err != nil {
		t.Fatalf("enable require admin mfa: %v", err)
	}

	future := time.Now().UTC().Add(35 * time.Second)
	mfaSvc.clock = fixedClock{t: future}
	code, _ := legacyauth.GenerateTOTPCode(secret, future)

	err := mfaSvc.Disable(ctx, command.DisableMFACommand{
		UserID:   "local:alice",
		IsAdmin:  true,
		ClientIP: "198.51.100.40",
		Code:     code,
	})
	if !errors.Is(err, autherr.ErrAdminMFAPolicyLocked) {
		t.Fatalf("expected ErrAdminMFAPolicyLocked, got %v", err)
	}
}

type fixedClock struct {
	t time.Time
}

func (c fixedClock) Now() time.Time { return c.t }
