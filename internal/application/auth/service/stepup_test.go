package service

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	pkgauth "github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

func TestStepUp_VerifyReplayPolicyAndCompilerEnforcement(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "stepup.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatalf("secretbox: %v", err)
	}
	cipher := sharedadapter.NewSecretCipher(box)
	hasher := idadapter.NewBcryptHasher()
	aliceHash, err := hasher.Hash("StrongPass123!")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}

	mgmt := facade.New(db)
	if err := mgmt.Update(ctx, "system", "seed", func(state *domain.State) error {
		state.Users = []domain.User{
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true},
			{ID: "ldap:bob", Username: "bob", DisplayName: "Bob", Source: "ldap", Enabled: true},
		}
		state.PasswordHashes = map[string]string{"local:alice": aliceHash}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	committer := uow.NewStateUpdaterCommitter(mgmt)
	stepupRepo := authrepo.NewStepUpRepository(db)
	mfaRepo := authrepo.NewMFARepository(db)
	settingsRepo := authrepo.NewAuthSettingsRepository(committer, mgmt, directory.LDAP{})
	userRepo := idrepo.NewUserRepository(committer)
	totp := authadapter.NewTOTPAdapter()
	guard := authsvc.NewLoginGuard()
	ids := sharedadapter.NewCryptoIDGenerator()
	clock := sharedadapter.NewSystemClock()

	syncCalls := 0
	svc := NewStepUpService(
		stepupRepo, mfaRepo, settingsRepo, userRepo, totp, hasher, guard,
		idsvc.NewAccessControlService(), cipher, ids, clock,
		func(_ context.Context, _ string, _ bool) (int, error) { return 1, nil },
		func(_ context.Context, _, _ string) error { syncCalls++; return nil },
	)

	alice := idmodel.User{ID: "local:alice", Username: "alice", Enabled: true}
	bob := idmodel.User{ID: "ldap:bob", Username: "bob", Source: "ldap", Enabled: true}

	// 1. LDAP user without MFA must be rejected with MFA_ENROLLMENT_REQUIRED.
	if _, err := svc.Verify(ctx, bob, "198.51.100.1", "", "anything"); !errors.Is(err, autherr.ErrMFAEnrollmentReq) {
		t.Fatalf("expected ErrMFAEnrollmentReq for LDAP user without TOTP, got %v", err)
	}

	// 2. Local user without MFA can fallback to local password when StepUpRequireMFA=false.
	st, err := svc.Verify(ctx, alice, "198.51.100.2", "", "StrongPass123!")
	if err != nil || !st.Active || st.ExpiresAt == nil {
		t.Fatalf("expected local password Step-Up success, got st=%+v err=%v", st, err)
	}
	if syncCalls != 1 {
		t.Fatalf("expected dynamic policy sync call on Step-Up verify, got %d", syncCalls)
	}

	// 3. Compiler enforcement: protected resource gated by ActiveStepUp; ordinary resource unaffected.
	activeMap, err := svc.ActiveMap(ctx)
	if err != nil {
		t.Fatalf("ActiveMap: %v", err)
	}
	compileInput := accessmodel.CompileInput{
		Now: time.Now().UTC(),
		Users: []accessmodel.PolicyUser{
			{ID: "local:alice", Enabled: true},
			{ID: "ldap:bob", Enabled: true},
		},
		Devices: []accessmodel.PolicyDevice{
			{ID: "d-alice", UserID: "local:alice", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
			{ID: "d-bob", UserID: "ldap:bob", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.3"), Enabled: true},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"res-sens": {netip.MustParsePrefix("10.50.0.1/32")},
			"res-norm": {netip.MustParsePrefix("10.50.0.2/32")},
		},
		ResourceMetadata: map[string]accessmodel.ResourceMeta{
			"res-sens": {RequireStepUp: true},
		},
		Grants: []accessmodel.Grant{
			{Kind: accessmodel.UserSubject, SubjectID: "local:alice", ResourceID: "res-sens"},
			{Kind: accessmodel.UserSubject, SubjectID: "local:alice", ResourceID: "res-norm"},
			{Kind: accessmodel.UserSubject, SubjectID: "ldap:bob", ResourceID: "res-sens"},
			{Kind: accessmodel.UserSubject, SubjectID: "ldap:bob", ResourceID: "res-norm"},
		},
		ActiveStepUp: activeMap,
	}
	snap, err := accesssvc.BuildSnapshot(1, compileInput)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	byIP := map[string][]netip.Prefix{}
	for _, dp := range snap.Devices {
		byIP[dp.TunnelIP.String()] = dp.Destinations
	}
	if len(byIP["10.8.0.2"]) != 2 {
		t.Fatalf("alice with active Step-Up should get both resources, got %v", byIP["10.8.0.2"])
	}
	if len(byIP["10.8.0.3"]) != 1 || byIP["10.8.0.3"][0] != netip.MustParsePrefix("10.50.0.2/32") {
		t.Fatalf("bob without Step-Up must only get res-norm, got %v", byIP["10.8.0.3"])
	}

	// 4. Enroll TOTP for bob -> verify works once, replay rejected with ErrCodeReused!
	rawSecret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	encSecret, err := cipher.Encrypt(rawSecret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if err := mfaRepo.ActivateMFA(ctx, bob.ID, encSecret, nil, 0, time.Now().UTC()); err != nil {
		t.Fatalf("ActivateMFA: %v", err)
	}
	code, err := pkgauth.GenerateTOTPCode(rawSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if stBob, err := svc.Verify(ctx, bob, "198.51.100.3", code, ""); err != nil || !stBob.Active {
		t.Fatalf("expected TOTP Step-Up success for bob, got st=%+v err=%v", stBob, err)
	}
	if _, err := svc.Verify(ctx, bob, "198.51.100.3", code, ""); !errors.Is(err, autherr.ErrCodeReused) && !errors.Is(err, autherr.ErrInvalidCode) {
		t.Fatalf("expected replay error on TOTP reuse, got %v", err)
	}

	// 5. RevokeSelf immediately clears active pass.
	if err := svc.RevokeSelf(ctx, bob.ID); err != nil {
		t.Fatalf("RevokeSelf: %v", err)
	}
	stBobAfter, _ := svc.Status(ctx, bob.ID)
	if stBobAfter.Active {
		t.Fatalf("expected bob Step-Up inactive after RevokeSelf")
	}
}
