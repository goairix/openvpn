package service

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/application/identity/dto/response"
	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// DirectoryAlertEmitter emits alerts when directory synchronization fails.
type DirectoryAlertEmitter interface {
	NotifyDirectorySyncFailed(ctx context.Context, trigger string, err error)
}

// DirectoryService orchestrates LDAP configuration, validation, manual/scheduled sync, and LDAP login checks.
type DirectoryService struct {
	dirRepo    idrepo.DirectoryRepository
	userRepo   idrepo.UserRepository
	uow        sharedport.PolicyUnitOfWork
	planner    *idsvc.DirectorySyncPlanner
	source     idport.LDAPSource
	cipher     sharedport.SecretCipher
	clock      sharedport.Clock
	sessions   SessionCleaner
	mfa        MFACleaner
	publisher  PolicyPublisher
	revoker    DeviceRevoker
	alerts     DirectoryAlertEmitter
	commitLock sync.Locker

	syncMu     sync.Mutex
	syncStatus idmodel.DirectorySyncStatus
}

// NewDirectoryService constructs a DirectoryService.
func NewDirectoryService(
	dirRepo idrepo.DirectoryRepository,
	userRepo idrepo.UserRepository,
	uow sharedport.PolicyUnitOfWork,
	planner *idsvc.DirectorySyncPlanner,
	source idport.LDAPSource,
	cipher sharedport.SecretCipher,
	clock sharedport.Clock,
	sessions SessionCleaner,
	mfa MFACleaner,
	publisher PolicyPublisher,
	revoker DeviceRevoker,
	alerts DirectoryAlertEmitter,
	commitLock sync.Locker,
) *DirectoryService {
	return &DirectoryService{
		dirRepo:    dirRepo,
		userRepo:   userRepo,
		uow:        uow,
		planner:    planner,
		source:     source,
		cipher:     cipher,
		clock:      clock,
		sessions:   sessions,
		mfa:        mfa,
		publisher:  publisher,
		revoker:    revoker,
		alerts:     alerts,
		commitLock: commitLock,
	}
}

// ReadConfigRaw returns stored LDAP settings without decrypting the bind password.
func (s *DirectoryService) ReadConfigRaw(ctx context.Context) (idmodel.LDAPConfig, error) {
	return s.dirRepo.ReadLDAPConfigRaw(ctx)
}

// IsConfigured reports whether an LDAP URL is currently configured.
func (s *DirectoryService) IsConfigured(ctx context.Context) (bool, error) {
	cfg, err := s.ReadConfigRaw(ctx)
	if err != nil {
		return false, err
	}
	return cfg.URL != "", nil
}

// LDAPSourceID returns the configured LDAP source ID, or "" if LDAP is not configured.
func (s *DirectoryService) LDAPSourceID(ctx context.Context) (string, error) {
	cfg, err := s.ReadConfigDecrypted(ctx)
	if err != nil || cfg.URL == "" {
		return "", err
	}
	return cfg.ID, nil
}

// ReadConfigDecrypted returns stored LDAP settings with the bind password decrypted in memory.
func (s *DirectoryService) ReadConfigDecrypted(ctx context.Context) (idmodel.LDAPConfig, error) {
	cfg, err := s.dirRepo.ReadLDAPConfigRaw(ctx)
	if err != nil {
		return idmodel.LDAPConfig{}, err
	}
	if s.cipher != nil && s.cipher.IsEncrypted(cfg.Password) {
		if !s.cipher.Configured() {
			return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("缺少主密钥文件（-encryption-key-file），无法解密已加密的 LDAP 绑定密码")
		}
		plain, decErr := s.cipher.Decrypt(cfg.Password)
		if decErr != nil {
			return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessageWrap("解密 LDAP 绑定密码失败: "+decErr.Error(), decErr)
		}
		cfg.Password = plain
	}
	return cfg, nil
}

// ReadConfigView returns sanitized LDAP settings and current sync status for the admin UI.
func (s *DirectoryService) ReadConfigView(ctx context.Context) (response.LDAPConfigResponse, error) {
	rawCfg, err := s.ReadConfigRaw(ctx)
	if err != nil {
		return response.LDAPConfigResponse{}, err
	}
	encrypted := s.cipher != nil && s.cipher.IsEncrypted(rawCfg.Password)
	var decryptError string
	cfg, decErr := s.ReadConfigDecrypted(ctx)
	if decErr != nil {
		cfg = rawCfg
		decryptError = decErr.Error()
	}
	hasPassword := rawCfg.Password != "" || rawCfg.PasswordFile != ""
	cfg.Password, cfg.PasswordFile = "", ""
	return response.LDAPConfigResponse{
		Config:               cfg,
		HasPassword:          hasPassword,
		EncryptionConfigured: s.cipher != nil && s.cipher.Configured(),
		PasswordEncrypted:    encrypted,
		SyncStatus:           s.SyncStatus(),
		DecryptError:         decryptError,
	}, nil
}

// TestConnection validates candidate LDAP settings and performs a bounded live fetch probe.
func (s *DirectoryService) TestConnection(ctx context.Context, candidate idmodel.LDAPConfig) (response.LDAPTestResponse, error) {
	resolved, err := s.validateCandidate(ctx, candidate)
	if err != nil {
		return response.LDAPTestResponse{}, err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	snap, err := s.source.Fetch(fetchCtx, resolved)
	if err != nil {
		return response.LDAPTestResponse{}, iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
	}
	return response.LDAPTestResponse{
		Users:       len(snap.Users),
		Departments: len(snap.Departments),
		Groups:      len(snap.Groups),
	}, nil
}

// SaveConfig validates, encrypts the bind password (when master key is active), enforces superadmin protection
// for sources containing admin accounts, and persists the LDAP configuration.
func (s *DirectoryService) SaveConfig(ctx context.Context, actorID string, candidate idmodel.LDAPConfig) (response.LDAPConfigResponse, error) {
	resolved, err := s.validateCandidate(ctx, candidate)
	if err != nil {
		return response.LDAPConfigResponse{}, err
	}
	stored := resolved
	if s.cipher != nil && s.cipher.Configured() && stored.Password != "" {
		encrypted, encErr := s.cipher.Encrypt(stored.Password)
		if encErr != nil {
			return response.LDAPConfigResponse{}, encErr
		}
		stored.Password = encrypted
	}
	body, err := json.Marshal(stored)
	if err != nil {
		return response.LDAPConfigResponse{}, err
	}
	err = s.uow.WithinPolicyTx(ctx, actorID, "directory.configure", func(txCtx context.Context) error {
		actorUser, _, err := s.userRepo.FindByID(txCtx, actorID)
		if err != nil {
			return err
		}
		if !actorUser.IsSuperAdmin() {
			users, err := s.userRepo.ListUsers(txCtx)
			if err != nil {
				return err
			}
			for _, u := range users {
				if u.Source == resolved.ID && u.Admin && !u.Deleted {
					return iderr.ErrForbidden.WithMessage("没有执行此操作的管理权限：身份源包含管理员账号，请由超级管理员修改配置")
				}
			}
		}
		return s.dirRepo.SaveLDAPConfigRaw(txCtx, body)
	})
	if err != nil {
		return response.LDAPConfigResponse{}, err
	}
	return s.ReadConfigView(ctx)
}

// SyncStatus returns a snapshot of the most recent directory sync execution.
func (s *DirectoryService) SyncStatus() idmodel.DirectorySyncStatus {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.syncStatus
}

// Sync fetches LDAP data without holding write locks, reconciles directory accounts/groups/departments,
// clears disabled users' sessions & MFA challenges, publishes policy, and revokes disabled devices.
func (s *DirectoryService) Sync(ctx context.Context, actorID, trigger string) (idmodel.DirectorySyncStatus, error) {
	s.syncMu.Lock()
	if s.syncStatus.Running {
		s.syncMu.Unlock()
		return s.SyncStatus(), iderr.ErrSyncInProgress
	}
	s.syncStatus.Running = true
	s.syncStatus.Trigger = trigger
	s.syncStatus.LastRunAt = s.clock.Now().UTC().Format(time.RFC3339)
	s.syncMu.Unlock()

	var (
		usersCount     int
		disabledCount  int
		revokedDevices int
		syncErr        error
	)
	defer func() {
		s.syncMu.Lock()
		s.syncStatus.Running = false
		s.syncStatus.UsersCount = usersCount
		s.syncStatus.DisabledCount = disabledCount
		s.syncStatus.RevokedDevices = revokedDevices
		if syncErr != nil {
			s.syncStatus.LastError = syncErr.Error()
		} else {
			s.syncStatus.LastError = ""
			s.syncStatus.LastSuccessAt = s.clock.Now().UTC().Format(time.RFC3339)
		}
		s.syncMu.Unlock()
		if syncErr != nil && !stderrors.Is(syncErr, iderr.ErrLDAPUnconfigured) && s.alerts != nil {
			alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			s.alerts.NotifyDirectorySyncFailed(alertCtx, trigger, syncErr)
			cancel()
		}
	}()

	cfg, err := s.ReadConfigDecrypted(ctx)
	if err != nil {
		syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
		return s.SyncStatus(), syncErr
	}
	if cfg.URL == "" {
		syncErr = iderr.ErrLDAPUnconfigured
		return s.SyncStatus(), syncErr
	}

	// Perform network LDAP fetch outside commitLock so write APIs & reconcilers never freeze.
	fetchCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	snapshot, err := s.source.Fetch(fetchCtx, cfg)
	cancel()
	if err != nil {
		syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
		return s.SyncStatus(), syncErr
	}
	usersCount = len(snapshot.Users)

	if s.commitLock != nil {
		s.commitLock.Lock()
		defer s.commitLock.Unlock()
	}

	err = s.uow.WithinPolicyTx(ctx, actorID, "directory.sync "+snapshot.Source, func(txCtx context.Context) error {
		existing, err := s.dirRepo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		plan, err := s.planner.PlanSync(existing, snapshot)
		if err != nil {
			return err
		}
		return s.dirRepo.ApplySyncPlan(txCtx, plan)
	})
	if err != nil {
		syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
		return s.SyncStatus(), syncErr
	}

	disabledUsers, revocableDevices, err := s.dirRepo.ListDisabledSourceDevices(ctx, snapshot.Source)
	if err != nil {
		syncErr = err
		return s.SyncStatus(), syncErr
	}
	disabledCount = len(disabledUsers)
	for _, uid := range disabledUsers {
		if s.sessions != nil {
			_ = s.sessions.DeleteUserSessions(ctx, uid)
		}
		if s.mfa != nil {
			s.mfa.DeleteUserChallenges(ctx, uid)
		}
	}
	if s.publisher != nil {
		if err := s.publisher.Publish(ctx); err != nil {
			syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
			return s.SyncStatus(), syncErr
		}
	}
	if s.revoker != nil {
		var revokeErrs []error
		for _, devID := range revocableDevices {
			if err := s.revoker.Revoke(ctx, devID, actorID); err != nil {
				revokeErrs = append(revokeErrs, err)
				continue
			}
			revokedDevices++
		}
		if err := stderrors.Join(revokeErrs...); err != nil {
			syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
			return s.SyncStatus(), syncErr
		}
	}
	return s.SyncStatus(), nil
}

// RunScheduledSync periodically triggers LDAP synchronization whenever SyncIntervalMinutes >= 5.
func (s *DirectoryService) RunScheduledSync(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg, err := s.ReadConfigRaw(ctx)
			if err != nil || cfg.URL == "" || cfg.SyncIntervalMinutes < 5 {
				continue
			}
			status := s.SyncStatus()
			if status.Running {
				continue
			}
			if status.LastRunAt != "" {
				if lastRun, parseErr := time.Parse(time.RFC3339, status.LastRunAt); parseErr == nil {
					if s.clock.Now().UTC().Sub(lastRun) < time.Duration(cfg.SyncIntervalMinutes)*time.Minute {
						continue
					}
				}
			}
			syncCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			_, _ = s.Sync(syncCtx, "system", "scheduled")
			cancel()
		}
	}
}

// AuthenticateLDAP verifies credentials against the configured LDAP directory.
func (s *DirectoryService) AuthenticateLDAP(ctx context.Context, username, externalID, password string) error {
	cfg, err := s.ReadConfigDecrypted(ctx)
	if err != nil {
		return err
	}
	if cfg.URL == "" {
		return iderr.ErrLDAPUnconfigured
	}
	return s.source.Authenticate(ctx, cfg, username, externalID, password)
}

func (s *DirectoryService) validateCandidate(ctx context.Context, candidate idmodel.LDAPConfig) (idmodel.LDAPConfig, error) {
	previousRaw, err := s.ReadConfigRaw(ctx)
	if err != nil {
		return idmodel.LDAPConfig{}, err
	}
	if candidate.ID == "" {
		candidate.ID = previousRaw.ID
	}
	if candidate.ID == "" {
		candidate.ID = "ldap"
	}
	if previousRaw.URL != "" && candidate.ID != previousRaw.ID {
		return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("已配置的身份源 ID 不能直接修改")
	}
	if candidate.PasswordFile != "" {
		return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("请填写 LDAP 绑定密码")
	}
	if s.cipher != nil && !s.cipher.Configured() && s.cipher.IsEncrypted(candidate.Password) {
		return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("未配置静态加密主密钥时，绑定密码不能以保留前缀 enc:v1: 开头")
	}
	if candidate.Password == "" {
		if previousRaw.URL != "" && (candidate.URL != previousRaw.URL || candidate.StartTLS != previousRaw.StartTLS || candidate.BindDN != previousRaw.BindDN) {
			return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("修改连接方式、服务器或绑定账号时请重新填写绑定密码")
		}
		previous, decErr := s.ReadConfigDecrypted(ctx)
		if decErr != nil {
			return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("无法解密已有 LDAP 绑定密码，请重新填写绑定密码或恢复主密钥文件")
		}
		candidate.Password, candidate.PasswordFile = previous.Password, previous.PasswordFile
	}
	if err := s.source.Validate(candidate); err != nil {
		return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessageWrap(err.Error(), err)
	}
	if candidate.Password == "" && candidate.PasswordFile == "" {
		return idmodel.LDAPConfig{}, iderr.ErrInvalidLDAPConfig.WithMessage("请输入 LDAP 绑定密码")
	}
	return candidate, nil
}
