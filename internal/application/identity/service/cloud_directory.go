package service

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/application/identity/dto/response"
	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// CloudDirectoryInput is the save/test input for one Feishu, WeCom, or DingTalk directory source.
type CloudDirectoryInput struct {
	ID                  string `json:"ID"`
	Provider            string `json:"Provider"`
	Name                string `json:"Name"`
	Enabled             bool   `json:"Enabled"`
	AppID               string `json:"AppID"`
	AppSecret           string `json:"AppSecret,omitempty"`
	BaseURL             string `json:"BaseURL,omitempty"`
	RootDepartmentID    string `json:"RootDepartmentID,omitempty"`
	SyncIntervalMinutes int    `json:"SyncIntervalMinutes"`
}

// CloudDirectoriesResponse wraps sanitized cloud directory views and encryption readiness.
type CloudDirectoriesResponse struct {
	Items                []idmodel.CloudDirectoryView `json:"Items"`
	EncryptionConfigured bool                         `json:"EncryptionConfigured"`
}

// CloudDirectoryService orchestrates Feishu, WeCom, and DingTalk directory sync using the shared DirectorySyncPlanner.
type CloudDirectoryService struct {
	cloudRepo  idrepo.CloudDirectoryRepository
	dirRepo    idrepo.DirectoryRepository
	uow        sharedport.PolicyUnitOfWork
	planner    *idsvc.DirectorySyncPlanner
	source     idport.CloudDirectorySource
	cipher     sharedport.SecretCipher
	clock      sharedport.Clock
	sessions   SessionCleaner
	mfa        MFACleaner
	publisher  PolicyPublisher
	revoker    DeviceRevoker
	alerts     DirectoryAlertEmitter
	commitLock sync.Locker

	statusMu sync.Mutex
	statuses map[string]idmodel.DirectorySyncStatus
}

// NewCloudDirectoryService constructs a CloudDirectoryService.
func NewCloudDirectoryService(
	cloudRepo idrepo.CloudDirectoryRepository,
	dirRepo idrepo.DirectoryRepository,
	uow sharedport.PolicyUnitOfWork,
	planner *idsvc.DirectorySyncPlanner,
	source idport.CloudDirectorySource,
	cipher sharedport.SecretCipher,
	clock sharedport.Clock,
	sessions SessionCleaner,
	mfa MFACleaner,
	publisher PolicyPublisher,
	revoker DeviceRevoker,
	alerts DirectoryAlertEmitter,
	commitLock sync.Locker,
) *CloudDirectoryService {
	return &CloudDirectoryService{
		cloudRepo:  cloudRepo,
		dirRepo:    dirRepo,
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
		statuses:   make(map[string]idmodel.DirectorySyncStatus),
	}
}

// List returns sanitized views of all configured cloud directory sources.
func (s *CloudDirectoryService) List(ctx context.Context) (CloudDirectoriesResponse, error) {
	items, err := s.cloudRepo.ListCloudDirectories(ctx)
	if err != nil {
		return CloudDirectoriesResponse{}, err
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	views := make([]idmodel.CloudDirectoryView, 0, len(items))
	for _, item := range items {
		views = append(views, idmodel.CloudDirectoryView{
			ID:                  item.ID,
			Provider:            item.Provider,
			Name:                item.Name,
			Enabled:             item.Enabled,
			AppID:               item.AppID,
			HasSecret:           item.EncryptedAppSecret != "",
			BaseURL:             item.BaseURL,
			RootDepartmentID:    item.RootDepartmentID,
			SyncIntervalMinutes: item.SyncIntervalMinutes,
			SyncStatus:          s.statuses[item.ID],
		})
	}
	return CloudDirectoriesResponse{
		Items:                views,
		EncryptionConfigured: s.cipher != nil && s.cipher.Configured(),
	}, nil
}

// SaveAll validates, seals AppSecrets with AES-256-GCM, and atomically persists cloud directory sources.
func (s *CloudDirectoryService) SaveAll(ctx context.Context, actorID string, inputs []CloudDirectoryInput) (CloudDirectoriesResponse, error) {
	if len(inputs) > 8 {
		return CloudDirectoriesResponse{}, sharederr.ErrValidation.WithMessage("最多配置 8 个云目录同步源")
	}
	existing, err := s.cloudRepo.ListCloudDirectories(ctx)
	if err != nil {
		return CloudDirectoriesResponse{}, err
	}
	byID := make(map[string]idmodel.CloudDirectoryConfig, len(existing))
	for _, item := range existing {
		byID[item.ID] = item
	}

	seen := make(map[string]bool, len(inputs))
	next := make([]idmodel.CloudDirectoryConfig, 0, len(inputs))
	for _, in := range inputs {
		cfg := idmodel.CloudDirectoryConfig{
			ID:                  in.ID,
			Provider:            in.Provider,
			Name:                in.Name,
			Enabled:             in.Enabled,
			AppID:               in.AppID,
			BaseURL:             in.BaseURL,
			RootDepartmentID:    in.RootDepartmentID,
			SyncIntervalMinutes: in.SyncIntervalMinutes,
		}
		if err := cfg.Validate(); err != nil {
			return CloudDirectoriesResponse{}, err
		}
		if seen[cfg.ID] {
			return CloudDirectoriesResponse{}, sharederr.ErrValidation.WithMessage(fmt.Sprintf("云目录源 ID %q 重复", cfg.ID))
		}
		seen[cfg.ID] = true
		if cfg.BaseURL != "" && s.source != nil {
			if err := s.source.ValidateBaseURL(cfg.BaseURL); err != nil {
				return CloudDirectoriesResponse{}, sharederr.ErrValidation.WithMessageWrap(fmt.Sprintf("云目录「%s」API 地址无效：%v", cfg.Name, err), err)
			}
		}

		prev, hadPrev := byID[cfg.ID]
		secret := strings.TrimSpace(in.AppSecret)
		if secret != "" {
			if s.cipher == nil || !s.cipher.Configured() {
				return CloudDirectoriesResponse{}, sharederr.ErrValidation.WithMessage("保存云目录 AppSecret 需要先配置主密钥文件（-encryption-key-file）")
			}
			enc, encErr := s.cipher.Encrypt(secret)
			if encErr != nil {
				return CloudDirectoriesResponse{}, encErr
			}
			cfg.EncryptedAppSecret = enc
		} else if hadPrev && prev.EncryptedAppSecret != "" {
			if prev.BaseURL != cfg.BaseURL || prev.AppID != cfg.AppID || prev.Provider != cfg.Provider {
				return CloudDirectoriesResponse{}, sharederr.ErrValidation.WithMessage(
					fmt.Sprintf("修改云目录「%s」的类型、AppID 或自定义 BaseURL 时请重新填写 AppSecret", cfg.Name),
				)
			}
			cfg.EncryptedAppSecret = prev.EncryptedAppSecret
		} else {
			return CloudDirectoriesResponse{}, sharederr.ErrValidation.WithMessage(fmt.Sprintf("请填写云目录「%s」的 AppSecret", cfg.Name))
		}
		next = append(next, cfg)
	}

	if err := s.uow.WithinPolicyTx(ctx, actorID, fmt.Sprintf("directory.cloud.configure count=%d", len(next)), func(txCtx context.Context) error {
		return s.cloudRepo.SaveCloudDirectories(txCtx, next)
	}); err != nil {
		return CloudDirectoriesResponse{}, err
	}
	return s.List(ctx)
}

// TestConnection performs a live read-only fetch probe against one Feishu/WeCom/DingTalk directory config.
func (s *CloudDirectoryService) TestConnection(ctx context.Context, in CloudDirectoryInput) (response.LDAPTestResponse, error) {
	cfg := idmodel.CloudDirectoryConfig{
		ID:                  in.ID,
		Provider:            in.Provider,
		Name:                in.Name,
		Enabled:             true,
		AppID:               in.AppID,
		BaseURL:             in.BaseURL,
		RootDepartmentID:    in.RootDepartmentID,
		SyncIntervalMinutes: in.SyncIntervalMinutes,
	}
	if err := cfg.Validate(); err != nil {
		return response.LDAPTestResponse{}, err
	}
	if cfg.BaseURL != "" && s.source != nil {
		if err := s.source.ValidateBaseURL(cfg.BaseURL); err != nil {
			return response.LDAPTestResponse{}, sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
		}
	}
	secret := strings.TrimSpace(in.AppSecret)
	if secret == "" {
		existing, err := s.cloudRepo.ListCloudDirectories(ctx)
		if err == nil {
			for _, item := range existing {
				if item.ID == cfg.ID && item.BaseURL == cfg.BaseURL && item.AppID == cfg.AppID && item.Provider == cfg.Provider && item.EncryptedAppSecret != "" {
					dec, decErr := s.decryptSecret(item.EncryptedAppSecret)
					if decErr != nil {
						return response.LDAPTestResponse{}, decErr
					}
					secret = dec
					break
				}
			}
		}
	}
	if secret == "" {
		return response.LDAPTestResponse{}, sharederr.ErrValidation.WithMessage("请填写 AppSecret 后再测试连接")
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	snap, err := s.source.Fetch(fetchCtx, cfg, secret)
	if err != nil {
		return response.LDAPTestResponse{}, iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
	}
	return response.LDAPTestResponse{
		Users:       len(snap.Users),
		Departments: len(snap.Departments),
		Groups:      len(snap.Groups),
	}, nil
}

// SyncOne fetches and reconciles one configured cloud directory source, revoking disabled users' sessions & devices.
func (s *CloudDirectoryService) SyncOne(ctx context.Context, sourceID, actorID, trigger string) (idmodel.DirectorySyncStatus, error) {
	items, err := s.cloudRepo.ListCloudDirectories(ctx)
	if err != nil {
		return idmodel.DirectorySyncStatus{}, err
	}
	var target idmodel.CloudDirectoryConfig
	found := false
	for _, item := range items {
		if item.ID == sourceID {
			target = item
			found = true
			break
		}
	}
	if !found {
		return idmodel.DirectorySyncStatus{}, sharederr.ErrNotFound.WithMessage("未找到指定的云目录同步源")
	}

	s.statusMu.Lock()
	st := s.statuses[sourceID]
	if st.Running {
		s.statusMu.Unlock()
		return st, iderr.ErrSyncInProgress
	}
	st.Running = true
	st.Trigger = trigger
	st.LastRunAt = s.clock.Now().UTC().Format(time.RFC3339)
	s.statuses[sourceID] = st
	s.statusMu.Unlock()

	var (
		usersCount     int
		disabledCount  int
		revokedDevices int
		syncErr        error
	)
	defer func() {
		s.statusMu.Lock()
		cur := s.statuses[sourceID]
		cur.Running = false
		cur.UsersCount = usersCount
		cur.DisabledCount = disabledCount
		cur.RevokedDevices = revokedDevices
		if syncErr != nil {
			cur.LastError = syncErr.Error()
		} else {
			cur.LastError = ""
			cur.LastSuccessAt = s.clock.Now().UTC().Format(time.RFC3339)
		}
		s.statuses[sourceID] = cur
		s.statusMu.Unlock()
		if syncErr != nil && s.alerts != nil {
			alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			s.alerts.NotifyDirectorySyncFailed(alertCtx, target.Provider+":"+trigger, syncErr)
			cancel()
		}
	}()

	secret, err := s.decryptSecret(target.EncryptedAppSecret)
	if err != nil {
		syncErr = err
		return s.statusOf(sourceID), syncErr
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	snap, err := s.source.Fetch(fetchCtx, target, secret)
	cancel()
	if err != nil {
		syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
		return s.statusOf(sourceID), syncErr
	}
	usersCount = len(snap.Users)

	if s.commitLock != nil {
		s.commitLock.Lock()
		defer s.commitLock.Unlock()
	}

	err = s.uow.WithinPolicyTx(ctx, actorID, "directory.sync "+snap.Source, func(txCtx context.Context) error {
		existing, err := s.dirRepo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		plan, err := s.planner.PlanSync(existing, snap)
		if err != nil {
			return err
		}
		return s.dirRepo.ApplySyncPlan(txCtx, plan)
	})
	if err != nil {
		syncErr = iderr.ErrDirectoryUpstream.WithMessageWrap(err.Error(), err)
		return s.statusOf(sourceID), syncErr
	}

	disabledUsers, revocableDevices, err := s.dirRepo.ListDisabledSourceDevices(ctx, snap.Source)
	if err != nil {
		syncErr = err
		return s.statusOf(sourceID), syncErr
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
			return s.statusOf(sourceID), syncErr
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
			return s.statusOf(sourceID), syncErr
		}
	}
	return s.statusOf(sourceID), nil
}

// RunScheduledSync periodically synchronizes enabled cloud directories with SyncIntervalMinutes >= 5.
func (s *CloudDirectoryService) RunScheduledSync(ctx context.Context) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			items, err := s.cloudRepo.ListCloudDirectories(ctx)
			if err != nil {
				continue
			}
			for _, item := range items {
				if !item.Enabled || item.SyncIntervalMinutes < 5 {
					continue
				}
				st := s.statusOf(item.ID)
				if st.Running {
					continue
				}
				if st.LastRunAt != "" {
					if lastRun, parseErr := time.Parse(time.RFC3339, st.LastRunAt); parseErr == nil {
						if s.clock.Now().UTC().Sub(lastRun) < time.Duration(item.SyncIntervalMinutes)*time.Minute {
							continue
						}
					}
				}
				syncCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
				_, _ = s.SyncOne(syncCtx, item.ID, "system", "scheduled")
				cancel()
			}
		}
	}
}

func (s *CloudDirectoryService) statusOf(id string) idmodel.DirectorySyncStatus {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	return s.statuses[id]
}

func (s *CloudDirectoryService) decryptSecret(enc string) (string, error) {
	if s.cipher == nil || !s.cipher.Configured() {
		return "", sharederr.ErrValidation.WithMessage("缺少主密钥文件（-encryption-key-file），无法解密云目录 AppSecret")
	}
	plain, err := s.cipher.Decrypt(enc)
	if err != nil {
		return "", sharederr.ErrValidation.WithMessageWrap("解密云目录 AppSecret 失败: "+err.Error(), err)
	}
	return plain, nil
}
