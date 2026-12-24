package service

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// BackupS3Params holds decrypted S3 upload parameters in memory only.
type BackupS3Params struct {
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	PathStyle       bool
}

// BackupEngine is the consumer-defined port encapsulating Argon2id+GCM sealing, S3 SigV4 upload, and gateway PKI fetch.
type BackupEngine interface {
	Seal(passphrase string, files map[string][]byte, dbDriver string, policyVersion uint64, createdAt time.Time) ([]byte, string, error)
	UploadS3(ctx context.Context, cfg BackupS3Params, objectName string, payload []byte, now time.Time) (string, error)
	FetchGatewayPKI(ctx context.Context) ([]byte, error)
}

// SaveBackupConfigCommand carries administrator updates to BackupConfig including optional plaintext secrets.
type SaveBackupConfigCommand struct {
	Enabled           bool
	Schedule          string
	LocalDir          string
	RetentionCount    int
	IncludeGatewayPKI bool
	Passphrase        string
	ClearPassphrase   bool
	S3Enabled         bool
	S3Endpoint        string
	S3Region          string
	S3Bucket          string
	S3Prefix          string
	S3AccessKeyID     string
	S3Secret          string
	ClearS3Secret     bool
	S3PathStyle       bool
}

// BackupService orchestrates encrypted local/S3 backups, retention pruning, and scheduled execution.
type BackupService struct {
	repo   obsrepo.BackupRepository
	uow    sharedport.PolicyUnitOfWork
	cipher sharedport.SecretCipher
	engine BackupEngine
	audit  AnomalyAuditRecorder
	alerts *AlertService
	ids    sharedport.IDGenerator
	clock  sharedport.Clock

	runMu sync.Mutex
}

// NewBackupService constructs a BackupService.
func NewBackupService(
	repo obsrepo.BackupRepository,
	uow sharedport.PolicyUnitOfWork,
	cipher sharedport.SecretCipher,
	engine BackupEngine,
	audit AnomalyAuditRecorder,
	alerts *AlertService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *BackupService {
	return &BackupService{
		repo:   repo,
		uow:    uow,
		cipher: cipher,
		engine: engine,
		audit:  audit,
		alerts: alerts,
		ids:    ids,
		clock:  clock,
	}
}

// ReadConfigView returns sanitized backup configuration without secrets.
func (s *BackupService) ReadConfigView(ctx context.Context) (obsmodel.BackupConfigView, error) {
	cfg, err := s.repo.ReadBackupConfig(ctx)
	if err != nil {
		return obsmodel.BackupConfigView{}, err
	}
	return obsmodel.BackupConfigView{
		Enabled:              cfg.Enabled,
		Schedule:             cfg.Schedule,
		LocalDir:             cfg.LocalDir,
		RetentionCount:       cfg.RetentionCount,
		IncludeGatewayPKI:    cfg.IncludeGatewayPKI,
		HasPassphrase:        cfg.EncryptedPassphrase != "",
		S3Enabled:            cfg.S3Enabled,
		S3Endpoint:           cfg.S3Endpoint,
		S3Region:             cfg.S3Region,
		S3Bucket:             cfg.S3Bucket,
		S3Prefix:             cfg.S3Prefix,
		S3AccessKeyID:        cfg.S3AccessKeyID,
		HasS3Secret:          cfg.S3EncryptedSecret != "",
		S3PathStyle:          cfg.S3PathStyle,
		EncryptionConfigured: s.cipher != nil && s.cipher.Configured(),
	}, nil
}

// SaveConfig validates, seals secrets via SecretCipher, and persists BackupConfig.
func (s *BackupService) SaveConfig(ctx context.Context, actorID string, cmd SaveBackupConfigCommand) (obsmodel.BackupConfigView, error) {
	existing, err := s.repo.ReadBackupConfig(ctx)
	if err != nil {
		return obsmodel.BackupConfigView{}, err
	}
	next := obsmodel.BackupConfig{
		Enabled:             cmd.Enabled,
		Schedule:            cmd.Schedule,
		LocalDir:            cmd.LocalDir,
		RetentionCount:      cmd.RetentionCount,
		IncludeGatewayPKI:   cmd.IncludeGatewayPKI,
		EncryptedPassphrase: existing.EncryptedPassphrase,
		S3Enabled:           cmd.S3Enabled,
		S3Endpoint:          cmd.S3Endpoint,
		S3Region:            cmd.S3Region,
		S3Bucket:            cmd.S3Bucket,
		S3Prefix:            cmd.S3Prefix,
		S3AccessKeyID:       cmd.S3AccessKeyID,
		S3EncryptedSecret:   existing.S3EncryptedSecret,
		S3PathStyle:         cmd.S3PathStyle,
	}
	if err := next.NormalizeAndValidate(); err != nil {
		return obsmodel.BackupConfigView{}, err
	}
	if cmd.ClearPassphrase {
		next.EncryptedPassphrase = ""
	} else if cmd.Passphrase != "" {
		if len(cmd.Passphrase) < 12 {
			return obsmodel.BackupConfigView{}, sharederr.ErrValidation.WithMessage("备份恢复口令长度至少需要 12 个字符")
		}
		if s.cipher == nil || !s.cipher.Configured() {
			return obsmodel.BackupConfigView{}, sharederr.ErrConflict.WithMessage("保存备份口令需要先配置静态加密主密钥（-encryption-key-file）")
		}
		enc, encErr := s.cipher.Encrypt(cmd.Passphrase)
		if encErr != nil {
			return obsmodel.BackupConfigView{}, encErr
		}
		next.EncryptedPassphrase = enc
	}
	if cmd.ClearS3Secret {
		next.S3EncryptedSecret = ""
	} else if cmd.S3Secret != "" {
		if s.cipher == nil || !s.cipher.Configured() {
			return obsmodel.BackupConfigView{}, sharederr.ErrConflict.WithMessage("保存 S3 密钥需要先配置静态加密主密钥（-encryption-key-file）")
		}
		enc, encErr := s.cipher.Encrypt(cmd.S3Secret)
		if encErr != nil {
			return obsmodel.BackupConfigView{}, encErr
		}
		next.S3EncryptedSecret = enc
	}
	if next.Enabled && next.Schedule != obsmodel.BackupScheduleOff && next.EncryptedPassphrase == "" {
		return obsmodel.BackupConfigView{}, sharederr.ErrValidation.WithMessage("开启定时自动备份必须先配置加密恢复口令")
	}
	if next.S3Enabled && (next.S3Endpoint == "" || next.S3Bucket == "" || next.S3AccessKeyID == "" || next.S3EncryptedSecret == "") {
		return obsmodel.BackupConfigView{}, sharederr.ErrValidation.WithMessage("开启 S3 归档需完整填写 Endpoint、Bucket、AccessKey 与 SecretKey")
	}

	action := fmt.Sprintf("backup.configure enabled=%t schedule=%s s3=%t retention=%d",
		next.Enabled, next.Schedule, next.S3Enabled, next.RetentionCount)
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveBackupConfig(txCtx, next)
	}); err != nil {
		return obsmodel.BackupConfigView{}, err
	}
	return s.ReadConfigView(ctx)
}

// List returns recent encrypted backup records.
func (s *BackupService) List(ctx context.Context) ([]obsmodel.BackupRecord, error) {
	return s.repo.ListBackups(ctx, 50)
}

// RunNow executes one end-to-end encrypted backup (local and/or S3) and records the outcome.
func (s *BackupService) RunNow(ctx context.Context, actorID, kind, overridePassphrase string) ([]obsmodel.BackupRecord, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	if s.engine == nil {
		return nil, sharederr.ErrUnavailable.WithMessage("备份引擎未初始化")
	}
	cfg, err := s.repo.ReadBackupConfig(ctx)
	if err != nil {
		return nil, err
	}
	passphrase := overridePassphrase
	if passphrase == "" {
		if cfg.EncryptedPassphrase == "" {
			return nil, sharederr.ErrValidation.WithMessage("请提供至少 12 位恢复口令或在备份配置中保存默认口令")
		}
		if s.cipher == nil || !s.cipher.Configured() {
			return nil, sharederr.ErrConflict.WithMessage("缺少静态加密主密钥，无法解密已保存的备份口令")
		}
		dec, decErr := s.cipher.Decrypt(cfg.EncryptedPassphrase)
		if decErr != nil {
			return nil, decErr
		}
		passphrase = dec
	}
	if len(passphrase) < 12 {
		return nil, sharederr.ErrValidation.WithMessage("备份恢复口令长度至少需要 12 个字符")
	}

	now := s.clock.Now().UTC()
	driver, policyVer, stateJSON, err := s.repo.ExportLogicalState(ctx)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{
		"state_snapshot.json": stateJSON,
	}
	if !s.repo.IsPostgres() {
		tmpDir, tmpErr := os.MkdirTemp("", "openvpn-backup-*")
		if tmpErr != nil {
			return nil, tmpErr
		}
		defer os.RemoveAll(tmpDir)
		tmpDB := filepath.Join(tmpDir, "database.sqlite")
		if vacErr := s.repo.SQLiteVacuumInto(ctx, tmpDB); vacErr != nil {
			return nil, fmt.Errorf("create SQLite snapshot: %w", vacErr)
		}
		dbBytes, readErr := os.ReadFile(tmpDB)
		if readErr != nil {
			return nil, readErr
		}
		files["database.sqlite"] = dbBytes
	}
	if cfg.IncludeGatewayPKI {
		if pkiBytes, pkiErr := s.engine.FetchGatewayPKI(ctx); pkiErr == nil && len(pkiBytes) > 0 {
			files["gateway_pki.json"] = pkiBytes
		}
	}

	sealed, shaHex, err := s.engine.Seal(passphrase, files, driver, policyVer, now)
	if err != nil {
		return nil, sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
	}
	fileName := fmt.Sprintf("openvpn-backup-%s-v%d.ovpnbackup", now.Format("20060102T150405Z"), policyVer)

	var results []obsmodel.BackupRecord
	localDir := cfg.LocalDir
	if localDir == "" && !cfg.S3Enabled {
		localDir = filepath.Join(os.TempDir(), "openvpn-backups")
	}
	if localDir != "" {
		rec := s.saveLocal(ctx, actorID, kind, localDir, fileName, sealed, shaHex, policyVer, cfg.RetentionCount, now)
		results = append(results, rec)
	}
	if cfg.S3Enabled {
		rec := s.saveS3(ctx, actorID, kind, cfg, fileName, sealed, shaHex, policyVer, now)
		results = append(results, rec)
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("backup.run kind=%s targets=%d version=%d", kind, len(results), policyVer))
	}
	return results, nil
}

func (s *BackupService) saveLocal(
	ctx context.Context,
	actorID, kind, dir, fileName string,
	sealed []byte,
	shaHex string,
	policyVer uint64,
	retention int,
	now time.Time,
) obsmodel.BackupRecord {
	idHex, _ := s.ids.NewHex(8)
	rec := obsmodel.BackupRecord{
		ID:            "bak-" + idHex[:8],
		Kind:          kind,
		Target:        obsmodel.BackupTargetLocal,
		Location:      filepath.Join(dir, fileName),
		SizeBytes:     int64(len(sealed)),
		SHA256:        shaHex,
		PolicyVersion: policyVer,
		Status:        obsmodel.BackupStatusCompleted,
		CreatedBy:     actorID,
		CreatedAt:     now,
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		rec.Status = obsmodel.BackupStatusFailed
		rec.Error = err.Error()
	} else if err := writeAtomically(rec.Location, sealed, 0600); err != nil {
		rec.Status = obsmodel.BackupStatusFailed
		rec.Error = err.Error()
	}
	_ = s.repo.InsertBackup(ctx, rec)
	if rec.Status == obsmodel.BackupStatusFailed && s.alerts != nil {
		s.alerts.NotifyBackupFailed(ctx, "local", rec.Error)
	}
	if rec.Status == obsmodel.BackupStatusCompleted && retention > 0 {
		s.pruneLocalBackups(ctx, retention)
	}
	return rec
}

func (s *BackupService) saveS3(
	ctx context.Context,
	actorID, kind string,
	cfg obsmodel.BackupConfig,
	fileName string,
	sealed []byte,
	shaHex string,
	policyVer uint64,
	now time.Time,
) obsmodel.BackupRecord {
	idHex, _ := s.ids.NewHex(8)
	rec := obsmodel.BackupRecord{
		ID:            "bak-" + idHex[:8],
		Kind:          kind,
		Target:        obsmodel.BackupTargetS3,
		Location:      fmt.Sprintf("s3://%s/%s", cfg.S3Bucket, fileName),
		SizeBytes:     int64(len(sealed)),
		SHA256:        shaHex,
		PolicyVersion: policyVer,
		Status:        obsmodel.BackupStatusCompleted,
		CreatedBy:     actorID,
		CreatedAt:     now,
	}
	secret := ""
	if cfg.S3EncryptedSecret != "" && s.cipher != nil && s.cipher.Configured() {
		dec, err := s.cipher.Decrypt(cfg.S3EncryptedSecret)
		if err != nil {
			rec.Status = obsmodel.BackupStatusFailed
			rec.Error = "decrypt S3 secret: " + err.Error()
		} else {
			secret = dec
		}
	} else {
		rec.Status = obsmodel.BackupStatusFailed
		rec.Error = "S3 secret not configured"
	}
	if rec.Status == obsmodel.BackupStatusCompleted {
		loc, err := s.engine.UploadS3(ctx, BackupS3Params{
			Endpoint:        cfg.S3Endpoint,
			Region:          cfg.S3Region,
			Bucket:          cfg.S3Bucket,
			Prefix:          cfg.S3Prefix,
			AccessKeyID:     cfg.S3AccessKeyID,
			SecretAccessKey: secret,
			PathStyle:       cfg.S3PathStyle,
		}, fileName, sealed, now)
		if err != nil {
			rec.Status = obsmodel.BackupStatusFailed
			rec.Error = err.Error()
		} else {
			rec.Location = loc
		}
	}
	_ = s.repo.InsertBackup(ctx, rec)
	if rec.Status == obsmodel.BackupStatusFailed && s.alerts != nil {
		s.alerts.NotifyBackupFailed(ctx, "s3", rec.Error)
	}
	return rec
}

func (s *BackupService) pruneLocalBackups(ctx context.Context, keep int) {
	all, err := s.repo.ListBackups(ctx, 200)
	if err != nil {
		return
	}
	seen := 0
	for _, r := range all {
		if r.Target != obsmodel.BackupTargetLocal || r.Status != obsmodel.BackupStatusCompleted {
			continue
		}
		seen++
		if seen > keep {
			_ = os.Remove(r.Location)
			_ = s.repo.DeleteBackup(ctx, r.ID)
		}
	}
}

// ReadLocalArchive loads a local .ovpnbackup file for authenticated super-admin download.
func (s *BackupService) ReadLocalArchive(ctx context.Context, id string) (filename string, data []byte, err error) {
	rec, ok, err := s.repo.GetBackup(ctx, strings.TrimSpace(id))
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return "", nil, sharederr.ErrNotFound.WithMessage("未找到指定的备份记录")
	}
	if rec.Target != obsmodel.BackupTargetLocal || rec.Status != obsmodel.BackupStatusCompleted {
		return "", nil, sharederr.ErrValidation.WithMessage("仅支持下载已完成且存储在本地的备份文件")
	}
	raw, err := os.ReadFile(rec.Location)
	if err != nil {
		return "", nil, sharederr.ErrNotFound.WithMessage("本地备份文件不存在或已被移除")
	}
	return filepath.Base(rec.Location), raw, nil
}

// Delete removes a backup record and (for local targets) unlinks its encrypted archive file.
func (s *BackupService) Delete(ctx context.Context, actorID, id string) error {
	rec, ok, err := s.repo.GetBackup(ctx, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if !ok {
		return sharederr.ErrNotFound.WithMessage("未找到指定的备份记录")
	}
	if rec.Target == obsmodel.BackupTargetLocal && rec.Location != "" {
		_ = os.Remove(rec.Location)
	}
	if err := s.repo.DeleteBackup(ctx, rec.ID); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, "backup.delete "+rec.ID)
	}
	return nil
}

// RunScheduledLoop checks hourly whether a scheduled daily/weekly encrypted backup is due.
func (s *BackupService) RunScheduledLoop(ctx context.Context) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reqCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			s.maybeRunScheduled(reqCtx)
			cancel()
		}
	}
}

func (s *BackupService) maybeRunScheduled(ctx context.Context) {
	cfg, err := s.repo.ReadBackupConfig(ctx)
	if err != nil || !cfg.Enabled || cfg.Schedule == obsmodel.BackupScheduleOff {
		return
	}
	interval := 24 * time.Hour
	if cfg.Schedule == obsmodel.BackupScheduleWeekly {
		interval = 7 * 24 * time.Hour
	}
	now := s.clock.Now().UTC()
	recs, err := s.repo.ListBackups(ctx, 20)
	if err == nil {
		for _, r := range recs {
			if r.Kind == obsmodel.BackupKindScheduled && r.Status == obsmodel.BackupStatusCompleted && now.Sub(r.CreatedAt) < interval {
				return
			}
		}
	}
	if _, err := s.RunNow(ctx, "system", obsmodel.BackupKindScheduled, ""); err != nil {
		log.Printf("scheduled encrypted backup failed: %v", err)
	}
}

func writeAtomically(dest string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(dest), ".ovpnbackup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), dest)
}
