package observability

import (
	"context"
	"encoding/json"
	"errors"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// BackupRepository implements obsrepo.BackupRepository over SQL store and PolicyCommitter.
type BackupRepository struct {
	db        *store.Store
	committer *uow.PolicyCommitter
}

var _ obsrepo.BackupRepository = (*BackupRepository)(nil)

// NewBackupRepository constructs a BackupRepository.
func NewBackupRepository(db *store.Store, committer *uow.PolicyCommitter) *BackupRepository {
	return &BackupRepository{db: db, committer: committer}
}

func (r *BackupRepository) ListBackups(ctx context.Context, limit int) ([]obsmodel.BackupRecord, error) {
	return r.db.ListBackupRecords(ctx, limit)
}

func (r *BackupRepository) GetBackup(ctx context.Context, id string) (obsmodel.BackupRecord, bool, error) {
	return r.db.GetBackupRecord(ctx, id)
}

func (r *BackupRepository) InsertBackup(ctx context.Context, rec obsmodel.BackupRecord) error {
	return r.db.InsertBackupRecord(ctx, rec)
}

func (r *BackupRepository) DeleteBackup(ctx context.Context, id string) error {
	return r.db.DeleteBackupRecord(ctx, id)
}

func (r *BackupRepository) ReadBackupConfig(ctx context.Context) (obsmodel.BackupConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.Backup == nil {
		return obsmodel.BackupConfig{Schedule: obsmodel.BackupScheduleOff, RetentionCount: 7}, err
	}
	b := state.Backup
	cfg := obsmodel.BackupConfig{
		Enabled:             b.Enabled,
		Schedule:            b.Schedule,
		LocalDir:            b.LocalDir,
		RetentionCount:      b.RetentionCount,
		IncludeGatewayPKI:   b.IncludeGatewayPKI,
		EncryptedPassphrase: b.EncryptedPassphrase,
		S3Enabled:           b.S3Enabled,
		S3Endpoint:          b.S3Endpoint,
		S3Region:            b.S3Region,
		S3Bucket:            b.S3Bucket,
		S3Prefix:            b.S3Prefix,
		S3AccessKeyID:       b.S3AccessKeyID,
		S3EncryptedSecret:   b.S3EncryptedSecret,
		S3PathStyle:         b.S3PathStyle,
	}
	_ = cfg.NormalizeAndValidate()
	return cfg, nil
}

func (r *BackupRepository) SaveBackupConfig(ctx context.Context, cfg obsmodel.BackupConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("BackupRepository.SaveBackupConfig must be called inside WithinPolicyTx")
	}
	state.Backup = &domain.BackupConfig{
		Enabled:             cfg.Enabled,
		Schedule:            cfg.Schedule,
		LocalDir:            cfg.LocalDir,
		RetentionCount:      cfg.RetentionCount,
		IncludeGatewayPKI:   cfg.IncludeGatewayPKI,
		EncryptedPassphrase: cfg.EncryptedPassphrase,
		S3Enabled:           cfg.S3Enabled,
		S3Endpoint:          cfg.S3Endpoint,
		S3Region:            cfg.S3Region,
		S3Bucket:            cfg.S3Bucket,
		S3Prefix:            cfg.S3Prefix,
		S3AccessKeyID:       cfg.S3AccessKeyID,
		S3EncryptedSecret:   cfg.S3EncryptedSecret,
		S3PathStyle:         cfg.S3PathStyle,
	}
	return nil
}

func (r *BackupRepository) ExportLogicalState(ctx context.Context) (string, uint64, []byte, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return "", 0, nil, err
	}
	latest, _ := r.db.Latest(ctx)
	groups, _ := r.db.ListGatewayGroups(ctx)
	gateways, _ := r.db.ListGateways(ctx)
	bundle := map[string]any{
		"State":         state,
		"PolicyVersion": latest.Version,
		"GatewayGroups": groups,
		"Gateways":      gateways,
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return "", 0, nil, err
	}
	driver := "sqlite"
	if r.db.IsPostgres() {
		driver = "postgres"
	}
	return driver, latest.Version, raw, nil
}

func (r *BackupRepository) IsPostgres() bool {
	return r.db.IsPostgres()
}

func (r *BackupRepository) SQLiteVacuumInto(ctx context.Context, destPath string) error {
	return r.db.SQLiteVacuumInto(ctx, destPath)
}
