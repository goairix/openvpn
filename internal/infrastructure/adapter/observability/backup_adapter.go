package observability

import (
	"context"
	"encoding/json"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/backup"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// BackupEngineAdapter bridges pkg/backup and gateway /backup/pki to application ports.
type BackupEngineAdapter struct {
	gw *dataplane.Client
}

var _ obsapp.BackupEngine = (*BackupEngineAdapter)(nil)

// NewBackupEngineAdapter constructs a BackupEngineAdapter.
func NewBackupEngineAdapter(gw *dataplane.Client) *BackupEngineAdapter {
	return &BackupEngineAdapter{gw: gw}
}

func (a *BackupEngineAdapter) Seal(passphrase string, files map[string][]byte, dbDriver string, policyVersion uint64, createdAt time.Time) ([]byte, string, error) {
	return backup.SealArchive(passphrase, files, backup.Manifest{
		CreatedAt:     createdAt,
		DBDriver:      dbDriver,
		PolicyVersion: policyVersion,
	})
}

func (a *BackupEngineAdapter) UploadS3(ctx context.Context, cfg obsapp.BackupS3Params, objectName string, payload []byte, now time.Time) (string, error) {
	return (backup.S3Config{
		Endpoint:        cfg.Endpoint,
		Region:          cfg.Region,
		Bucket:          cfg.Bucket,
		Prefix:          cfg.Prefix,
		AccessKeyID:     cfg.AccessKeyID,
		SecretAccessKey: cfg.SecretAccessKey,
		PathStyle:       cfg.PathStyle,
	}).PutObject(ctx, objectName, payload, now)
}

func (a *BackupEngineAdapter) FetchGatewayPKI(ctx context.Context) ([]byte, error) {
	if a.gw == nil {
		return nil, nil
	}
	var resp struct {
		Files map[string][]byte
	}
	if err := a.gw.Do(ctx, "GET", "/backup/pki", nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Files) == 0 {
		return nil, nil
	}
	return json.Marshal(resp.Files)
}
