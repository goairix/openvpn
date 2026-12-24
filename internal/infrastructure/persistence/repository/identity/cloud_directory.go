package identity

import (
	"context"
	"errors"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// CloudDirectoryRepository persists Feishu/WeCom/DingTalk directory sources inside statedoc.State.
type CloudDirectoryRepository struct {
	committer *uow.PolicyCommitter
}

var _ idrepo.CloudDirectoryRepository = (*CloudDirectoryRepository)(nil)

// NewCloudDirectoryRepository constructs a CloudDirectoryRepository.
func NewCloudDirectoryRepository(committer *uow.PolicyCommitter) *CloudDirectoryRepository {
	return &CloudDirectoryRepository{committer: committer}
}

func (r *CloudDirectoryRepository) ListCloudDirectories(ctx context.Context) ([]idmodel.CloudDirectoryConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]idmodel.CloudDirectoryConfig, 0, len(state.CloudDirectories))
	for _, c := range state.CloudDirectories {
		out = append(out, idmodel.CloudDirectoryConfig{
			ID:                  c.ID,
			Provider:            c.Provider,
			Name:                c.Name,
			Enabled:             c.Enabled,
			AppID:               c.AppID,
			EncryptedAppSecret:  c.EncryptedAppSecret,
			BaseURL:             c.BaseURL,
			RootDepartmentID:    c.RootDepartmentID,
			SyncIntervalMinutes: c.SyncIntervalMinutes,
		})
	}
	return out, nil
}

func (r *CloudDirectoryRepository) SaveCloudDirectories(ctx context.Context, items []idmodel.CloudDirectoryConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("CloudDirectoryRepository.SaveCloudDirectories must be called inside WithinPolicyTx")
	}
	stored := make([]domain.CloudDirectoryConfig, 0, len(items))
	for _, c := range items {
		stored = append(stored, domain.CloudDirectoryConfig{
			ID:                  c.ID,
			Provider:            c.Provider,
			Name:                c.Name,
			Enabled:             c.Enabled,
			AppID:               c.AppID,
			EncryptedAppSecret:  c.EncryptedAppSecret,
			BaseURL:             c.BaseURL,
			RootDepartmentID:    c.RootDepartmentID,
			SyncIntervalMinutes: c.SyncIntervalMinutes,
		})
	}
	state.CloudDirectories = stored
	return nil
}
