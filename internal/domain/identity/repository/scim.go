package repository

import (
	"context"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// SCIMRepository reads/writes SCIM configuration and applies atomic SCIM user/group mutations.
type SCIMRepository interface {
	ReadSCIMConfig(ctx context.Context) (idmodel.SCIMConfig, error)
	SaveSCIMConfig(ctx context.Context, cfg idmodel.SCIMConfig) error
	ReadDirectoryState(ctx context.Context) (idmodel.DirectoryState, error)
	ApplySCIMState(ctx context.Context, next idmodel.DirectoryState, disabledUserIDs []string) error
	ListActiveDeviceIDsForUsers(ctx context.Context, userIDs []string) ([]string, error)
}
