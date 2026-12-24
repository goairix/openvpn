package repository

import (
	"context"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// CloudDirectoryRepository persists Feishu / WeCom / DingTalk directory source configurations.
type CloudDirectoryRepository interface {
	ListCloudDirectories(ctx context.Context) ([]idmodel.CloudDirectoryConfig, error)
	SaveCloudDirectories(ctx context.Context, items []idmodel.CloudDirectoryConfig) error
}
