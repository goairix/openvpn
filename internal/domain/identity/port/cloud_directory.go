package port

import (
	"context"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// CloudDirectorySource fetches an enterprise IM directory snapshot (Feishu, WeCom, DingTalk).
type CloudDirectorySource interface {
	ValidateBaseURL(rawURL string) error
	Fetch(ctx context.Context, cfg idmodel.CloudDirectoryConfig, appSecret string) (idmodel.DirectorySnapshot, error)
}
