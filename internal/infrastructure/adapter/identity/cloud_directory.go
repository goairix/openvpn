package identity

import (
	"context"
	"time"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
)

// CloudDirectoryAdapter implements domain/identity/port.CloudDirectorySource over pkg/directory.FetchCloud
// with SSRF-guarded outbound HTTP transport.
type CloudDirectoryAdapter struct{}

var _ idport.CloudDirectorySource = (*CloudDirectoryAdapter)(nil)

// NewCloudDirectoryAdapter constructs a CloudDirectoryAdapter.
func NewCloudDirectoryAdapter() idport.CloudDirectorySource {
	return CloudDirectoryAdapter{}
}

func (CloudDirectoryAdapter) ValidateBaseURL(rawURL string) error {
	_, err := auth.ValidateOutboundURL(rawURL, false)
	return err
}

func (CloudDirectoryAdapter) Fetch(ctx context.Context, cfg idmodel.CloudDirectoryConfig, appSecret string) (idmodel.DirectorySnapshot, error) {
	httpClient := auth.SafeHTTPClient(auth.NetGuardOptions{
		Timeout:      20 * time.Second,
		AllowPrivate: true,
	})
	snap, err := directory.FetchCloud(ctx, directory.CloudConfig{
		ID:               cfg.ID,
		Provider:         directory.CloudProvider(cfg.Provider),
		AppID:            cfg.AppID,
		AppSecret:        appSecret,
		BaseURL:          cfg.BaseURL,
		RootDepartmentID: cfg.RootDepartmentID,
		HTTPClient:       httpClient,
	})
	if err != nil {
		return idmodel.DirectorySnapshot{}, err
	}
	users := make([]idmodel.DirectoryUser, len(snap.Users))
	for i, u := range snap.Users {
		users[i] = idmodel.DirectoryUser{
			ID:          u.ID,
			Username:    u.Username,
			DisplayName: u.DisplayName,
			Disabled:    u.Disabled,
			Departments: u.Departments,
			Groups:      u.Groups,
		}
	}
	return idmodel.DirectorySnapshot{
		Source:          snap.Source,
		Users:           users,
		Departments:     snap.Departments,
		DepartmentNames: snap.DepartmentNames,
		Groups:          snap.Groups,
	}, nil
}
