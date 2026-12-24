package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/identity/model"
)

// DirectoryRepository persists LDAP configuration and reconciled directory organization state.
type DirectoryRepository interface {
	ReadLDAPConfigRaw(ctx context.Context) (model.LDAPConfig, error)
	SaveLDAPConfigRaw(ctx context.Context, rawJSON []byte) error
	ReadDirectoryState(ctx context.Context) (model.DirectoryState, error)
	ApplySyncPlan(ctx context.Context, plan model.SyncPlan) error
	ListDisabledSourceDevices(ctx context.Context, source string) (disabledUserIDs []string, revocableDeviceIDs []string, err error)
}
