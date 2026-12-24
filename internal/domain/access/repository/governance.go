package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// GovernanceRepository manages resource groups, access templates, and non-downgrading grant application.
type GovernanceRepository interface {
	ListResourceGroups(ctx context.Context) ([]model.ResourceGroup, error)
	GetResourceGroup(ctx context.Context, id string) (model.ResourceGroup, bool, error)
	SaveResourceGroup(ctx context.Context, group model.ResourceGroup) error
	DeleteResourceGroup(ctx context.Context, id string) error

	ListAccessTemplates(ctx context.Context) ([]model.AccessTemplate, error)
	GetAccessTemplate(ctx context.Context, id string) (model.AccessTemplate, bool, error)
	SaveAccessTemplate(ctx context.Context, tmpl model.AccessTemplate) error
	DeleteAccessTemplate(ctx context.Context, id string) error

	// UpsertGrantKeepLonger inserts or updates a grant without shortening an existing active longer/permanent grant.
	UpsertGrantKeepLonger(ctx context.Context, grant model.Grant, now time.Time) error
}
