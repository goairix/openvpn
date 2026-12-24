// Package repository defines persistence contracts for resources and access grants.
package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// ResourceRepository manages authorizable IPv4/CIDR resources and reads site ownership views.
type ResourceRepository interface {
	Exists(ctx context.Context, id string) (bool, error)
	GroupExists(ctx context.Context, id string) (bool, error)
	FindSite(ctx context.Context, siteID string) (model.SiteView, bool, error)
	Save(ctx context.Context, resource model.Resource) error
	Delete(ctx context.Context, id string) error
}
