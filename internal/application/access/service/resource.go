// Package service orchestrates resource, grant, and policy simulation use cases.
package service

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func wrapPolicyTxError(err error) error {
	if err == nil {
		return nil
	}
	var de *sharederr.DomainError
	if stderrors.As(err, &de) {
		return err
	}
	return sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
}

// ResourceService coordinates resource creation, updates, and cascading deletion.
type ResourceService struct {
	resources accessrepo.ResourceRepository
	grants    accessrepo.GrantRepository
	uow       sharedport.PolicyUnitOfWork
	ids       sharedport.IDGenerator
}

// NewResourceService constructs a ResourceService.
func NewResourceService(
	resources accessrepo.ResourceRepository,
	grants accessrepo.GrantRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
) *ResourceService {
	return &ResourceService{
		resources: resources,
		grants:    grants,
		uow:       uow,
		ids:       ids,
	}
}

// Save validates addresses, L4 port rules, and optional site ownership, then persists the resource atomically.
func (s *ResourceService) Save(ctx context.Context, actorID string, cmd command.SaveResourceCommand) (string, error) {
	name := strings.TrimSpace(cmd.Name)
	rawAddresses := cmd.Addresses
	if len(rawAddresses) == 0 && cmd.Address != "" {
		rawAddresses = []string{cmd.Address}
	}
	domains, domErr := accessmodel.NormalizeDomains(cmd.Domains)
	if domErr != nil {
		return "", domErr
	}
	var addresses valueobject.ResourceAddresses
	if len(rawAddresses) > 0 {
		var addrErr error
		addresses, addrErr = accesssvc.NormalizeResources(rawAddresses)
		if addrErr != nil {
			return "", accesserr.ErrInvalidResource
		}
	}
	if name == "" || len(name) > 120 {
		return "", accesserr.ErrInvalidResource
	}
	if len(addresses) == 0 && len(domains) == 0 && cmd.SiteID == "" {
		return "", accesserr.ErrInvalidResource.WithMessage("请至少填写一个 IPv4 地址/CIDR 或内网域名")
	}
	ports, err := accesssvc.ParsePortRules(cmd.Ports)
	if err != nil {
		return "", accesserr.ErrInvalidPortRule
	}

	var meta accessmodel.ResourceMeta
	if cmd.Meta != nil {
		meta = *cmd.Meta
		if err := meta.NormalizeAndValidate(); err != nil {
			return "", err
		}
	}

	id := strings.TrimSpace(cmd.ID)
	if id == "" {
		id, err = s.ids.NewHex(16)
		if err != nil {
			return "", err
		}
	}

	err = s.uow.WithinPolicyTx(ctx, actorID, fmt.Sprintf("resource.save %s name=%q", id, name), func(txCtx context.Context) error {
		for _, ownerID := range meta.OwnerIDs {
			known, err := s.grants.SubjectExists(txCtx, accessmodel.UserSubject, ownerID)
			if err != nil {
				return err
			}
			if !known {
				return accesserr.ErrInvalidResourceMeta.WithMessage(fmt.Sprintf("资源负责人账号不存在：%s", ownerID))
			}
		}
		resolvedAddresses := addresses
		if cmd.SiteID != "" {
			node, ok, err := s.resources.FindSite(txCtx, cmd.SiteID)
			if err != nil {
				return err
			}
			if !ok || node.Deleted {
				return accesserr.ErrSiteNotFound
			}
			if node.AccessMode == accessmodel.SiteAccessTunnel {
				target := netip.PrefixFrom(node.TunnelAddress, 32)
				if len(resolvedAddresses) > 0 && (len(resolvedAddresses) != 1 || resolvedAddresses[0] != target) {
					return accesserr.ErrTunnelResourceMismatch
				}
				resolvedAddresses = valueobject.ResourceAddresses{target}
			}
		}
		if len(resolvedAddresses) == 0 && len(domains) == 0 {
			return accesserr.ErrInvalidResource.WithMessage("请填写内网资源地址或域名")
		}
		if cmd.UpdateExisting {
			exists, err := s.resources.Exists(txCtx, id)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceNotFound
			}
		}
		return s.resources.Save(txCtx, accessmodel.Resource{
			ID:        id,
			Name:      name,
			Addresses: resolvedAddresses,
			Domains:   domains,
			SiteID:    cmd.SiteID,
			Ports:     ports,
			Meta:      meta,
		})
	})
	if err != nil {
		return "", wrapPolicyTxError(err)
	}
	return id, nil
}

// Remove deletes a resource and cascades deletion of all grants referencing it in one policy transaction.
func (s *ResourceService) Remove(ctx context.Context, actorID, id string) error {
	return wrapPolicyTxError(s.uow.WithinPolicyTx(ctx, actorID, "resource.remove "+id, func(txCtx context.Context) error {
		if err := s.resources.Delete(txCtx, id); err != nil {
			return err
		}
		return s.grants.RemoveByResource(txCtx, id)
	}))
}
