package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// GovernanceService orchestrates resource group and access template lifecycle and batch template application.
type GovernanceService struct {
	resources  accessrepo.ResourceRepository
	grants     accessrepo.GrantRepository
	governance accessrepo.GovernanceRepository
	uow        sharedport.PolicyUnitOfWork
	ids        sharedport.IDGenerator
	clock      sharedport.Clock
}

// NewGovernanceService constructs a GovernanceService.
func NewGovernanceService(
	resources accessrepo.ResourceRepository,
	grants accessrepo.GrantRepository,
	governance accessrepo.GovernanceRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *GovernanceService {
	return &GovernanceService{
		resources:  resources,
		grants:     grants,
		governance: governance,
		uow:        uow,
		ids:        ids,
		clock:      clock,
	}
}

// ListGroups returns all resource groups sorted by name.
func (s *GovernanceService) ListGroups(ctx context.Context) ([]accessmodel.ResourceGroup, error) {
	return s.governance.ListResourceGroups(ctx)
}

// SaveGroup creates or updates a resource group after validating name uniqueness, resource references, and owners.
func (s *GovernanceService) SaveGroup(ctx context.Context, actorID string, cmd command.SaveResourceGroupCommand) (accessmodel.ResourceGroup, error) {
	group := accessmodel.ResourceGroup{
		ID:               strings.TrimSpace(cmd.ID),
		Name:             cmd.Name,
		Description:      cmd.Description,
		ResourceIDs:      cmd.ResourceIDs,
		Tags:             cmd.Tags,
		OwnerIDs:         cmd.OwnerIDs,
		Requestable:      cmd.Requestable,
		MaxGrantTTLHours: cmd.MaxGrantTTLHours,
		RequireStepUp:    cmd.RequireStepUp,
		GatewayGroupID:   cmd.GatewayGroupID,
	}
	if err := group.NormalizeAndValidate(); err != nil {
		return accessmodel.ResourceGroup{}, err
	}
	if group.ID == "" {
		if cmd.UpdateExisting {
			return accessmodel.ResourceGroup{}, accesserr.ErrResourceGroupNotFound
		}
		id, err := s.ids.NewHex(16)
		if err != nil {
			return accessmodel.ResourceGroup{}, err
		}
		group.ID = "grp-" + id
	}

	action := fmt.Sprintf("resource_group.save %s name=%q", group.ID, group.Name)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		existingList, err := s.governance.ListResourceGroups(txCtx)
		if err != nil {
			return err
		}
		foundSelf := false
		for _, item := range existingList {
			if item.ID == group.ID {
				foundSelf = true
				continue
			}
			if strings.EqualFold(strings.TrimSpace(item.Name), group.Name) {
				return accesserr.ErrDuplicateResourceGroup
			}
		}
		if cmd.UpdateExisting && !foundSelf {
			return accesserr.ErrResourceGroupNotFound
		}
		for _, resID := range group.ResourceIDs {
			exists, err := s.resources.Exists(txCtx, resID)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceNotFound.WithMessage(fmt.Sprintf("资源组引用的资源不存在：%s", resID))
			}
		}
		for _, ownerID := range group.OwnerIDs {
			known, err := s.grants.SubjectExists(txCtx, accessmodel.UserSubject, ownerID)
			if err != nil {
				return err
			}
			if !known {
				return accesserr.ErrInvalidResourceGroup.WithMessage(fmt.Sprintf("资源组负责人账号不存在：%s", ownerID))
			}
		}
		return s.governance.SaveResourceGroup(txCtx, group)
	})
	if err != nil {
		return accessmodel.ResourceGroup{}, wrapPolicyTxError(err)
	}
	return group, nil
}

// DeleteGroup removes a resource group and cascades removal of grants and template references pointing to it.
func (s *GovernanceService) DeleteGroup(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return accesserr.ErrResourceGroupNotFound
	}
	return wrapPolicyTxError(s.uow.WithinPolicyTx(ctx, actorID, "resource_group.delete "+id, func(txCtx context.Context) error {
		_, ok, err := s.governance.GetResourceGroup(txCtx, id)
		if err != nil {
			return err
		}
		if !ok {
			return accesserr.ErrResourceGroupNotFound
		}
		return s.governance.DeleteResourceGroup(txCtx, id)
	}))
}

// ListTemplates returns all access templates sorted by name.
func (s *GovernanceService) ListTemplates(ctx context.Context) ([]accessmodel.AccessTemplate, error) {
	return s.governance.ListAccessTemplates(ctx)
}

// SaveTemplate creates or updates an access template after verifying all referenced resources and groups exist.
func (s *GovernanceService) SaveTemplate(ctx context.Context, actorID string, cmd command.SaveAccessTemplateCommand) (accessmodel.AccessTemplate, error) {
	tmpl := accessmodel.AccessTemplate{
		ID:              strings.TrimSpace(cmd.ID),
		Name:            cmd.Name,
		Description:     cmd.Description,
		ResourceIDs:     cmd.ResourceIDs,
		GroupIDs:        cmd.GroupIDs,
		DefaultTTLHours: cmd.DefaultTTLHours,
		Condition:       cmd.Condition,
	}
	if err := tmpl.NormalizeAndValidate(); err != nil {
		return accessmodel.AccessTemplate{}, err
	}
	if tmpl.ID == "" {
		if cmd.UpdateExisting {
			return accessmodel.AccessTemplate{}, accesserr.ErrAccessTemplateNotFound
		}
		id, err := s.ids.NewHex(16)
		if err != nil {
			return accessmodel.AccessTemplate{}, err
		}
		tmpl.ID = "tpl-" + id
	}

	action := fmt.Sprintf("access_template.save %s name=%q", tmpl.ID, tmpl.Name)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		existingList, err := s.governance.ListAccessTemplates(txCtx)
		if err != nil {
			return err
		}
		foundSelf := false
		for _, item := range existingList {
			if item.ID == tmpl.ID {
				foundSelf = true
				continue
			}
			if strings.EqualFold(strings.TrimSpace(item.Name), tmpl.Name) {
				return accesserr.ErrDuplicateAccessTemplate
			}
		}
		if cmd.UpdateExisting && !foundSelf {
			return accesserr.ErrAccessTemplateNotFound
		}
		for _, resID := range tmpl.ResourceIDs {
			exists, err := s.resources.Exists(txCtx, resID)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceNotFound.WithMessage(fmt.Sprintf("模板引用的资源不存在：%s", resID))
			}
		}
		for _, groupID := range tmpl.GroupIDs {
			exists, err := s.resources.GroupExists(txCtx, groupID)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceGroupNotFound.WithMessage(fmt.Sprintf("模板引用的资源组不存在：%s", groupID))
			}
		}
		return s.governance.SaveAccessTemplate(txCtx, tmpl)
	})
	if err != nil {
		return accessmodel.AccessTemplate{}, wrapPolicyTxError(err)
	}
	return tmpl, nil
}

// DeleteTemplate deletes an access template without revoking grants already applied from it.
func (s *GovernanceService) DeleteTemplate(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return accesserr.ErrAccessTemplateNotFound
	}
	return wrapPolicyTxError(s.uow.WithinPolicyTx(ctx, actorID, "access_template.delete "+id, func(txCtx context.Context) error {
		_, ok, err := s.governance.GetAccessTemplate(txCtx, id)
		if err != nil {
			return err
		}
		if !ok {
			return accesserr.ErrAccessTemplateNotFound
		}
		return s.governance.DeleteAccessTemplate(txCtx, id)
	}))
}

// ApplyTemplate atomically grants all resources and resource groups defined in a template to one principal,
// preserving any active permanent or longer-lived grants already held by that principal.
func (s *GovernanceService) ApplyTemplate(ctx context.Context, actorID string, cmd command.ApplyAccessTemplateCommand) (int, error) {
	templateID := strings.TrimSpace(cmd.TemplateID)
	if templateID == "" {
		return 0, accesserr.ErrAccessTemplateNotFound
	}
	switch cmd.SubjectKind {
	case accessmodel.UserSubject, accessmodel.DepartmentSubject, accessmodel.GroupSubject:
	default:
		return 0, accesserr.ErrInvalidSubjectKind
	}
	now := s.clock.Now().UTC()
	applied := 0
	action := fmt.Sprintf("access_template.apply %s kind=%s subject=%q", templateID, cmd.SubjectKind, cmd.SubjectID)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		tmpl, ok, err := s.governance.GetAccessTemplate(txCtx, templateID)
		if err != nil {
			return err
		}
		if !ok {
			return accesserr.ErrAccessTemplateNotFound
		}
		known, err := s.grants.SubjectExists(txCtx, cmd.SubjectKind, cmd.SubjectID)
		if err != nil {
			return err
		}
		if !known {
			return accesserr.ErrSubjectNotFound
		}
		ttlHours := tmpl.DefaultTTLHours
		if cmd.OverrideTTLHours != nil {
			ttlHours = *cmd.OverrideTTLHours
		}
		if ttlHours < 0 || ttlHours > accessmodel.MaxTemplateTTLHours {
			return accesserr.ErrInvalidGrantExpiry.WithMessage(fmt.Sprintf("授权有效期须在 0–%d 小时之间", accessmodel.MaxTemplateTTLHours))
		}
		var expiresAt *time.Time
		if ttlHours > 0 {
			exp := now.Add(time.Duration(ttlHours) * time.Hour)
			expiresAt = &exp
		}
		for _, resID := range tmpl.ResourceIDs {
			exists, err := s.resources.Exists(txCtx, resID)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			if err := s.governance.UpsertGrantKeepLonger(txCtx, accessmodel.Grant{
				Kind:       cmd.SubjectKind,
				SubjectID:  cmd.SubjectID,
				TargetKind: accessmodel.TargetResource,
				ResourceID: resID,
				ExpiresAt:  expiresAt,
				TemplateID: tmpl.ID,
				Condition:  tmpl.Condition.Clone(),
			}, now); err != nil {
				return err
			}
			applied++
		}
		for _, groupID := range tmpl.GroupIDs {
			exists, err := s.resources.GroupExists(txCtx, groupID)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			if err := s.governance.UpsertGrantKeepLonger(txCtx, accessmodel.Grant{
				Kind:       cmd.SubjectKind,
				SubjectID:  cmd.SubjectID,
				TargetKind: accessmodel.TargetGroup,
				ResourceID: groupID,
				ExpiresAt:  expiresAt,
				TemplateID: tmpl.ID,
				Condition:  tmpl.Condition.Clone(),
			}, now); err != nil {
				return err
			}
			applied++
		}
		return nil
	})
	if err != nil {
		return 0, wrapPolicyTxError(err)
	}
	return applied, nil
}
