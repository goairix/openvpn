package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

const maxGrantTTL = 365 * 24 * time.Hour

// GrantService coordinates resource access grant creation, revocation, user direct grant replacement, and expiry.
type GrantService struct {
	resources accessrepo.ResourceRepository
	grants    accessrepo.GrantRepository
	uow       sharedport.PolicyUnitOfWork
	clock     sharedport.Clock
}

// NewGrantService constructs a GrantService.
func NewGrantService(
	resources accessrepo.ResourceRepository,
	grants accessrepo.GrantRepository,
	uow sharedport.PolicyUnitOfWork,
	clock sharedport.Clock,
) *GrantService {
	return &GrantService{
		resources: resources,
		grants:    grants,
		uow:       uow,
		clock:     clock,
	}
}

// Add upserts a grant after enforcing target existence and the 365-day TTL ceiling.
func (s *GrantService) Add(ctx context.Context, actorID string, cmd command.AddGrantCommand) error {
	if !cmd.TargetKind.Valid() {
		return accesserr.ErrInvalidTargetKind
	}
	targetKind := cmd.TargetKind.Effective()
	var cond *accessmodel.AccessCondition
	if cmd.Condition != nil {
		c := *cmd.Condition
		if err := c.NormalizeAndValidate(); err != nil {
			return err
		}
		if !c.IsEmpty() {
			cond = &c
		}
	}
	now := s.clock.Now().UTC()
	action := fmt.Sprintf("grant.add %s kind=%s subject=%q", cmd.ResourceID, cmd.Kind, cmd.SubjectID)
	if targetKind == accessmodel.TargetGroup {
		action += " target_kind=group"
	}
	var expiresAt *time.Time
	if cmd.ExpiresAt != nil {
		exp := cmd.ExpiresAt.UTC()
		if !exp.After(now) {
			return accesserr.ErrInvalidGrantExpiry.WithMessage("有效期必须晚于当前时间")
		}
		if exp.After(now.Add(maxGrantTTL)) {
			return accesserr.ErrInvalidGrantExpiry.WithMessage("限时授权有效期不能超过 365 天")
		}
		expiresAt = &exp
		action += " expires=" + exp.Format(time.RFC3339)
	}
	return wrapPolicyTxError(s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		if targetKind == accessmodel.TargetGroup {
			exists, err := s.resources.GroupExists(txCtx, cmd.ResourceID)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceGroupNotFound
			}
		} else {
			exists, err := s.resources.Exists(txCtx, cmd.ResourceID)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceNotFound
			}
		}
		known, err := s.grants.SubjectExists(txCtx, cmd.Kind, cmd.SubjectID)
		if err != nil {
			return err
		}
		if !known {
			return accesserr.ErrSubjectNotFound
		}
		return s.grants.Upsert(txCtx, accessmodel.Grant{
			Kind:       cmd.Kind,
			SubjectID:  cmd.SubjectID,
			TargetKind: targetKind,
			ResourceID: cmd.ResourceID,
			ExpiresAt:  expiresAt,
			Condition:  cond,
		})
	}))
}

// Revoke removes one matching grant atomically.
func (s *GrantService) Revoke(ctx context.Context, actorID string, cmd command.RevokeGrantCommand) error {
	if !cmd.TargetKind.Valid() {
		return accesserr.ErrInvalidTargetKind
	}
	targetKind := cmd.TargetKind.Effective()
	action := fmt.Sprintf("grant.remove %s kind=%s subject=%q", cmd.ResourceID, cmd.Kind, cmd.SubjectID)
	if targetKind == accessmodel.TargetGroup {
		action += " target_kind=group"
	}
	return wrapPolicyTxError(s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.grants.Remove(txCtx, accessmodel.Grant{
			Kind:       cmd.Kind,
			SubjectID:  cmd.SubjectID,
			TargetKind: targetKind,
			ResourceID: cmd.ResourceID,
		})
	}))
}

// SetUserResources atomically replaces a user's direct grants while keeping inherited grants and active TTLs.
func (s *GrantService) SetUserResources(ctx context.Context, actorID, userID string, resourceIDs []string) error {
	encoded, err := json.Marshal(resourceIDs)
	if err != nil {
		return err
	}
	now := s.clock.Now().UTC()
	return s.uow.WithinPolicyTx(ctx, actorID, "user.resources "+userID+" resources="+string(encoded), func(txCtx context.Context) error {
		known, err := s.grants.SubjectExists(txCtx, accessmodel.UserSubject, userID)
		if err != nil {
			return err
		}
		if !known {
			return accesserr.ErrAccountNotFound
		}
		for _, resID := range resourceIDs {
			exists, err := s.resources.Exists(txCtx, resID)
			if err != nil {
				return err
			}
			if !exists {
				return accesserr.ErrResourceNotFound
			}
		}
		return s.grants.ReplaceUserGrants(txCtx, userID, resourceIDs, now)
	})
}

var errNothingExpired = errors.New("nothing expired")

// Expire atomically removes all grants whose ExpiresAt <= now without bumping policy versions when none expired.
func (s *GrantService) Expire(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	count, err := s.grants.CountExpiredBefore(ctx, now)
	if err != nil || count == 0 {
		return 0, err
	}
	removed := 0
	err = s.uow.WithinPolicyTx(ctx, "system", fmt.Sprintf("grant.expire count=%d", count), func(txCtx context.Context) error {
		n, err := s.grants.ExpireBefore(txCtx, now)
		if err != nil {
			return err
		}
		if n == 0 {
			return errNothingExpired
		}
		removed = n
		return nil
	})
	if errors.Is(err, errNothingExpired) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return removed, nil
}
