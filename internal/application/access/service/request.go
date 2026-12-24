package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

const fixedUTCLayout = "2006-01-02T15:04:05.000000000Z"

// AccessRequestAlertEmitter dispatches outbound JIT request notifications.
type AccessRequestAlertEmitter interface {
	NotifyAccessRequestCreated(ctx context.Context, reqID, requester, targetName string, durationMin int, reason string)
	NotifyAccessRequestDecided(ctx context.Context, reqID, requester, targetName, decision, reviewer, comment string)
}

// AccessRequestService orchestrates JIT self-service request submission, cancellation, owner/admin approval, and expiry.
type AccessRequestService struct {
	requests   accessrepo.AccessRequestRepository
	catalog    accessrepo.RequestCatalogRepository
	governance accessrepo.GovernanceRepository
	uow        sharedport.PolicyUnitOfWork
	audit      AuditRecorder
	alerts     AccessRequestAlertEmitter
	ids        sharedport.IDGenerator
	clock      sharedport.Clock
}

// NewAccessRequestService constructs an AccessRequestService.
func NewAccessRequestService(
	requests accessrepo.AccessRequestRepository,
	catalog accessrepo.RequestCatalogRepository,
	governance accessrepo.GovernanceRepository,
	uow sharedport.PolicyUnitOfWork,
	audit AuditRecorder,
	alerts AccessRequestAlertEmitter,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *AccessRequestService {
	return &AccessRequestService{
		requests:   requests,
		catalog:    catalog,
		governance: governance,
		uow:        uow,
		audit:      audit,
		alerts:     alerts,
		ids:        ids,
		clock:      clock,
	}
}

// ListRequestable returns strictly redacted resources and groups marked Requestable=true.
// It intentionally never exposes internal IPv4/CIDR addresses, ports, or site topology.
func (s *AccessRequestService) ListRequestable(ctx context.Context, userID string) ([]accessmodel.RequestableItem, error) {
	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now().UTC()
	directGrants := make(map[accessmodel.TargetRef]accessmodel.Grant)
	for _, g := range cat.Grants {
		if g.Kind == accessmodel.UserSubject && g.SubjectID == userID && !g.IsExpired(now) {
			directGrants[accessmodel.TargetRef{Kind: g.TargetKind.Effective(), ID: g.ResourceID}] = g
		}
	}

	items := make([]accessmodel.RequestableItem, 0)
	for ref, target := range cat.Targets {
		if !target.Requestable {
			continue
		}
		maxHours := target.MaxGrantTTLHours
		if maxHours <= 0 {
			maxHours = accessmodel.DefaultJITMaxGrantTTLHours
		}
		item := accessmodel.RequestableItem{
			TargetKind:       ref.Kind,
			TargetID:         ref.ID,
			Name:             target.Name,
			Description:      target.Description,
			Tags:             slices.Clone(target.Tags),
			MaxGrantTTLHours: maxHours,
			RequireStepUp:    target.RequireStepUp,
		}
		if g, ok := directGrants[ref]; ok {
			item.AlreadyAuthorized = true
			item.CurrentExpiresAt = g.ExpiresAt
		}
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b accessmodel.RequestableItem) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.TargetID, b.TargetID)
	})
	return items, nil
}

// ListMine returns paginated JIT requests submitted by userID.
func (s *AccessRequestService) ListMine(ctx context.Context, userID string, status accessmodel.AccessRequestStatus, page, pageSize int) (accessmodel.AccessRequestPage, error) {
	return s.requests.List(ctx, accessmodel.AccessRequestFilter{
		RequesterID: userID,
		Status:      status,
		Page:        page,
		PageSize:    pageSize,
	})
}

// HasOwnedTargets reports whether userID is designated as an Owner on at least one resource or group.
func (s *AccessRequestService) HasOwnedTargets(ctx context.Context, userID string) (bool, error) {
	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return false, err
	}
	for _, target := range cat.Targets {
		if slices.Contains(target.OwnerIDs, userID) {
			return true, nil
		}
	}
	return false, nil
}

// ListForOwner returns paginated JIT requests strictly scoped to targets owned by ownerUserID.
func (s *AccessRequestService) ListForOwner(ctx context.Context, ownerUserID string, status accessmodel.AccessRequestStatus, page, pageSize int) (accessmodel.AccessRequestPage, error) {
	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return accessmodel.AccessRequestPage{}, err
	}
	owned := make([]accessmodel.TargetRef, 0)
	for ref, target := range cat.Targets {
		if slices.Contains(target.OwnerIDs, ownerUserID) {
			owned = append(owned, ref)
		}
	}
	return s.requests.List(ctx, accessmodel.AccessRequestFilter{
		Status:   status,
		Targets:  owned,
		Page:     page,
		PageSize: pageSize,
	})
}

// ListAllForAdmin returns paginated JIT requests across all targets for ModuleResources administrators.
func (s *AccessRequestService) ListAllForAdmin(ctx context.Context, filter accessmodel.AccessRequestFilter) (accessmodel.AccessRequestPage, error) {
	filter.Targets = nil
	return s.requests.List(ctx, filter)
}

// Submit creates a new pending JIT request after validating target requestability, duration bounds, pending cap, and deduplication.
func (s *AccessRequestService) Submit(ctx context.Context, actor valueobject.Actor, cmd command.SubmitAccessRequestCommand) (accessmodel.AccessRequest, error) {
	if !cmd.TargetKind.Valid() {
		return accessmodel.AccessRequest{}, accesserr.ErrInvalidTargetKind
	}
	targetKind := cmd.TargetKind.Effective()
	targetID := strings.TrimSpace(cmd.TargetID)
	reason := strings.TrimSpace(cmd.Reason)
	if targetID == "" {
		return accessmodel.AccessRequest{}, accesserr.ErrInvalidAccessRequest.WithMessage("请选择申请的资源或资源组")
	}
	if reason == "" || utf8.RuneCountInString(reason) > 500 {
		return accessmodel.AccessRequest{}, accesserr.ErrInvalidAccessRequest.WithMessage("请填写 1–500 字的申请理由")
	}

	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return accessmodel.AccessRequest{}, err
	}
	target, ok := cat.Targets[accessmodel.TargetRef{Kind: targetKind, ID: targetID}]
	if !ok || !target.Requestable {
		return accessmodel.AccessRequest{}, accesserr.ErrInvalidAccessRequest.WithMessage("目标不存在或未开放自助申请")
	}
	maxHours := target.MaxGrantTTLHours
	if maxHours <= 0 {
		maxHours = accessmodel.DefaultJITMaxGrantTTLHours
	}
	if cmd.DurationMinutes < accessmodel.MinJITDurationMinutes || cmd.DurationMinutes > maxHours*60 {
		return accessmodel.AccessRequest{}, accesserr.ErrInvalidAccessRequest.WithMessage(
			fmt.Sprintf("申请时长须在 %d 分钟至 %d 小时之间", accessmodel.MinJITDurationMinutes, maxHours),
		)
	}

	pendingCount, err := s.requests.CountPendingByRequester(ctx, actor.ID)
	if err != nil {
		return accessmodel.AccessRequest{}, err
	}
	if pendingCount >= accessmodel.MaxPendingRequestsPerUser {
		return accessmodel.AccessRequest{}, accesserr.ErrInvalidAccessRequest.WithMessage(
			fmt.Sprintf("待审批申请已达上限（%d 条），请等待处理或撤销旧申请", accessmodel.MaxPendingRequestsPerUser),
		)
	}
	dup, err := s.requests.HasPendingForTarget(ctx, actor.ID, targetKind, targetID)
	if err != nil {
		return accessmodel.AccessRequest{}, err
	}
	if dup {
		return accessmodel.AccessRequest{}, accesserr.ErrAccessRequestConflict.WithMessage("您已对该目标提交了待审批申请，请勿重复提交")
	}

	rawID, err := s.ids.NewHex(16)
	if err != nil {
		return accessmodel.AccessRequest{}, err
	}
	now := s.clock.Now().UTC()
	nowStr := now.Format(fixedUTCLayout)
	req := accessmodel.AccessRequest{
		ID:                "req-" + rawID,
		RequesterID:       actor.ID,
		RequesterUsername: actor.Username,
		TargetKind:        targetKind,
		TargetID:          targetID,
		TargetName:        target.Name,
		DurationMinutes:   cmd.DurationMinutes,
		Reason:            reason,
		Status:            accessmodel.RequestPending,
		RequestExpiresAt:  now.Add(accessmodel.DefaultRequestExpiryWindow).Format(fixedUTCLayout),
		GatewayID:         "default",
		CreatedAt:         nowStr,
		UpdatedAt:         nowStr,
	}
	if err := s.requests.Create(ctx, req); err != nil {
		return accessmodel.AccessRequest{}, err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actor.ID, fmt.Sprintf("access_request.create %s target=%q requester=%q minutes=%d", req.ID, req.TargetName, actor.Username, req.DurationMinutes))
	}
	if s.alerts != nil {
		s.alerts.NotifyAccessRequestCreated(ctx, req.ID, actor.Username, req.TargetName, req.DurationMinutes, req.Reason)
	}
	return req, nil
}

// Cancel allows a requester to withdraw their own pending JIT request.
func (s *AccessRequestService) Cancel(ctx context.Context, requesterID, requestID string) error {
	now := s.clock.Now().UTC()
	ok, err := s.requests.CancelCAS(ctx, strings.TrimSpace(requestID), requesterID, now)
	if err != nil {
		return err
	}
	if !ok {
		return accesserr.ErrAccessRequestConflict.WithMessage("申请单不存在或已无法撤销")
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, requesterID, "access_request.cancel "+strings.TrimSpace(requestID))
	}
	return nil
}

// Decide approves or rejects a pending JIT request with strict self-approval guard, owner/admin authorization,
// SQL CAS concurrency control, and non-downgrading TTL grant issuance.
// Returns approved=true when a grant was issued and gateway policy publish should follow.
func (s *AccessRequestService) Decide(
	ctx context.Context,
	actor valueobject.Actor,
	isResourcesAdmin bool,
	cmd command.DecideAccessRequestCommand,
) (accessmodel.AccessRequest, bool, error) {
	reqID := strings.TrimSpace(cmd.RequestID)
	comment := strings.TrimSpace(cmd.Comment)
	if utf8.RuneCountInString(comment) > 500 {
		return accessmodel.AccessRequest{}, false, accesserr.ErrInvalidAccessRequest.WithMessage("审批意见不能超过 500 字")
	}
	req, found, err := s.requests.GetByID(ctx, reqID)
	if err != nil {
		return accessmodel.AccessRequest{}, false, err
	}
	if !found {
		return accessmodel.AccessRequest{}, false, accesserr.ErrAccessRequestNotFound
	}
	if req.Status != accessmodel.RequestPending {
		return accessmodel.AccessRequest{}, false, accesserr.ErrAccessRequestConflict
	}
	if req.RequesterID == actor.ID {
		return accessmodel.AccessRequest{}, false, accesserr.ErrSelfApprovalForbidden
	}

	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return accessmodel.AccessRequest{}, false, err
	}
	targetRef := accessmodel.TargetRef{Kind: req.TargetKind.Effective(), ID: req.TargetID}
	target, targetExists := cat.Targets[targetRef]
	isOwner := targetExists && slices.Contains(target.OwnerIDs, actor.ID)
	if !isResourcesAdmin && !isOwner {
		return accessmodel.AccessRequest{}, false, accesserr.ErrApprovalForbidden
	}

	now := s.clock.Now().UTC()
	if !cmd.Approve {
		updated, err := s.requests.DecideCAS(ctx, req.ID, accessmodel.RequestRejected, actor.ID, actor.Username, comment, "", now)
		if err != nil {
			return accessmodel.AccessRequest{}, false, err
		}
		if !updated {
			return accessmodel.AccessRequest{}, false, accesserr.ErrAccessRequestConflict
		}
		if s.audit != nil {
			_ = s.audit.RecordAudit(ctx, actor.ID, fmt.Sprintf("access_request.reject %s target=%q requester=%q", req.ID, req.TargetName, req.RequesterUsername))
		}
		if s.alerts != nil {
			s.alerts.NotifyAccessRequestDecided(ctx, req.ID, req.RequesterUsername, req.TargetName, "已拒绝", actor.Username, comment)
		}
		out, _, _ := s.requests.GetByID(ctx, req.ID)
		return out, false, nil
	}

	// Approve branch: validate target and requester are still active.
	if !targetExists {
		return accessmodel.AccessRequest{}, false, accesserr.ErrResourceNotFound.WithMessage("目标资源或资源组已被删除，无法批准")
	}
	requester, reqUserExists := cat.Users[req.RequesterID]
	if !reqUserExists || requester.Deleted || !requester.Enabled || requester.SourceDisabled {
		return accessmodel.AccessRequest{}, false, accesserr.ErrInvalidAccessRequest.WithMessage("申请人账号已停用或删除，无法批准")
	}
	durationMin := req.DurationMinutes
	if cmd.OverrideDurationMinutes != nil {
		override := *cmd.OverrideDurationMinutes
		if override < accessmodel.MinJITDurationMinutes || override > req.DurationMinutes {
			return accessmodel.AccessRequest{}, false, accesserr.ErrInvalidAccessRequest.WithMessage(
				fmt.Sprintf("审批时长须在 %d 分钟至原申请时长（%d 分钟）之间", accessmodel.MinJITDurationMinutes, req.DurationMinutes),
			)
		}
		durationMin = override
	}
	expiresAt := now.Add(time.Duration(durationMin) * time.Minute)
	expiresStr := expiresAt.Format(fixedUTCLayout)

	// CAS first so concurrent approvers cannot both pass.
	updated, err := s.requests.DecideCAS(ctx, req.ID, accessmodel.RequestApproved, actor.ID, actor.Username, comment, expiresStr, now)
	if err != nil {
		return accessmodel.AccessRequest{}, false, err
	}
	if !updated {
		return accessmodel.AccessRequest{}, false, accesserr.ErrAccessRequestConflict
	}

	action := fmt.Sprintf("access_request.approve %s target=%q requester=%q minutes=%d", req.ID, req.TargetName, req.RequesterUsername, durationMin)
	if err := wrapPolicyTxError(s.uow.WithinPolicyTx(ctx, actor.ID, action, func(txCtx context.Context) error {
		return s.governance.UpsertGrantKeepLonger(txCtx, accessmodel.Grant{
			Kind:       accessmodel.UserSubject,
			SubjectID:  req.RequesterID,
			TargetKind: req.TargetKind.Effective(),
			ResourceID: req.TargetID,
			ExpiresAt:  &expiresAt,
		}, now)
	})); err != nil {
		return accessmodel.AccessRequest{}, false, err
	}

	if s.alerts != nil {
		s.alerts.NotifyAccessRequestDecided(ctx, req.ID, req.RequesterUsername, req.TargetName, "已批准", actor.Username, comment)
	}
	out, _, _ := s.requests.GetByID(ctx, req.ID)
	return out, true, nil
}

// ExpirePending closes unattended pending requests past their RequestExpiresAt deadline.
func (s *AccessRequestService) ExpirePending(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	n, err := s.requests.ExpirePendingBefore(ctx, now)
	if err != nil {
		return 0, err
	}
	if n > 0 && s.audit != nil {
		_ = s.audit.RecordAudit(ctx, "system", fmt.Sprintf("access_request.expire count=%d", n))
	}
	return n, nil
}
