package service

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// ReviewAlertEmitter dispatches periodic access recertification campaign notifications.
type ReviewAlertEmitter interface {
	NotifyReviewCampaign(ctx context.Context, event obsmodel.AlertEvent, campaignID, title, body string)
}

// ReviewService orchestrates periodic access recertification campaigns, decisions, overdue handling, and compliance export.
type ReviewService struct {
	reviews  accessrepo.ReviewRepository
	catalog  accessrepo.RequestCatalogRepository
	grants   *GrantService
	audit    AuditRecorder
	alerts   ReviewAlertEmitter
	ids      sharedport.IDGenerator
	clock    sharedport.Clock
	schedMu  sync.Mutex
	lastScan time.Time
}

// NewReviewService constructs a ReviewService.
func NewReviewService(
	reviews accessrepo.ReviewRepository,
	catalog accessrepo.RequestCatalogRepository,
	grants *GrantService,
	audit AuditRecorder,
	alerts ReviewAlertEmitter,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *ReviewService {
	return &ReviewService{
		reviews: reviews,
		catalog: catalog,
		grants:  grants,
		audit:   audit,
		alerts:  alerts,
		ids:     ids,
		clock:   clock,
	}
}

// CreateCampaign snapshots active grants matching cmd.ScopeKind into a new open review campaign.
func (s *ReviewService) CreateCampaign(ctx context.Context, actorID string, cmd command.CreateReviewCampaignCommand) (accessmodel.ReviewCampaignDetail, error) {
	name := strings.TrimSpace(cmd.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 {
		return accessmodel.ReviewCampaignDetail{}, accesserr.ErrInvalidReview.WithMessage("复核活动名称不能为空且不超过 80 字")
	}
	now := s.clock.Now().UTC()
	dueAt := cmd.DueAt.UTC()
	if dueAt.IsZero() || !dueAt.After(now) || dueAt.After(now.Add(180*24*time.Hour)) {
		return accessmodel.ReviewCampaignDetail{}, accesserr.ErrInvalidReview.WithMessage("截止时间须晚于当前时间且不超过 180 天")
	}
	scopeKind := cmd.ScopeKind
	if scopeKind == "" {
		scopeKind = accessmodel.ReviewScopeAllPermanent
	}
	scopeID := strings.TrimSpace(cmd.ScopeID)
	switch scopeKind {
	case accessmodel.ReviewScopeAllPermanent, accessmodel.ReviewScopeAll:
		scopeID = ""
	case accessmodel.ReviewScopeResource, accessmodel.ReviewScopeGroup, accessmodel.ReviewScopeDepartment:
		if scopeID == "" {
			return accessmodel.ReviewCampaignDetail{}, accesserr.ErrInvalidReview.WithMessage("按资源/资源组/部门创建复核时必须指定范围对象")
		}
	default:
		return accessmodel.ReviewCampaignDetail{}, accesserr.ErrInvalidReview.WithMessage("无效的复核范围类型")
	}

	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return accessmodel.ReviewCampaignDetail{}, err
	}

	campRawID, err := s.ids.NewHex(16)
	if err != nil {
		return accessmodel.ReviewCampaignDetail{}, err
	}
	campaignID := "rev-" + campRawID
	longTermCutoff := now.Add(30 * 24 * time.Hour)

	items := make([]accessmodel.ReviewItem, 0)
	for _, g := range cat.Grants {
		if g.IsExpired(now) {
			continue
		}
		targetRef := accessmodel.TargetRef{Kind: g.TargetKind.Effective(), ID: g.ResourceID}
		target, ok := cat.Targets[targetRef]
		if !ok {
			continue
		}
		if !matchesReviewScope(g, scopeKind, scopeID, longTermCutoff) {
			continue
		}
		itemRawID, err := s.ids.NewHex(16)
		if err != nil {
			return accessmodel.ReviewCampaignDetail{}, err
		}
		origExp := ""
		if g.ExpiresAt != nil {
			origExp = g.ExpiresAt.UTC().Format(fixedUTCLayout)
		}
		reviewerID := ""
		if len(target.OwnerIDs) > 0 {
			reviewerID = target.OwnerIDs[0]
		}
		items = append(items, accessmodel.ReviewItem{
			ID:                "rit-" + itemRawID,
			CampaignID:        campaignID,
			SubjectKind:       g.Kind,
			SubjectID:         g.SubjectID,
			SubjectName:       resolveSubjectName(cat, g.Kind, g.SubjectID),
			TargetKind:        targetRef.Kind,
			TargetID:          targetRef.ID,
			TargetName:        target.Name,
			OriginalExpiresAt: origExp,
			ReviewerID:        reviewerID,
			Decision:          accessmodel.ReviewDecisionPending,
		})
	}
	if len(items) == 0 {
		return accessmodel.ReviewCampaignDetail{}, accesserr.ErrInvalidReview.WithMessage("当前筛选范围内没有需要复核的有效授权")
	}

	campaign := accessmodel.ReviewCampaign{
		ID:                  campaignID,
		Name:                name,
		ScopeKind:           scopeKind,
		ScopeID:             scopeID,
		Status:              accessmodel.ReviewCampaignOpen,
		DueAt:               dueAt.Format(fixedUTCLayout),
		AutoRevokeOnOverdue: cmd.AutoRevokeOnOverdue,
		GatewayID:           "default",
		CreatedBy:           actorID,
		CreatedAt:           now.Format(fixedUTCLayout),
		TotalItems:          len(items),
		PendingItems:        len(items),
	}
	if err := s.reviews.CreateCampaignWithItems(ctx, campaign, items); err != nil {
		return accessmodel.ReviewCampaignDetail{}, err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("review.campaign.create %s name=%q items=%d", campaign.ID, campaign.Name, len(items)))
	}
	if s.alerts != nil {
		s.alerts.NotifyReviewCampaign(
			ctx,
			obsmodel.AlertReviewStarted,
			campaign.ID,
			"定期权限复核活动已启动："+campaign.Name,
			fmt.Sprintf("待复核授权条目共 %d 条，截止时间：%s", len(items), dueAt.Format(time.RFC3339)),
		)
	}
	return accessmodel.ReviewCampaignDetail{Campaign: campaign, Items: items}, nil
}

// ListCampaigns returns all review campaigns with live item counters.
func (s *ReviewService) ListCampaigns(ctx context.Context) ([]accessmodel.ReviewCampaign, error) {
	return s.reviews.ListCampaigns(ctx)
}

// CampaignDetail returns one campaign and all of its items.
func (s *ReviewService) CampaignDetail(ctx context.Context, id string) (accessmodel.ReviewCampaignDetail, error) {
	c, ok, err := s.reviews.GetCampaign(ctx, strings.TrimSpace(id))
	if err != nil {
		return accessmodel.ReviewCampaignDetail{}, err
	}
	if !ok {
		return accessmodel.ReviewCampaignDetail{}, accesserr.ErrReviewNotFound
	}
	items, err := s.reviews.ListItemsByCampaign(ctx, c.ID)
	if err != nil {
		return accessmodel.ReviewCampaignDetail{}, err
	}
	return accessmodel.ReviewCampaignDetail{Campaign: c, Items: items}, nil
}

// CancelCampaign cancels an open campaign without modifying already-applied items.
func (s *ReviewService) CancelCampaign(ctx context.Context, actorID, id string) error {
	ok, err := s.reviews.CancelCampaign(ctx, strings.TrimSpace(id), s.clock.Now().UTC())
	if err != nil {
		return err
	}
	if !ok {
		return accesserr.ErrReviewConflict.WithMessage("复核活动不存在或已结束")
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, "review.campaign.cancel "+strings.TrimSpace(id))
	}
	return nil
}

// ListMyPendingItems returns pending items in open campaigns for targets owned by userID.
func (s *ReviewService) ListMyPendingItems(ctx context.Context, userID string) ([]accessmodel.ReviewItem, error) {
	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return nil, err
	}
	owned := make([]accessmodel.TargetRef, 0)
	for ref, target := range cat.Targets {
		if slices.Contains(target.OwnerIDs, userID) {
			owned = append(owned, ref)
		}
	}
	items, err := s.reviews.ListPendingItemsByTargets(ctx, owned)
	if err != nil {
		return nil, err
	}
	// Filter out self-granted items so owners only see items they can legally review.
	filtered := make([]accessmodel.ReviewItem, 0, len(items))
	for _, it := range items {
		if it.SubjectKind == accessmodel.UserSubject && it.SubjectID == userID {
			continue
		}
		filtered = append(filtered, it)
	}
	return filtered, nil
}

// DecideItem applies one reviewer decision (keep/revoke/set_ttl) with self-review guard, owner/admin check,
// and immediate grant mutation. Returns policyChanged=true when gateway publish should follow.
func (s *ReviewService) DecideItem(
	ctx context.Context,
	actor valueobject.Actor,
	isResourcesAdmin bool,
	cmd command.DecideReviewItemCommand,
) (accessmodel.ReviewItem, bool, error) {
	itemID := strings.TrimSpace(cmd.ItemID)
	comment := strings.TrimSpace(cmd.Comment)
	if utf8.RuneCountInString(comment) > 500 {
		return accessmodel.ReviewItem{}, false, accesserr.ErrInvalidReview.WithMessage("复核备注不能超过 500 字")
	}
	switch cmd.Decision {
	case accessmodel.ReviewDecisionKeep, accessmodel.ReviewDecisionRevoke, accessmodel.ReviewDecisionSetTTL:
	default:
		return accessmodel.ReviewItem{}, false, accesserr.ErrInvalidReview.WithMessage("无效的复核决策（仅支持 keep、revoke 或 set_ttl）")
	}

	item, found, err := s.reviews.GetItem(ctx, itemID)
	if err != nil {
		return accessmodel.ReviewItem{}, false, err
	}
	if !found {
		return accessmodel.ReviewItem{}, false, accesserr.ErrReviewNotFound
	}
	if item.Decision != accessmodel.ReviewDecisionPending {
		return accessmodel.ReviewItem{}, false, accesserr.ErrReviewConflict
	}
	camp, campFound, err := s.reviews.GetCampaign(ctx, item.CampaignID)
	if err != nil {
		return accessmodel.ReviewItem{}, false, err
	}
	if !campFound || camp.Status != accessmodel.ReviewCampaignOpen {
		return accessmodel.ReviewItem{}, false, accesserr.ErrReviewConflict.WithMessage("复核活动已结束或已取消")
	}
	if item.SubjectKind == accessmodel.UserSubject && item.SubjectID == actor.ID {
		return accessmodel.ReviewItem{}, false, accesserr.ErrSelfReviewForbidden
	}

	cat, err := s.catalog.LoadRequestCatalog(ctx)
	if err != nil {
		return accessmodel.ReviewItem{}, false, err
	}
	target := cat.Targets[accessmodel.TargetRef{Kind: item.TargetKind.Effective(), ID: item.TargetID}]
	if !isResourcesAdmin && !slices.Contains(target.OwnerIDs, actor.ID) {
		return accessmodel.ReviewItem{}, false, accesserr.ErrApprovalForbidden.WithMessage("无权复核该资源的授权条目")
	}

	now := s.clock.Now().UTC()
	newExpStr := ""
	var newExp *time.Time
	if cmd.Decision == accessmodel.ReviewDecisionSetTTL {
		if cmd.NewExpiresAt == nil {
			return accessmodel.ReviewItem{}, false, accesserr.ErrInvalidGrantExpiry.WithMessage("收敛有效期必须指定到期时间")
		}
		exp := cmd.NewExpiresAt.UTC()
		if !exp.After(now) || exp.After(now.Add(maxGrantTTL)) {
			return accessmodel.ReviewItem{}, false, accesserr.ErrInvalidGrantExpiry.WithMessage("新有效期须晚于当前时间且不超过 365 天")
		}
		newExp = &exp
		newExpStr = exp.Format(fixedUTCLayout)
	}

	updated, err := s.reviews.DecideItemCAS(ctx, item.ID, cmd.Decision, newExpStr, comment, actor.Username, now)
	if err != nil {
		return accessmodel.ReviewItem{}, false, err
	}
	if !updated {
		return accessmodel.ReviewItem{}, false, accesserr.ErrReviewConflict
	}

	policyChanged := false
	switch cmd.Decision {
	case accessmodel.ReviewDecisionRevoke:
		if err := s.grants.Revoke(ctx, actor.ID, command.RevokeGrantCommand{
			Kind:       item.SubjectKind,
			SubjectID:  item.SubjectID,
			TargetKind: item.TargetKind.Effective(),
			ResourceID: item.TargetID,
		}); err != nil {
			return accessmodel.ReviewItem{}, false, err
		}
		policyChanged = true
	case accessmodel.ReviewDecisionSetTTL:
		if err := s.grants.Add(ctx, actor.ID, command.AddGrantCommand{
			Kind:       item.SubjectKind,
			SubjectID:  item.SubjectID,
			TargetKind: item.TargetKind.Effective(),
			ResourceID: item.TargetID,
			ExpiresAt:  newExp,
		}); err != nil {
			return accessmodel.ReviewItem{}, false, err
		}
		policyChanged = true
	}

	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actor.ID, fmt.Sprintf("review.decide %s decision=%s target=%q subject=%q", item.ID, cmd.Decision, item.TargetName, item.SubjectName))
	}
	_, _ = s.reviews.CompleteCampaignIfDone(ctx, item.CampaignID, now)
	out, _, _ := s.reviews.GetItem(ctx, item.ID)
	return out, policyChanged, nil
}

// ProcessSchedule emits due-soon/overdue reminders and auto-revokes overdue pending items when configured.
// Throttled to run at most once per minute during 5-second Reconcile ticks (pass force=true in tests).
func (s *ReviewService) ProcessSchedule(ctx context.Context, now time.Time, force bool) (int, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	if !force {
		s.schedMu.Lock()
		if !s.lastScan.IsZero() && now.Sub(s.lastScan) < time.Minute {
			s.schedMu.Unlock()
			return 0, nil
		}
		s.lastScan = now
		s.schedMu.Unlock()
	}

	campaigns, err := s.reviews.ListOpenCampaigns(ctx)
	if err != nil {
		return 0, err
	}
	autoRevokedTotal := 0
	for _, c := range campaigns {
		if c.PendingItems == 0 {
			_, _ = s.reviews.CompleteCampaignIfDone(ctx, c.ID, now)
			continue
		}
		dueAt, parseErr := time.Parse(time.RFC3339Nano, c.DueAt)
		if parseErr != nil {
			continue
		}
		if !now.Before(dueAt) {
			if c.AutoRevokeOnOverdue {
				items, listErr := s.reviews.ListItemsByCampaign(ctx, c.ID)
				if listErr != nil {
					continue
				}
				revokedInCamp := 0
				for _, it := range items {
					if it.Decision != accessmodel.ReviewDecisionPending {
						continue
					}
					ok, casErr := s.reviews.DecideItemCAS(ctx, it.ID, accessmodel.ReviewDecisionRevoke, "", "复核逾期自动撤权", "system", now)
					if casErr != nil || !ok {
						continue
					}
					if revErr := s.grants.Revoke(ctx, "system", command.RevokeGrantCommand{
						Kind:       it.SubjectKind,
						SubjectID:  it.SubjectID,
						TargetKind: it.TargetKind.Effective(),
						ResourceID: it.TargetID,
					}); revErr == nil {
						revokedInCamp++
					}
				}
				autoRevokedTotal += revokedInCamp
				_, _ = s.reviews.CompleteCampaignIfDone(ctx, c.ID, now)
				if revokedInCamp > 0 && s.audit != nil {
					_ = s.audit.RecordAudit(ctx, "system", fmt.Sprintf("review.overdue_revoke %s name=%q count=%d", c.ID, c.Name, revokedInCamp))
				}
			}
			if s.alerts != nil {
				s.alerts.NotifyReviewCampaign(
					ctx,
					obsmodel.AlertReviewOverdue,
					c.ID,
					"权限复核活动已逾期："+c.Name,
					fmt.Sprintf("逾期未审条目：%d 条（自动撤权：%v）", c.PendingItems, c.AutoRevokeOnOverdue),
				)
			}
		} else if dueAt.Sub(now) <= 72*time.Hour && s.alerts != nil {
			s.alerts.NotifyReviewCampaign(
				ctx,
				obsmodel.AlertReviewDueSoon,
				c.ID,
				"权限复核活动即将到期："+c.Name,
				fmt.Sprintf("仍有 %d 条待复核授权，截止时间：%s", c.PendingItems, dueAt.Format(time.RFC3339)),
			)
		}
	}
	return autoRevokedTotal, nil
}

// ExportCampaign renders a compliance report in CSV (formula-injection hardened) or JSON format.
func (s *ReviewService) ExportCampaign(ctx context.Context, campaignID, format string) ([]byte, string, error) {
	detail, err := s.CampaignDetail(ctx, campaignID)
	if err != nil {
		return nil, "", err
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		raw, err := json.MarshalIndent(detail, "", "  ")
		return raw, "application/json; charset=utf-8", err
	case "", "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{
			"CampaignID", "CampaignName", "ItemID", "SubjectKind", "SubjectName",
			"TargetKind", "TargetName", "OriginalExpiresAt", "Decision",
			"NewExpiresAt", "DecidedBy", "DecidedAt", "Comment",
		})
		for _, it := range detail.Items {
			_ = w.Write([]string{
				sanitizeCSVCell(detail.Campaign.ID),
				sanitizeCSVCell(detail.Campaign.Name),
				sanitizeCSVCell(it.ID),
				sanitizeCSVCell(string(it.SubjectKind)),
				sanitizeCSVCell(it.SubjectName),
				sanitizeCSVCell(string(it.TargetKind)),
				sanitizeCSVCell(it.TargetName),
				sanitizeCSVCell(it.OriginalExpiresAt),
				sanitizeCSVCell(string(it.Decision)),
				sanitizeCSVCell(it.NewExpiresAt),
				sanitizeCSVCell(it.DecidedBy),
				sanitizeCSVCell(it.DecidedAt),
				sanitizeCSVCell(it.Comment),
			})
		}
		w.Flush()
		return buf.Bytes(), "text/csv; charset=utf-8", w.Error()
	default:
		return nil, "", accesserr.ErrInvalidReview.WithMessage("仅支持 csv 或 json 导出格式")
	}
}

func matchesReviewScope(g accessmodel.Grant, scopeKind accessmodel.ReviewScopeKind, scopeID string, longTermCutoff time.Time) bool {
	switch scopeKind {
	case accessmodel.ReviewScopeAllPermanent:
		return g.ExpiresAt == nil || g.ExpiresAt.After(longTermCutoff)
	case accessmodel.ReviewScopeAll:
		return true
	case accessmodel.ReviewScopeResource:
		return g.TargetKind.Effective() == accessmodel.TargetResource && g.ResourceID == scopeID
	case accessmodel.ReviewScopeGroup:
		return g.TargetKind.Effective() == accessmodel.TargetGroup && g.ResourceID == scopeID
	case accessmodel.ReviewScopeDepartment:
		return g.Kind == accessmodel.DepartmentSubject && g.SubjectID == scopeID
	default:
		return false
	}
}

func resolveSubjectName(cat accessmodel.RequestCatalog, kind accessmodel.SubjectKind, id string) string {
	switch kind {
	case accessmodel.UserSubject:
		if u, ok := cat.Users[id]; ok {
			if u.DisplayName != "" && u.DisplayName != u.Username {
				return u.DisplayName + " (" + u.Username + ")"
			}
			return u.Username
		}
	case accessmodel.DepartmentSubject:
		if name := cat.DepartmentNames[id]; name != "" {
			return name
		}
	case accessmodel.GroupSubject:
		if name := cat.GroupNames[id]; name != "" {
			return name
		}
	}
	return id
}

func sanitizeCSVCell(v string) string {
	trimmed := strings.TrimLeft(v, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '\t', '\r', '\n':
			return "'" + v
		}
	}
	return v
}
