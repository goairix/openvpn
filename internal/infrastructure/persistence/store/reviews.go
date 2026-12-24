package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// CreateReviewCampaignWithItems atomically inserts a review campaign and all its snapshotted items.
func (s *Store) CreateReviewCampaignWithItems(ctx context.Context, c accessmodel.ReviewCampaign, items []accessmodel.ReviewItem) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	gw := c.GatewayID
	if gw == "" {
		gw = "default"
	}
	autoRevoke := 0
	if c.AutoRevokeOnOverdue {
		autoRevoke = 1
	}
	if _, err := tx.ExecContext(ctx, s.bind(`
		INSERT INTO review_campaigns (
			id, name, scope_kind, scope_id, status, due_at, auto_revoke_on_overdue,
			gateway_id, created_by, created_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`),
		c.ID, c.Name, string(c.ScopeKind), c.ScopeID, string(c.Status), c.DueAt, autoRevoke,
		gw, c.CreatedBy, c.CreatedAt, c.CompletedAt,
	); err != nil {
		return err
	}

	stmt, err := tx.PrepareContext(ctx, s.bind(`
		INSERT INTO review_items (
			id, campaign_id, subject_kind, subject_id, subject_name,
			target_kind, target_id, target_name, original_expires_at,
			reviewer_id, decision, new_expires_at, comment, decided_by, decided_at, applied_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '', '')
	`))
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, it := range items {
		if _, err := stmt.ExecContext(ctx,
			it.ID, c.ID, string(it.SubjectKind), it.SubjectID, it.SubjectName,
			string(it.TargetKind.Effective()), it.TargetID, it.TargetName, it.OriginalExpiresAt,
			it.ReviewerID, string(accessmodel.ReviewDecisionPending),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) enrichCampaignCounts(ctx context.Context, c *accessmodel.ReviewCampaign) error {
	rows, err := s.db.QueryContext(ctx, s.bind("SELECT decision, COUNT(*) FROM review_items WHERE campaign_id = ? GROUP BY decision"), c.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var decision string
		var cnt int
		if err := rows.Scan(&decision, &cnt); err != nil {
			return err
		}
		c.TotalItems += cnt
		switch accessmodel.ReviewDecision(decision) {
		case accessmodel.ReviewDecisionPending:
			c.PendingItems = cnt
		case accessmodel.ReviewDecisionKeep:
			c.KeptItems = cnt
		case accessmodel.ReviewDecisionRevoke:
			c.RevokedItems = cnt
		case accessmodel.ReviewDecisionSetTTL:
			c.SetTTLItems = cnt
		}
	}
	return rows.Err()
}

// ListReviewCampaigns returns all review campaigns ordered newest first with item progress counts.
func (s *Store) ListReviewCampaigns(ctx context.Context) ([]accessmodel.ReviewCampaign, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, scope_kind, scope_id, status, due_at, auto_revoke_on_overdue,
		       gateway_id, created_by, created_at, completed_at
		FROM review_campaigns ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []accessmodel.ReviewCampaign
	for rows.Next() {
		var c accessmodel.ReviewCampaign
		var scopeKind, status string
		var autoRevoke int
		if err := rows.Scan(
			&c.ID, &c.Name, &scopeKind, &c.ScopeID, &status, &c.DueAt, &autoRevoke,
			&c.GatewayID, &c.CreatedBy, &c.CreatedAt, &c.CompletedAt,
		); err != nil {
			return nil, err
		}
		c.ScopeKind = accessmodel.ReviewScopeKind(scopeKind)
		c.Status = accessmodel.ReviewCampaignStatus(status)
		c.AutoRevokeOnOverdue = autoRevoke != 0
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.enrichCampaignCounts(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []accessmodel.ReviewCampaign{}
	}
	return out, nil
}

// GetReviewCampaign loads one campaign with progress counts.
func (s *Store) GetReviewCampaign(ctx context.Context, id string) (accessmodel.ReviewCampaign, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, name, scope_kind, scope_id, status, due_at, auto_revoke_on_overdue,
		       gateway_id, created_by, created_at, completed_at
		FROM review_campaigns WHERE id = ?
	`), id)
	var c accessmodel.ReviewCampaign
	var scopeKind, status string
	var autoRevoke int
	err := row.Scan(
		&c.ID, &c.Name, &scopeKind, &c.ScopeID, &status, &c.DueAt, &autoRevoke,
		&c.GatewayID, &c.CreatedBy, &c.CreatedAt, &c.CompletedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return accessmodel.ReviewCampaign{}, false, nil
	}
	if err != nil {
		return accessmodel.ReviewCampaign{}, false, err
	}
	c.ScopeKind = accessmodel.ReviewScopeKind(scopeKind)
	c.Status = accessmodel.ReviewCampaignStatus(status)
	c.AutoRevokeOnOverdue = autoRevoke != 0
	if err := s.enrichCampaignCounts(ctx, &c); err != nil {
		return accessmodel.ReviewCampaign{}, false, err
	}
	return c, true, nil
}

func scanReviewItem(scanner interface{ Scan(...any) error }) (accessmodel.ReviewItem, error) {
	var it accessmodel.ReviewItem
	var subjKind, tgtKind, decision string
	err := scanner.Scan(
		&it.ID, &it.CampaignID, &subjKind, &it.SubjectID, &it.SubjectName,
		&tgtKind, &it.TargetID, &it.TargetName, &it.OriginalExpiresAt,
		&it.ReviewerID, &decision, &it.NewExpiresAt, &it.Comment,
		&it.DecidedBy, &it.DecidedAt, &it.AppliedAt,
	)
	if err != nil {
		return accessmodel.ReviewItem{}, err
	}
	it.SubjectKind = accessmodel.SubjectKind(subjKind)
	it.TargetKind = accessmodel.TargetKind(tgtKind)
	it.Decision = accessmodel.ReviewDecision(decision)
	return it, nil
}

// ListReviewItemsByCampaign lists all items inside one campaign.
func (s *Store) ListReviewItemsByCampaign(ctx context.Context, campaignID string) ([]accessmodel.ReviewItem, error) {
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, campaign_id, subject_kind, subject_id, subject_name,
		       target_kind, target_id, target_name, original_expires_at,
		       reviewer_id, decision, new_expires_at, comment, decided_by, decided_at, applied_at
		FROM review_items WHERE campaign_id = ? ORDER BY decision DESC, target_name, subject_name
	`), campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]accessmodel.ReviewItem, 0)
	for rows.Next() {
		it, err := scanReviewItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// GetReviewItem loads one review item by ID.
func (s *Store) GetReviewItem(ctx context.Context, itemID string) (accessmodel.ReviewItem, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, campaign_id, subject_kind, subject_id, subject_name,
		       target_kind, target_id, target_name, original_expires_at,
		       reviewer_id, decision, new_expires_at, comment, decided_by, decided_at, applied_at
		FROM review_items WHERE id = ?
	`), itemID)
	it, err := scanReviewItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return accessmodel.ReviewItem{}, false, nil
	}
	if err != nil {
		return accessmodel.ReviewItem{}, false, err
	}
	return it, true, nil
}

// ListPendingReviewItemsByTargets returns pending items in open campaigns matching any target in targets.
func (s *Store) ListPendingReviewItemsByTargets(ctx context.Context, targets []accessmodel.TargetRef) ([]accessmodel.ReviewItem, error) {
	if len(targets) == 0 {
		return []accessmodel.ReviewItem{}, nil
	}
	orParts := make([]string, 0, len(targets))
	args := make([]any, 0, len(targets)*2)
	for _, ref := range targets {
		orParts = append(orParts, "(i.target_kind = ? AND i.target_id = ?)")
		args = append(args, string(ref.Kind.Effective()), ref.ID)
	}
	query := `
		SELECT i.id, i.campaign_id, i.subject_kind, i.subject_id, i.subject_name,
		       i.target_kind, i.target_id, i.target_name, i.original_expires_at,
		       i.reviewer_id, i.decision, i.new_expires_at, i.comment, i.decided_by, i.decided_at, i.applied_at
		FROM review_items i
		INNER JOIN review_campaigns c ON c.id = i.campaign_id
		WHERE c.status = 'open' AND i.decision = 'pending' AND (` + strings.Join(orParts, " OR ") + `)
		ORDER BY c.due_at ASC, i.target_name ASC
	`
	rows, err := s.db.QueryContext(ctx, s.bind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]accessmodel.ReviewItem, 0)
	for rows.Next() {
		it, err := scanReviewItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// DecideReviewItemCAS atomically records a decision on a pending item.
func (s *Store) DecideReviewItemCAS(
	ctx context.Context,
	itemID string,
	decision accessmodel.ReviewDecision,
	newExpiresAt, comment, decidedBy string,
	now time.Time,
) (bool, error) {
	ts := formatSessionTime(now.UTC())
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE review_items
		SET decision = ?, new_expires_at = ?, comment = ?, decided_by = ?, decided_at = ?, applied_at = ?
		WHERE id = ? AND decision = 'pending'
	`), string(decision), newExpiresAt, comment, decidedBy, ts, ts, itemID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CompleteReviewCampaignIfDone marks an open campaign completed once 0 pending items remain.
func (s *Store) CompleteReviewCampaignIfDone(ctx context.Context, campaignID string, now time.Time) (bool, error) {
	var pending int
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM review_items WHERE campaign_id = ? AND decision = 'pending'"), campaignID).Scan(&pending); err != nil {
		return false, err
	}
	if pending > 0 {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE review_campaigns SET status = 'completed', completed_at = ?
		WHERE id = ? AND status = 'open'
	`), formatSessionTime(now.UTC()), campaignID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CancelReviewCampaign cancels an open campaign.
func (s *Store) CancelReviewCampaign(ctx context.Context, campaignID string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE review_campaigns SET status = 'cancelled', completed_at = ?
		WHERE id = ? AND status = 'open'
	`), formatSessionTime(now.UTC()), campaignID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ListOpenReviewCampaigns returns all currently open campaigns.
func (s *Store) ListOpenReviewCampaigns(ctx context.Context) ([]accessmodel.ReviewCampaign, error) {
	all, err := s.ListReviewCampaigns(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accessmodel.ReviewCampaign, 0)
	for _, c := range all {
		if c.Status == accessmodel.ReviewCampaignOpen {
			out = append(out, c)
		}
	}
	return out, nil
}
