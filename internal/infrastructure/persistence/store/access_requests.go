package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// CreateAccessRequest inserts a new pending JIT access request.
func (s *Store) CreateAccessRequest(ctx context.Context, req accessmodel.AccessRequest) error {
	gw := req.GatewayID
	if gw == "" {
		gw = "default"
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO access_requests (
			id, requester_id, requester_username, target_kind, target_id, target_name,
			duration_minutes, reason, status, reviewer_id, reviewer_username, review_comment,
			granted_expires_at, request_expires_at, gateway_id, created_at, updated_at, reviewed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`),
		req.ID, req.RequesterID, req.RequesterUsername, string(req.TargetKind.Effective()), req.TargetID, req.TargetName,
		req.DurationMinutes, req.Reason, string(req.Status), req.ReviewerID, req.ReviewerUsername, req.ReviewComment,
		req.GrantedExpiresAt, req.RequestExpiresAt, gw, req.CreatedAt, req.UpdatedAt, req.ReviewedAt,
	)
	return err
}

// GetAccessRequest loads one JIT access request by ID.
func (s *Store) GetAccessRequest(ctx context.Context, id string) (accessmodel.AccessRequest, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, requester_id, requester_username, target_kind, target_id, target_name,
		       duration_minutes, reason, status, reviewer_id, reviewer_username, review_comment,
		       granted_expires_at, request_expires_at, gateway_id, created_at, updated_at, reviewed_at
		FROM access_requests WHERE id = ?
	`), id)
	var req accessmodel.AccessRequest
	var targetKind, status string
	err := row.Scan(
		&req.ID, &req.RequesterID, &req.RequesterUsername, &targetKind, &req.TargetID, &req.TargetName,
		&req.DurationMinutes, &req.Reason, &status, &req.ReviewerID, &req.ReviewerUsername, &req.ReviewComment,
		&req.GrantedExpiresAt, &req.RequestExpiresAt, &req.GatewayID, &req.CreatedAt, &req.UpdatedAt, &req.ReviewedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return accessmodel.AccessRequest{}, false, nil
	}
	if err != nil {
		return accessmodel.AccessRequest{}, false, err
	}
	req.TargetKind = accessmodel.TargetKind(targetKind)
	req.Status = accessmodel.AccessRequestStatus(status)
	return req, true, nil
}

// ListAccessRequests queries paginated JIT access requests matching filter.
func (s *Store) ListAccessRequests(ctx context.Context, filter accessmodel.AccessRequestFilter) (accessmodel.AccessRequestPage, error) {
	page := filter.Page
	if page < 1 {
		page = 1
	}
	pageSize := filter.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	if filter.Targets != nil && len(filter.Targets) == 0 {
		return accessmodel.AccessRequestPage{Items: []accessmodel.AccessRequest{}, Page: page, PageSize: pageSize}, nil
	}

	var clauses []string
	var args []any
	if filter.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, string(filter.Status))
	}
	if filter.RequesterID != "" {
		clauses = append(clauses, "requester_id = ?")
		args = append(args, filter.RequesterID)
	}
	if filter.TargetKind != "" {
		clauses = append(clauses, "target_kind = ?")
		args = append(args, string(filter.TargetKind.Effective()))
	}
	if filter.TargetID != "" {
		clauses = append(clauses, "target_id = ?")
		args = append(args, filter.TargetID)
	}
	if len(filter.Targets) > 0 {
		orParts := make([]string, 0, len(filter.Targets))
		for _, ref := range filter.Targets {
			orParts = append(orParts, "(target_kind = ? AND target_id = ?)")
			args = append(args, string(ref.Kind.Effective()), ref.ID)
		}
		clauses = append(clauses, "("+strings.Join(orParts, " OR ")+")")
	}

	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM access_requests"+where), args...).Scan(&total); err != nil {
		return accessmodel.AccessRequestPage{}, err
	}
	if total == 0 {
		return accessmodel.AccessRequestPage{Items: []accessmodel.AccessRequest{}, Total: 0, Page: page, PageSize: pageSize}, nil
	}

	offset := (page - 1) * pageSize
	queryArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, requester_id, requester_username, target_kind, target_id, target_name,
		       duration_minutes, reason, status, reviewer_id, reviewer_username, review_comment,
		       granted_expires_at, request_expires_at, gateway_id, created_at, updated_at, reviewed_at
		FROM access_requests`+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?
	`), queryArgs...)
	if err != nil {
		return accessmodel.AccessRequestPage{}, err
	}
	defer rows.Close()

	items := make([]accessmodel.AccessRequest, 0, pageSize)
	for rows.Next() {
		var req accessmodel.AccessRequest
		var targetKind, status string
		if err := rows.Scan(
			&req.ID, &req.RequesterID, &req.RequesterUsername, &targetKind, &req.TargetID, &req.TargetName,
			&req.DurationMinutes, &req.Reason, &status, &req.ReviewerID, &req.ReviewerUsername, &req.ReviewComment,
			&req.GrantedExpiresAt, &req.RequestExpiresAt, &req.GatewayID, &req.CreatedAt, &req.UpdatedAt, &req.ReviewedAt,
		); err != nil {
			return accessmodel.AccessRequestPage{}, err
		}
		req.TargetKind = accessmodel.TargetKind(targetKind)
		req.Status = accessmodel.AccessRequestStatus(status)
		items = append(items, req)
	}
	if err := rows.Err(); err != nil {
		return accessmodel.AccessRequestPage{}, err
	}
	return accessmodel.AccessRequestPage{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// CountPendingAccessRequestsByRequester counts open pending requests submitted by requesterID.
func (s *Store) CountPendingAccessRequestsByRequester(ctx context.Context, requesterID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM access_requests WHERE requester_id = ? AND status = 'pending'"), requesterID).Scan(&count)
	return count, err
}

// HasPendingAccessRequestForTarget reports whether requesterID already has a pending request for (kind, targetID).
func (s *Store) HasPendingAccessRequestForTarget(ctx context.Context, requesterID string, kind accessmodel.TargetKind, targetID string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM access_requests WHERE requester_id = ? AND target_kind = ? AND target_id = ? AND status = 'pending'"), requesterID, string(kind.Effective()), targetID).Scan(&count)
	return count > 0, err
}

// CancelAccessRequestCAS atomically transitions a requester's own pending request to cancelled.
func (s *Store) CancelAccessRequestCAS(ctx context.Context, id, requesterID string, updatedAt time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE access_requests SET status = 'cancelled', updated_at = ?
		WHERE id = ? AND requester_id = ? AND status = 'pending'
	`), formatSessionTime(updatedAt.UTC()), id, requesterID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DecideAccessRequestCAS atomically transitions a pending request to approved or rejected.
func (s *Store) DecideAccessRequestCAS(
	ctx context.Context,
	id string,
	status accessmodel.AccessRequestStatus,
	reviewerID, reviewerUsername, comment, grantedExpiresAt string,
	now time.Time,
) (bool, error) {
	ts := formatSessionTime(now.UTC())
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE access_requests
		SET status = ?, reviewer_id = ?, reviewer_username = ?, review_comment = ?,
		    granted_expires_at = ?, updated_at = ?, reviewed_at = ?
		WHERE id = ? AND status = 'pending'
	`), string(status), reviewerID, reviewerUsername, comment, grantedExpiresAt, ts, ts, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ExpirePendingAccessRequests marks pending requests whose request_expires_at <= now as expired.
func (s *Store) ExpirePendingAccessRequests(ctx context.Context, now time.Time) (int, error) {
	ts := formatSessionTime(now.UTC())
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE access_requests SET status = 'expired', updated_at = ?
		WHERE status = 'pending' AND request_expires_at <= ?
	`), ts, ts)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}
