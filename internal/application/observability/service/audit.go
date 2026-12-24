// Package service orchestrates observability use cases (audit, alerts, session history, metrics).
package service

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	"github.com/goairix/openvpn/internal/application/observability/dto/response"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	obsservice "github.com/goairix/openvpn/internal/domain/observability/service"
)

const (
	maxAuditExportRows = 50000
	auditScanBatch     = 1000
	maxAuditScanRows   = 50000
)

// AuditService coordinates audit log querying, formatting, and CSV/JSON export.
type AuditService struct {
	repo      obsrepo.AuditRepository
	formatter *obsservice.AuditFormatter
}

// NewAuditService constructs an AuditService.
func NewAuditService(repo obsrepo.AuditRepository, formatter *obsservice.AuditFormatter) *AuditService {
	if formatter == nil {
		formatter = obsservice.NewAuditFormatter()
	}
	return &AuditService{
		repo:      repo,
		formatter: formatter,
	}
}

// RecentFormatted returns up to limit recent audit events formatted in chronological order (oldest to newest),
// matching the /api/state Audit payload.
func (s *AuditService) RecentFormatted(ctx context.Context, limit int) ([]obsmodel.FormattedAuditEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	catalog, err := s.repo.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	var events []obsmodel.AuditEvent
	if s.repo.SupportsSQLQuery() {
		desc, _, err := s.repo.Query(ctx, obsmodel.AuditFilter{Limit: limit})
		if err != nil {
			return nil, err
		}
		slices.Reverse(desc)
		events = desc
	} else {
		all, err := s.repo.All(ctx)
		if err != nil {
			return nil, err
		}
		if len(all) > limit {
			all = all[len(all)-limit:]
		}
		events = all
	}
	return s.formatter.Format(events, catalog), nil
}

// Query returns a paginated slice of human-readable audit entries matching cmd.
func (s *AuditService) Query(ctx context.Context, cmd command.AuditQueryCommand) (response.AuditPageResponse, error) {
	if !cmd.From.IsZero() && !cmd.To.IsZero() && cmd.From.After(cmd.To) {
		return response.AuditPageResponse{}, obserr.ErrInvalidTimeRange.WithMessage("起始时间不能晚于结束时间")
	}
	page := cmd.Page
	if page < 1 {
		page = 1
	}
	pageSize := cmd.PageSize
	if pageSize < 1 {
		pageSize = 20
	} else if pageSize > 100 {
		pageSize = 100
	}
	filter := obsmodel.AuditFilter{
		Actor:        strings.TrimSpace(cmd.Actor),
		ActionPrefix: strings.TrimSpace(cmd.ActionPrefix),
		From:         cmd.From,
		To:           cmd.To,
	}
	items, total, err := s.queryEntries(ctx, filter, strings.ToLower(strings.TrimSpace(cmd.Query)), page, pageSize, 0)
	if err != nil {
		return response.AuditPageResponse{}, err
	}
	return response.AuditPageResponse{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// Export renders matching audit entries (up to 50,000 rows) as UTF-8 BOM CSV or JSON.
func (s *AuditService) Export(ctx context.Context, cmd command.AuditExportCommand) (response.AuditExportResponse, error) {
	format := strings.ToLower(strings.TrimSpace(cmd.Format))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		return response.AuditExportResponse{}, obserr.ErrInvalidExportFormat
	}
	if !cmd.From.IsZero() && !cmd.To.IsZero() && cmd.From.After(cmd.To) {
		return response.AuditExportResponse{}, obserr.ErrInvalidTimeRange.WithMessage("起始时间不能晚于结束时间")
	}
	filter := obsmodel.AuditFilter{
		Actor:        strings.TrimSpace(cmd.Actor),
		ActionPrefix: strings.TrimSpace(cmd.ActionPrefix),
		From:         cmd.From,
		To:           cmd.To,
	}
	items, _, err := s.queryEntries(
		ctx,
		filter,
		strings.ToLower(strings.TrimSpace(cmd.Query)),
		1,
		maxAuditExportRows,
		maxAuditExportRows,
	)
	if err != nil {
		return response.AuditExportResponse{}, err
	}
	timestamp := time.Now().UTC().Format("20060102-150405")
	if format == "json" {
		body, err := json.Marshal(items)
		if err != nil {
			return response.AuditExportResponse{}, err
		}
		body = append(body, '\n')
		return response.AuditExportResponse{
			Format:      "json",
			ContentType: "application/json; charset=utf-8",
			Filename:    "audit-" + timestamp + ".json",
			Body:        body,
		}, nil
	}
	body, err := s.formatter.ExportCSV(items)
	if err != nil {
		return response.AuditExportResponse{}, err
	}
	return response.AuditExportResponse{
		Format:      "csv",
		ContentType: "text/csv; charset=utf-8",
		Filename:    "audit-" + timestamp + ".csv",
		Body:        body,
	}, nil
}

func (s *AuditService) queryEntries(
	ctx context.Context,
	filter obsmodel.AuditFilter,
	query string,
	page int,
	pageSize int,
	exportLimit int,
) ([]obsmodel.FormattedAuditEvent, int, error) {
	catalog, err := s.repo.Catalog(ctx)
	if err != nil {
		return nil, 0, err
	}

	if query == "" && s.repo.SupportsSQLQuery() {
		sqlFilter := filter
		if exportLimit > 0 {
			sqlFilter.Limit = exportLimit
			sqlFilter.Offset = 0
		} else {
			sqlFilter.Limit = pageSize
			sqlFilter.Offset = (page - 1) * pageSize
		}
		descEvents, total, err := s.repo.Query(ctx, sqlFilter)
		if err != nil {
			return nil, 0, err
		}
		slices.Reverse(descEvents)
		items := s.formatter.Format(descEvents, catalog)
		slices.Reverse(items)
		return items, total, nil
	}

	if s.repo.SupportsSQLQuery() {
		filtered := make([]obsmodel.FormattedAuditEvent, 0, min(max(pageSize, exportLimit), 256))
		totalMatched := 0
		scanned := 0
		for offset := 0; scanned < maxAuditScanRows; offset += auditScanBatch {
			batchLimit := min(auditScanBatch, maxAuditScanRows-scanned)
			sqlFilter := filter
			sqlFilter.Limit = batchLimit
			sqlFilter.Offset = offset
			descBatch, _, qErr := s.repo.Query(ctx, sqlFilter)
			if qErr != nil {
				return nil, 0, qErr
			}
			if len(descBatch) == 0 {
				break
			}
			scanned += len(descBatch)
			slices.Reverse(descBatch)
			batchEntries := s.formatter.Format(descBatch, catalog)
			slices.Reverse(batchEntries)
			matched := s.formatter.FilterByQuery(batchEntries, query)
			for _, item := range matched {
				totalMatched++
				if exportLimit > 0 {
					if len(filtered) < exportLimit {
						filtered = append(filtered, item)
					}
				} else {
					start := (page - 1) * pageSize
					if totalMatched-1 >= start && len(filtered) < pageSize {
						filtered = append(filtered, item)
					}
				}
			}
			if exportLimit > 0 && len(filtered) >= exportLimit {
				break
			}
			if len(descBatch) < batchLimit {
				break
			}
		}
		return filtered, totalMatched, nil
	}

	events, err := s.repo.All(ctx)
	if err != nil {
		return nil, 0, err
	}
	entries := s.formatter.Format(events, catalog)
	slices.Reverse(entries)
	filtered := s.formatter.FilterByQuery(entries, query)
	total := len(filtered)
	if exportLimit > 0 {
		if len(filtered) > exportLimit {
			filtered = filtered[:exportLimit]
		}
		return filtered, total, nil
	}
	if total == 0 || page-1 > (total-1)/pageSize {
		return []obsmodel.FormattedAuditEvent{}, total, nil
	}
	start := (page - 1) * pageSize
	end := min(start+pageSize, total)
	return filtered[start:end], total, nil
}
