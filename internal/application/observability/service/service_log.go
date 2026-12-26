package service

import (
	"context"
	"strings"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// ServiceLogService orchestrates bounded, filtered, redacted service log queries for super administrators.
type ServiceLogService struct {
	reader obsport.ServiceLogReader
	clock  sharedport.Clock
}

// NewServiceLogService constructs a ServiceLogService.
func NewServiceLogService(reader obsport.ServiceLogReader, clock sharedport.Clock) *ServiceLogService {
	return &ServiceLogService{reader: reader, clock: clock}
}

// Read validates query parameters, loads raw service logs via the configured reader, and applies in-memory filters.
func (s *ServiceLogService) Read(ctx context.Context, raw obsmodel.ServiceLogQuery) (obsmodel.ServiceLogsResult, error) {
	query, meta, err := obsmodel.NormalizeServiceLogQuery(raw)
	if err != nil {
		return obsmodel.ServiceLogsResult{}, err
	}
	now := time.Now().UTC()
	if s.clock != nil {
		now = s.clock.Now().UTC()
	}

	if s.reader == nil {
		return obsmodel.ServiceLogsResult{
			Service:    meta.ID,
			Unit:       meta.Unit,
			Source:     "unavailable",
			Available:  false,
			Note:       "日志读取适配器未初始化",
			ObservedAt: now,
			Entries:    []obsmodel.ServiceLogEntry{},
			Services:   obsmodel.AllowedLogServices(),
		}, nil
	}

	res, err := s.reader.ReadServiceLogs(ctx, query)
	if err != nil {
		return obsmodel.ServiceLogsResult{
			Service:    meta.ID,
			Unit:       meta.Unit,
			Source:     "unavailable",
			Available:  false,
			Note:       "无法从网关读取服务日志：" + err.Error(),
			ObservedAt: now,
			Entries:    []obsmodel.ServiceLogEntry{},
			Services:   obsmodel.AllowedLogServices(),
		}, nil
	}
	if res.Service == "" {
		res.Service = meta.ID
	}
	if res.Unit == "" {
		res.Unit = meta.Unit
	}
	if res.ObservedAt.IsZero() {
		res.ObservedAt = now
	}
	if len(res.Services) == 0 {
		res.Services = obsmodel.AllowedLogServices()
	}

	res.TotalLines = len(res.Entries)
	filtered := filterServiceLogEntries(res.Entries, query.Level, query.Query)
	res.Entries = filtered
	return res, nil
}

// FormatPlainText renders filtered service log entries into a newline-delimited plain text export.
func (s *ServiceLogService) FormatPlainText(res obsmodel.ServiceLogsResult) string {
	var b strings.Builder
	for _, entry := range res.Entries {
		if entry.Raw != "" {
			b.WriteString(entry.Raw)
		} else if entry.Timestamp != "" {
			b.WriteString(entry.Timestamp)
			b.WriteByte(' ')
			b.WriteString(entry.Message)
		} else {
			b.WriteString(entry.Message)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func filterServiceLogEntries(entries []obsmodel.ServiceLogEntry, level, keyword string) []obsmodel.ServiceLogEntry {
	if len(entries) == 0 {
		return []obsmodel.ServiceLogEntry{}
	}
	kw := strings.ToLower(strings.TrimSpace(keyword))
	out := make([]obsmodel.ServiceLogEntry, 0, len(entries))
	for _, entry := range entries {
		switch level {
		case "error":
			if entry.Level != "error" {
				continue
			}
		case "warn":
			if entry.Level != "warn" && entry.Level != "error" {
				continue
			}
		}
		if kw != "" && !strings.Contains(strings.ToLower(entry.Raw), kw) && !strings.Contains(strings.ToLower(entry.Message), kw) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
