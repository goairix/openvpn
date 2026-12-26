package service

import (
	"context"
	"strings"
	"testing"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

type stubServiceLogReader struct {
	res obsmodel.ServiceLogsResult
	err error
}

func (s stubServiceLogReader) ReadServiceLogs(_ context.Context, _ obsmodel.ServiceLogQuery) (obsmodel.ServiceLogsResult, error) {
	return s.res, s.err
}

func TestServiceLogServiceFilteringAndPlainText(t *testing.T) {
	reader := stubServiceLogReader{
		res: obsmodel.ServiceLogsResult{
			Service:    "openvpn-admin",
			Unit:       "openvpn-admin.service",
			Source:     "journald",
			Available:  true,
			ObservedAt: time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC),
			Entries: []obsmodel.ServiceLogEntry{
				{Timestamp: "2026-12-26T16:00:01+0800", Level: "info", Message: "server started", Raw: "2026-12-26T16:00:01+0800 server started"},
				{Timestamp: "2026-12-26T16:00:02+0800", Level: "warn", Message: "ztna upstream timeout", Raw: "2026-12-26T16:00:02+0800 ztna upstream timeout"},
				{Timestamp: "2026-12-26T16:00:03+0800", Level: "error", Message: "ldap bind failed", Raw: "2026-12-26T16:00:03+0800 ldap bind failed"},
			},
		},
	}
	svc := NewServiceLogService(reader, nil)

	// Warn filter returns warn + error.
	resWarn, err := svc.Read(context.Background(), obsmodel.ServiceLogQuery{
		Service: "openvpn-admin",
		Level:   "warn",
	})
	if err != nil {
		t.Fatalf("Read(warn) failed: %v", err)
	}
	if resWarn.TotalLines != 3 || len(resWarn.Entries) != 2 {
		t.Fatalf("expected TotalLines=3 and 2 filtered entries, got total=%d len=%d", resWarn.TotalLines, len(resWarn.Entries))
	}

	// Keyword filter is case-insensitive.
	resKW, err := svc.Read(context.Background(), obsmodel.ServiceLogQuery{
		Service: "openvpn-admin",
		Level:   "all",
		Query:   "ZTNA",
	})
	if err != nil || len(resKW.Entries) != 1 || !strings.Contains(resKW.Entries[0].Message, "ztna") {
		t.Fatalf("unexpected keyword filter result: err=%v entries=%+v", err, resKW.Entries)
	}

	// Plain text formatting outputs newline-delimited raw lines.
	txt := svc.FormatPlainText(resKW)
	if txt != "2026-12-26T16:00:02+0800 ztna upstream timeout\n" {
		t.Fatalf("unexpected plain text export: %q", txt)
	}
}
