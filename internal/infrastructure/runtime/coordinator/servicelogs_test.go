package coordinator

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

func TestLogBufferRingEviction(t *testing.T) {
	buf := NewLogBuffer(3)
	_, _ = buf.Write([]byte("line-1\nline-2\nline-3\nline-4\n"))
	got := buf.Tail(10)
	if len(got) != 3 || got[0] != "line-2" || got[2] != "line-4" {
		t.Fatalf("unexpected ring buffer tail: %+v", got)
	}
	got2 := buf.Tail(2)
	if len(got2) != 2 || got2[0] != "line-3" || got2[1] != "line-4" {
		t.Fatalf("unexpected tail(2): %+v", got2)
	}
}

func TestParseAndRedactLogLines(t *testing.T) {
	lines := []string{
		"2026-12-26T16:15:01+0800 wg openvpn-admin[123]: auth failed: Authorization: Bearer secret-jwt-token",
		"2026/12/26 16:15:02 warn: retry with token gax_me_abc123456789 and ?ticket=supersecret123",
		"2026/12/26 16:15:03 PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"2026/12/26 16:15:04 -----BEGIN PRIVATE KEY-----",
		"2026/12/26 16:15:05 policy version 31 applied cleanly",
	}
	entries := ParseAndRedactLogLines(lines)
	if len(entries) != 5 {
		t.Fatalf("expected 5 entries, got %d", len(entries))
	}
	if entries[0].Level != "error" || strings.Contains(entries[0].Raw, "secret-jwt-token") {
		t.Fatalf("entry 0 expected error & redacted bearer: %+v", entries[0])
	}
	if entries[1].Level != "warn" || strings.Contains(entries[1].Raw, "abc123456789") || strings.Contains(entries[1].Raw, "supersecret123") {
		t.Fatalf("entry 1 expected warn & redacted tokens: %+v", entries[1])
	}
	if strings.Contains(entries[2].Raw, "AAAAAAA") {
		t.Fatalf("entry 2 expected redacted PrivateKey: %+v", entries[2])
	}
	if strings.Contains(entries[3].Raw, "BEGIN PRIVATE KEY") {
		t.Fatalf("entry 3 expected redacted PEM header: %+v", entries[3])
	}
	if entries[4].Level != "info" || entries[4].Timestamp != "2026/12/26 16:15:05" {
		t.Fatalf("entry 4 expected info with parsed timestamp: %+v", entries[4])
	}
}

func TestRegisterServiceLogsRejectsUnknownServiceAndWindow(t *testing.T) {
	mux := http.NewServeMux()
	RegisterServiceLogs(mux)

	for _, badTarget := range []string{"/service-logs?service=sshd", "/service-logs?service=sshd;rm+-rf"} {
		badReq := httptest.NewRequest(http.MethodGet, badTarget, nil)
		badRec := httptest.NewRecorder()
		mux.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for non-allowlisted target %q, got %d", badTarget, badRec.Code)
		}
	}

	badSince := httptest.NewRequest(http.MethodGet, "/service-logs?service=openvpn-admin&since=99y", nil)
	badSinceRec := httptest.NewRecorder()
	mux.ServeHTTP(badSinceRec, badSince)
	if badSinceRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid since window, got %d", badSinceRec.Code)
	}

	okReq := httptest.NewRequest(http.MethodGet, "/service-logs?service=openvpn-admin&lines=50&since=1h", nil)
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted service, got %d body=%s", okRec.Code, okRec.Body.String())
	}
	var payload obsmodel.ServiceLogsResult
	if err := json.Unmarshal(okRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Service != "openvpn-admin" || len(payload.Services) != 4 {
		t.Fatalf("unexpected payload metadata: %+v", payload)
	}
}

func TestGatewayLogBufferAndTailLogFile(t *testing.T) {
	_, _ = GatewayLogBuffer().Write([]byte("2026/12/26 16:30:00 openvpn-gateway ready: socket=/run/test.sock\n"))
	mux := http.NewServeMux()
	RegisterServiceLogs(mux)
	req := httptest.NewRequest(http.MethodGet, "/service-logs?service=openvpn-gateway&lines=50", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for openvpn-gateway, got %d", rec.Code)
	}
	var payload obsmodel.ServiceLogsResult
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !payload.Available || payload.Source == "unavailable" {
		t.Fatalf("expected available gateway logs via journald/memory, got %+v", payload)
	}

	logPath := filepath.Join(t.TempDir(), "openvpn.log")
	content := "line-a\nline-b\nline-c\nline-d\n"
	if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
		t.Fatalf("write temp log: %v", err)
	}
	lines, err := tailLogFile(logPath, 2)
	if err != nil || len(lines) != 2 || lines[0] != "line-c" || lines[1] != "line-d" {
		t.Fatalf("unexpected tailLogFile output: err=%v lines=%+v", err, lines)
	}
}
